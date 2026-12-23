"""MCP sessions are short-lived, scope-checked and serialized per connection."""
from __future__ import annotations

import asyncio
import json
import os
import re
from datetime import timedelta
from urllib.parse import urlsplit

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.egress import is_trusted_scope_proxy

_SECRET_KEY = re.compile(r"(authorization|cookie|token|password|secret|api[_-]?key|private[_-]?key)", re.I)
_SECRET_TEXT_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|token|secret|password)\s*[:=]\s*)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[PRIVATE KEY REDACTED]"),
)

def _redact_text(value: str) -> str:
    text = value[:16384]
    for pattern, replacement in _SECRET_TEXT_PATTERNS:
        text = pattern.sub(replacement, text)
    return text

def _sanitize(value, depth=0):
    if depth > 12:
        return "[MAX_DEPTH]"
    if isinstance(value, dict):
        return {
            str(k): ("[REDACTED]" if _SECRET_KEY.search(str(k)) else _sanitize(v, depth + 1))
            for k, v in list(value.items())[:500]
        }
    if isinstance(value, list):
        return [_sanitize(v, depth + 1) for v in value[:500]]
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:1024]

class McpUnavailable(RuntimeError): pass  # noqa: E701
class McpPolicyError(PermissionError): pass  # noqa: E701

def _jsonable(value):
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "dict"):
        return value.dict()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    return str(value)

def _check_urls(value, scope_engine, depth=0):
    if depth > 8:
        raise McpPolicyError("MCP arguments exceed nesting limit")
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, str) and (
                key.lower() in {"url", "uri", "endpoint", "target_url"}
                or item.startswith(("http://", "https://"))
            ):
                scope_engine.enforce_url(item, check_dns=True)
            else:
                _check_urls(item, scope_engine, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_urls(item, scope_engine, depth + 1)


def _validate_schema(value, schema, depth=0):
    if depth > 12 or not isinstance(schema, dict):
        raise ValueError("Invalid MCP input schema")
    kind = schema.get("type")
    checks = {
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: type(v) is int,
        "number": lambda v: type(v) in (int, float),
        "boolean": lambda v: isinstance(v, bool),
        "null": lambda v: v is None,
    }
    if kind in checks and not checks[kind](value):
        raise ValueError(f"MCP argument does not match expected type: {kind}")
    if kind == "object":
        props = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(props, dict) or not isinstance(required, list):
            raise ValueError("Invalid MCP object schema")
        if any(key not in value for key in required):
            raise ValueError("Required MCP argument is missing")
        if schema.get("additionalProperties") is False and set(value) - set(props):
            raise ValueError("Unexpected MCP argument")
        for key, item in value.items():
            if key in props:
                _validate_schema(item, props[key], depth + 1)
    elif kind == "array":
        if len(value) > int(schema.get("maxItems", 1000)):
            raise ValueError("MCP array exceeds schema limit")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for item in value:
                _validate_schema(item, item_schema, depth + 1)
    elif kind == "string" and len(value) > int(schema.get("maxLength", 32768)):
        raise ValueError("MCP string exceeds schema limit")

class McpManager:
    def __init__(self, configs, *, session_factory=None, history=None,
                 assessment_mode: str = "active"):
        self.configs = {c.name: c for c in configs}
        self.session_factory = session_factory
        self.history = history
        self.assessment_mode = get_assessment_mode({"assessment": {"mode": assessment_mode}})
        self._locks = {name: asyncio.Lock() for name in self.configs}
        self._status = {name: "configured" for name in self.configs}

    def list_connections(self):
        return [{"name": c.name, "target": c.target, "allowed_tool_count": len(c.allowed_tools),
                 "state": self._status[c.name]} for c in self.configs.values()]

    async def close(self):
        # MCP transports are opened and closed within each operation; this method
        # resets health state for a scan shutdown without retaining credentials.
        for name in self._status:
            self._status[name] = "configured"

    async def _open(self, config):
        if self.session_factory is not None:
            return await self.session_factory(config)
        if os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") != "1":
            raise McpPolicyError("MCP network access requires RIFTAVYR egress enforcement")
        proxy = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
        if not is_trusted_scope_proxy(proxy):
            raise McpPolicyError("MCP network access requires the trusted RIFTAVYR scope proxy")
        parsed_endpoint = urlsplit(config.url)
        configured_proxy = (
            os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
            if parsed_endpoint.scheme == "https"
            else os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
        )
        if configured_proxy != proxy:
            raise McpPolicyError("The MCP transport proxy must point to RIFTAVYR's trusted scope proxy")
        try:
            from mcp import ClientSession
            from mcp.client.streamable_http import streamablehttp_client
        except ImportError as exc:
            raise McpUnavailable("Install the optional MCP SDK to enable MCP integration") from exc
        headers = {}
        token = config.bearer_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return _McpSessionContext(streamablehttp_client(
            config.url, headers=headers,
            timeout=timedelta(seconds=config.timeout_sec),
            sse_read_timeout=timedelta(seconds=config.timeout_sec),
        ), ClientSession)

    async def list_tools(self, name, *, scan_target, scope_engine, scope_fingerprint):
        config = self._get_config(name, scan_target, scope_engine, scope_fingerprint)
        async with self._locks[name]:
            self._status[name] = "connecting"
            try:
                async with await self._open(config) as session:
                    await session.initialize()
                    response = await session.list_tools()
                    tools = []
                    for item in getattr(response, "tools", [])[:200]:
                        if item.name in config.allowed_tools:
                            tools.append({
                                "name": item.name, "description": (item.description or "")[:1000],
                                "input_schema": _jsonable(item.inputSchema or {"type": "object"}),
                            })
                    self._status[name] = "available"
                    return tools
            except Exception:
                self._status[name] = "unavailable"
                raise

    async def call_tool(self, name, tool_name, arguments, *, scan_target, scope_engine,
                        scope_fingerprint, approved: bool = False):
        config = self._get_config(name, scan_target, scope_engine, scope_fingerprint)
        if self.assessment_mode == "active":
            raise McpPolicyError("MCP tool execution is blocked while assessment.mode=active; opaque MCP tools are not assumed read-only")
        if approved is not True:
            raise McpPolicyError("MCP tool execution in inactive mode requires exact human approval")
        if tool_name not in config.allowed_tools:
            raise McpPolicyError("MCP tool is not in the configured allowlist")
        if not isinstance(arguments, dict) or len(json.dumps(arguments).encode()) > 32768:
            raise ValueError("MCP arguments must be an object of at most 32 KiB")
        _check_urls(arguments, scope_engine)
        async with self._locks[name]:
            self._status[name] = "connecting"
            try:
                async with await self._open(config) as session:
                    await session.initialize()
                    catalog = await session.list_tools()
                    selected = next(
                        (tool for tool in getattr(catalog, "tools", []) if tool.name == tool_name),
                        None,
                    )
                    if selected is None:
                        raise McpPolicyError("MCP server did not advertise the requested tool")
                    schema = _jsonable(getattr(selected, "inputSchema", None) or {"type": "object"})
                    _validate_schema(arguments, schema)
                    response = await session.call_tool(tool_name, arguments)
                    payload = _sanitize(_jsonable(response))
                    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
                    if len(encoded.encode("utf-8")) > config.max_result_bytes:
                        payload = {"truncated": True, "preview": encoded[:config.max_result_bytes // 2]}
                    self._status[name] = "available"
                    if self.history is not None:
                        self.history(name, tool_name, "succeeded")
                    return payload
            except Exception:
                self._status[name] = "unavailable"
                if self.history is not None:
                    self.history(name, tool_name, "failed")
                raise

    def _get_config(self, name, scan_target, scope_engine, scope_fingerprint):
        config = self.configs.get(name)
        if config is None:
            raise McpPolicyError("Unknown MCP connection")
        if config.target != scan_target:
            raise McpPolicyError("MCP connection is not bound to the active scan target")
        if scope_engine is None:
            raise McpPolicyError("ScopeEngine is required for MCP operations")
        if scope_engine.policy.fingerprint() != scope_fingerprint:
            raise McpPolicyError("Scope policy changed since MCP operation was planned")
        scope_engine.enforce_url(config.url, check_dns=True)
        return config

class _McpSessionContext:
    def __init__(self, transport_context, session_cls):
        self.transport_context = transport_context
        self.session_cls = session_cls
        self.transport = None
        self.session_context = None
        self.session = None

    async def __aenter__(self):
        self.transport = await self.transport_context.__aenter__()
        read_stream, write_stream = self.transport[0], self.transport[1]
        self.session_context = self.session_cls(read_stream, write_stream)
        self.session = await self.session_context.__aenter__()
        return self.session

    async def __aexit__(self, exc_type, exc, tb):
        try:
            if self.session_context is not None:
                await self.session_context.__aexit__(exc_type, exc, tb)
        finally:
            await self.transport_context.__aexit__(exc_type, exc, tb)
