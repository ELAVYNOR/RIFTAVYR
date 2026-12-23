"""Bounded, preview-only HTTP request mutation primitives."""
from __future__ import annotations

import json
import re
from dataclasses import replace
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.integrations.proxy.http_models import HTTPRequest
from security_analyzer.utils.request_safety import is_destructive_request

_SECRET = re.compile(r"(?:authorization|cookie|token|secret|password|passwd|api.?key|session|csrf|xsrf|credential|jwt)", re.I)
_FORBIDDEN_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie",
                      "host", "content-length", "transfer-encoding", "connection"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class RequestMutationError(ValueError):
    """Raised when a mutation violates request or policy constraints."""


class RequestMutator:
    """Creates a mutation plan; it never sends network traffic."""

    def __init__(self, *, max_body_bytes: int = 65536, max_mutations: int = 32,
                 assessment_mode: str = "active") -> None:
        if type(max_body_bytes) is not int or not 1 <= max_body_bytes <= 1024 * 1024:
            raise ValueError("max_body_bytes must be between 1 and 1 MiB")
        if type(max_mutations) is not int or not 1 <= max_mutations <= 128:
            raise ValueError("max_mutations must be between 1 and 128")
        self.max_body_bytes = max_body_bytes
        self.max_mutations = max_mutations
        self.assessment_mode = get_assessment_mode({"assessment": {"mode": assessment_mode}})

    def preview(self, request: HTTPRequest, changes: dict) -> HTTPRequest:
        if not isinstance(request, HTTPRequest) or not isinstance(changes, dict):
            raise RequestMutationError("request and changes must be structured objects")
        allowed = {"method", "path", "query", "headers", "cookies", "json_body", "form_body", "body"}
        unknown = set(changes) - allowed
        if unknown:
            raise RequestMutationError(f"Unsupported mutation fields: {sorted(unknown)}")
        count = sum(len(v) if isinstance(v, dict) else 1 for v in changes.values())
        if count > self.max_mutations:
            raise RequestMutationError("Mutation count exceeds configured limit")

        parsed = urlsplit(request.url)
        method = str(changes.get("method", request.method)).upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise RequestMutationError("Unsupported HTTP method")
        path = changes.get("path", parsed.path or "/")
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            raise RequestMutationError("Path mutation must be an absolute-path reference")
        if any(ch in path for ch in "\r\n#"):
            raise RequestMutationError("Invalid path mutation")

        query_changes = changes.get("query", {})
        if not isinstance(query_changes, dict) or len(query_changes) > self.max_mutations:
            raise RequestMutationError("query must be a bounded object")
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        for key, value in query_changes.items():
            key = str(key)
            if not key or len(key) > 256 or _SECRET.search(key):
                raise PermissionError("Sensitive query parameters cannot be mutated")
            pairs = [(k, v) for k, v in pairs if k != key]
            if value is not None:
                values = value if isinstance(value, list) else [value]
                if len(values) > 16:
                    raise RequestMutationError("Too many values for one query parameter")
                for item in values:
                    rendered = str(item)
                    if len(rendered) > 2048 or any(c in rendered for c in "\r\n"):
                        raise RequestMutationError("Invalid query parameter value")
                    pairs.append((key, rendered))
        url = urlunsplit((parsed.scheme, parsed.netloc, path, urlencode(pairs, doseq=True), ""))
        state_changing = is_destructive_request(url, method=method)
        if state_changing and self.assessment_mode == "active":
            raise PermissionError("State-changing request mutation is blocked while assessment.mode=active")

        headers = dict(request.headers)
        header_changes = changes.get("headers", {})
        if not isinstance(header_changes, dict) or len(header_changes) > 32:
            raise RequestMutationError("headers must be a bounded object")
        for name, value in header_changes.items():
            name = str(name)
            lower = name.lower()
            if lower in _FORBIDDEN_HEADERS or _SECRET.search(name):
                raise PermissionError(f"Header mutation is not permitted: {name}")
            if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}", name):
                raise RequestMutationError("Invalid header name")
            if value is None:
                headers.pop(name, None)
                continue
            rendered = str(value)
            if len(rendered) > 4096 or "\r" in rendered or "\n" in rendered:
                raise RequestMutationError("Invalid header value")
            headers[name] = rendered

        cookie_changes = changes.get("cookies", {})
        if not isinstance(cookie_changes, dict) or len(cookie_changes) > 32:
            raise RequestMutationError("cookies must be a bounded object")
        if cookie_changes:
            existing: dict[str, str] = {}
            cookie_header = next((value for key, value in headers.items()
                                  if key.lower() == "cookie"), "")
            for item in cookie_header.split(";"):
                if "=" in item:
                    name, value = item.split("=", 1)
                    existing[name.strip()] = value.strip()
            for name, value in cookie_changes.items():
                name = str(name)
                if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}", name):
                    raise RequestMutationError("Invalid cookie name")
                if value is None:
                    existing.pop(name, None)
                else:
                    rendered = str(value)
                    if len(rendered) > 4096 or any(ch in rendered for ch in ";\r\n"):
                        raise RequestMutationError("Invalid cookie value")
                    existing[name] = rendered
            headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in existing.items())

        body = request.body
        body_modes = [key for key in ("json_body", "form_body", "body") if key in changes]
        if len(body_modes) > 1:
            raise RequestMutationError("Specify only one body mutation format")
        if "json_body" in changes:
            value = changes["json_body"]
            if not isinstance(value, (dict, list)):
                raise RequestMutationError("json_body must be an object or array")
            body = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()
            headers["Content-Type"] = "application/json"
        elif "form_body" in changes:
            value = changes["form_body"]
            if not isinstance(value, dict):
                raise RequestMutationError("form_body must be an object")
            from urllib.parse import urlencode as encode
            body = encode(value, doseq=True).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif "body" in changes:
            value = changes["body"]
            if not isinstance(value, str):
                raise RequestMutationError("body must be a string")
            body = value.encode()
        if len(body) > self.max_body_bytes:
            raise RequestMutationError("Mutated request body exceeds configured limit")
        return replace(request, method=method, url=url, headers=headers, body=body)
