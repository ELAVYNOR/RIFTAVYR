"""Strict MCP configuration. Credentials are referenced by environment-variable name only."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
_ENV = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")

@dataclass(frozen=True, slots=True)
class McpConnectionConfig:
    name: str
    url: str
    target: str
    allowed_tools: tuple[str, ...]
    token_env: str | None = None
    timeout_sec: int = 30
    max_result_bytes: int = 65536

    def __post_init__(self):
        if not _NAME.fullmatch(self.name):
            raise ValueError("Invalid MCP connection name")
        parsed = urlsplit(self.url)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("MCP URL must be absolute HTTP(S) without embedded credentials")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Remote MCP endpoints must use HTTPS")
        if not isinstance(self.target, str) or not self.target.strip() or len(self.target) > 2048:
            raise ValueError("MCP target binding is required")
        if not self.allowed_tools or len(self.allowed_tools) > 100:
            raise ValueError("Each MCP connection requires an explicit tool allowlist")
        if len(set(self.allowed_tools)) != len(self.allowed_tools):
            raise ValueError("MCP allowed_tools cannot contain duplicates")
        if any(not isinstance(x, str) or not x or len(x) > 128 for x in self.allowed_tools):
            raise ValueError("Invalid MCP tool allowlist entry")
        if self.token_env is not None and not _ENV.fullmatch(self.token_env):
            raise ValueError("token_env must be an environment-variable name")
        if type(self.timeout_sec) is not int or not 1 <= self.timeout_sec <= 3600:
            raise ValueError("MCP timeout must be between 1 and 3600 seconds")
        if type(self.max_result_bytes) is not int or not 1024 <= self.max_result_bytes <= 262144:
            raise ValueError("MCP result limit must be between 1 KiB and 256 KiB")

    def bearer_token(self) -> str | None:
        if not self.token_env:
            return None
        token = os.environ.get(self.token_env)
        if not token:
            raise RuntimeError(f"Required MCP credential environment variable is missing: {self.token_env}")
        return token

def load_mcp_configs(path: str | Path) -> tuple[McpConnectionConfig, ...]:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        return ()
    raw = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or len(raw) > 32:
        raise ValueError("MCP configuration must be a JSON list of at most 32 entries")
    configs = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict) or set(item) - {
            "name", "url", "target", "allowed_tools", "token_env",
            "timeout_sec", "max_result_bytes"
        }:
            raise ValueError("Invalid MCP connection configuration")
        config = McpConnectionConfig(
            name=item["name"], url=item["url"], target=item["target"],
            allowed_tools=tuple(item["allowed_tools"]), token_env=item.get("token_env"),
            timeout_sec=item.get("timeout_sec", 30),
            max_result_bytes=item.get("max_result_bytes", 65536),
        )
        if config.name in seen:
            raise ValueError("Duplicate MCP connection name")
        seen.add(config.name)
        configs.append(config)
    return tuple(configs)
