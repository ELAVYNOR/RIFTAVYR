"""Native RIFTAVYR proxy backend built on its own browser-capture history.

Feature parity with the Burp backend for the operations the pipeline uses:
history listing, request inspection, sitemap, and governed replay. It never
fabricates traffic: raw requests it returns are minimal, flagged as
synthesized, and contain no captured credentials or bodies.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import defaultdict
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.integrations.proxy.backend import ProxyUnavailable

_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
_MAX_RAW = 1024 * 1024


class NativeBrowserBackend:
    def __init__(self, workspace, *, replay_transport=None) -> None:
        self.workspace = workspace
        self._state = "connected"
        self._transport = replay_transport

    # ---- lifecycle -------------------------------------------------------
    def status(self) -> dict[str, str]:
        return {"state": self._state, "provider": "native"}

    async def connect(self) -> None:
        self._state = "connected"

    async def close(self) -> None:
        self._state = "disconnected"

    # ---- history ---------------------------------------------------------
    def _rows(self) -> list[dict[str, Any]]:
        path = self.workspace.resolve_path("logs/proxy_history.jsonl")
        if not path.is_file():
            return []
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[-10000:]
        except OSError:
            return []
        rows: list[dict[str, Any]] = []
        for line in lines:
            try:
                item = json.loads(line)
            except (json.JSONDecodeError, TypeError):
                continue
            if isinstance(item, dict) and item.get("event") == "browser_capture":
                rows.append(item)
        return rows

    def history_rows(self, limit: int = 10000) -> list[dict[str, Any]]:
        """Public bounded accessor used by the inventory feed and correlator."""
        if type(limit) is not int or not 0 <= limit <= 10000:
            raise ValueError("limit must be between 0 and 10000")
        return self._rows()[-limit:] if limit else []

    @staticmethod
    def _summary(row: dict[str, Any]) -> dict[str, Any]:
        method = str(row.get("method") or "GET").upper()
        return {
            "id": str(row.get("request_id_hash") or ""),
            "method": method[:16],
            "url": str(row.get("url") or "")[:2048],
            "status": int(row["status"]) if str(row.get("status", "")).isdigit() else None,
            "length": None,
            "time": str(row.get("timestamp") or "")[:64],
        }

    async def list_requests(self, *, limit: int = 50, filter_query: str | None = None):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        needle = (filter_query or "").casefold()
        output: list[dict[str, Any]] = []
        for row in reversed(self._rows()):
            summary = self._summary(row)
            if needle and needle not in summary["url"].casefold() \
                    and needle not in summary["method"].casefold():
                continue
            output.append(summary)
            if len(output) >= limit:
                break
        return output

    async def list_requests_page(
        self, *, limit: int = 50, offset: int = 0, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Return a stable offset page from bounded local browser history."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if cursor is not None:
            if not isinstance(cursor, str) or not cursor.isdigit() or len(cursor) > 10:
                raise ValueError("Invalid native history cursor")
            offset = int(cursor)
        if type(offset) is not int or not 0 <= offset <= 1_000_000:
            raise ValueError("offset must be between 0 and 1000000")
        # Match list_requests ordering: newest observations first.
        rows = [self._summary(row) for row in reversed(self._rows())]
        page = rows[offset:offset + limit]
        next_offset = offset + len(page)
        has_more = next_offset < len(rows)
        return {
            "requests": page,
            "next_cursor": str(next_offset) if has_more else None,
            "has_more": has_more,
        }

    def _find(self, request_id: str) -> dict[str, Any]:
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise ValueError("Invalid native history identifier")
        wanted = request_id if len(request_id) == 64 else hashlib.sha256(request_id.encode()).hexdigest()
        for row in reversed(self._rows()):
            if row.get("request_id_hash") == wanted:
                return row
        raise ProxyUnavailable("Native browser history entry was not found")

    @staticmethod
    def _synthesize_raw(method: str, url: str) -> bytes:
        parsed = urlsplit(url)
        target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        host = parsed.netloc
        return (f"{method} {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").encode("iso-8859-1", "replace")

    async def get_request(self, request_id: str):
        row = self._find(request_id)
        url = str(row.get("url") or "")[:2048]
        method = str(row.get("method") or "GET").upper()
        if method not in _METHODS or not url.startswith(("http://", "https://")):
            raise ProxyUnavailable("Native history entry is not replayable")
        parsed = urlsplit(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        raw = self._synthesize_raw(method, url)
        status = int(row["status"]) if str(row.get("status", "")).isdigit() else None
        return {
            "id": request_id, "url": url,
            "synthesized": True,
            "request_raw_available": True, "response_raw_available": False,
            "request_raw_b64": base64.b64encode(raw).decode("ascii"),
            "request": {"method": method, "url": url, "port": port, "raw": raw},
            "response": {"status_code": status},
        }

    # ---- replay ----------------------------------------------------------
    def _get_transport(self):
        if self._transport is None:
            from security_analyzer.integrations.proxy.replay import ScopeProxyReplayTransport
            self._transport = ScopeProxyReplayTransport()
        return self._transport

    @staticmethod
    def _parse(raw: bytes) -> tuple[str, str, dict[str, str], bytes]:
        if not isinstance(raw, bytes) or not raw or len(raw) > _MAX_RAW:
            raise ValueError("raw request is missing or exceeds 1 MiB")
        head, sep, body = raw.partition(b"\r\n\r\n")
        if not sep:
            raise ValueError("Malformed HTTP request")
        lines = head.decode("iso-8859-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            raise ValueError("Malformed request line")
        method, target = parts[0].upper(), parts[1]
        if method not in _METHODS:
            raise ValueError("Unsupported HTTP method")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip()
            if not _HEADER_NAME.fullmatch(key):
                raise ValueError("Invalid header name")
            headers[key] = value.strip()
        return method, target, headers, body

    async def send_raw(self, *, host: str, port: int, tls: bool, raw: bytes):
        """Send one request through the trusted scope-aware egress proxy only.

        The caller MUST already have validated the destination with ScopeEngine.
        """
        import asyncio

        if not isinstance(host, str) or not host or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
            raise ValueError("invalid host")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("invalid port")
        method, target, headers, body = self._parse(raw)
        if not target.startswith("/"):
            raise ValueError("request target must be origin-form")
        scheme = "https" if tls else "http"
        default = 443 if tls else 80
        netloc = host if port == default else f"{host}:{port}"
        headers = {k: v for k, v in headers.items()
                   if k.lower() not in {"host", "content-length", "transfer-encoding", "connection"}}
        headers["Host"] = netloc
        try:
            result = await asyncio.to_thread(
                self._get_transport().send, method=method, url=f"{scheme}://{netloc}{target}",
                headers=headers, body=body,
            )
        except PermissionError as exc:
            raise ProxyUnavailable(f"native replay refused: {exc}") from exc
        payload = bytes(result.get("body", b""))
        return {
            "status_code": int(result["status_code"]),
            "headers": {str(k): str(v) for k, v in (result.get("headers") or {}).items()},
            "response_raw_b64": base64.b64encode(payload).decode("ascii"),
            "body_truncated": bool(result.get("body_truncated")),
        }

    # ---- sitemap ---------------------------------------------------------
    async def list_sitemap(self, *, prefix: str | None = None):
        tree: dict[str, dict[str, Any]] = defaultdict(lambda: {"methods": set(), "statuses": set(), "hits": 0})
        for row in self._rows():
            url = str(row.get("url") or "")
            if not url.startswith(("http://", "https://")):
                continue
            if prefix and not url.startswith(prefix):
                continue
            parsed = urlsplit(url)
            key = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            node = tree[key]
            node["methods"].add(str(row.get("method") or "GET").upper())
            if str(row.get("status", "")).isdigit():
                node["statuses"].add(int(row["status"]))
            node["hits"] += 1
        return [
            {"id": hashlib.sha256(key.encode()).hexdigest()[:32], "url": key,
             "methods": sorted(node["methods"]), "statuses": sorted(node["statuses"]),
             "hits": node["hits"]}
            for key, node in sorted(tree.items())
        ][:5000]

    async def view_sitemap_entry(self, entry_id: str):
        for entry in await self.list_sitemap():
            if entry["id"] == entry_id:
                return entry
        raise ProxyUnavailable("Native sitemap entry was not found")
