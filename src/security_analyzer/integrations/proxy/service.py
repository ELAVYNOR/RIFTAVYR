"""Scope-aware Burp operations and privacy-minimized interception history."""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import re
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.integrations.proxy.models import ProxyReplayResult, ProxyRequestSummary
from security_analyzer.integrations.proxy.replay import ScopeProxyReplayTransport
from security_analyzer.utils.request_safety import is_destructive_request

_SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
_FRAMING = {"content-length", "transfer-encoding"}

def _value(obj, *names, default=None):
    cur = obj
    for name in names:
        if isinstance(cur, dict):
            cur = cur.get(name, default)
        else:
            cur = getattr(cur, name, default)
        if cur is default:
            return default
    return cur

def _safe_url(url: str) -> str:
    """Remove URL userinfo and redact sensitive query values before persistence."""
    parsed = urlsplit(str(url or ""))
    host = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{port}" if port is not None else "")
    secret_names = re.compile(
        r"(?:token|secret|password|passwd|api.?key|session|cookie|auth|csrf|xsrf|jwt|otp|code|state|nonce)",
        re.I,
    )
    query = urlencode([
        (key, "[REDACTED]" if secret_names.search(key) else value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
    ])
    return urlunsplit((parsed.scheme, netloc, parsed.path, query, ""))[:2048]

def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        str(k): ("[REDACTED]" if str(k).lower() in _SECRET_HEADERS else str(v)[:2048])
        for k, v in headers.items()
    }

class ProxyService:
    def __init__(self, client, workspace, *, max_body_bytes: int = 65536,
                 replay_transport=None, assessment_mode: str = "active") -> None:
        self.client = client
        self.workspace = workspace
        self.replay_transport = replay_transport or ScopeProxyReplayTransport()
        self.assessment_mode = get_assessment_mode({"assessment": {"mode": assessment_mode}})
        self._provider_state = "NOT_CHECKED"
        self._provider_error: str | None = None
        self.reconnect_enabled = True
        self.provider_enabled = True
        if not 1024 <= max_body_bytes <= 1024 * 1024:
            raise ValueError("max_body_bytes must be between 1 KiB and 1 MiB")
        self.max_body_bytes = max_body_bytes

    async def connect(self) -> dict:
        """Perform bounded provider readiness checks without blocking native mode."""
        from security_analyzer.integrations.proxy.lifecycle import connect_bounded
        provider = getattr(self, "configured_provider", "burp")
        health = await connect_bounded(
            self.client, provider=provider,
            enabled=getattr(self, "provider_enabled", True),
            reconnect_enabled=getattr(self, "reconnect_enabled", True), attempts=3,
        )
        self._provider_state = health.state
        self._provider_error = health.error
        self._provider_attempts = health.attempts
        if getattr(self, "burp_required", False) and health.state != "AVAILABLE":
            from security_analyzer.integrations.proxy.backend import ProxyUnavailable
            raise ProxyUnavailable(f"Required Burp bridge is unavailable ({health.state})")
        return self.health()

    async def close(self) -> None:
        close = getattr(self.client, "close", None)
        if callable(close):
            await close()

    def health(self) -> dict:
        status = getattr(self.client, "status", None)
        details = status() if callable(status) else {"state": "unknown"}
        return {
            **details,
            "state": self._provider_state if self._provider_state != "NOT_CHECKED"
                     else details.get("state", "unknown"),
            "error": self._provider_error,
            "attempts": getattr(self, "_provider_attempts", 0),
        }

    def _record(self, event: str, *, request_id: str | None = None,
                host: str | None = None, status: str = "succeeded",
                url: str | None = None, method: str | None = None) -> None:
        self.workspace.append_jsonl("logs/proxy_history.jsonl", {
            "event": event,
            "request_id_hash": hashlib.sha256(request_id.encode()).hexdigest() if request_id else None,
            "host": host, "status": status,
            "url": _safe_url(url) if url else None,
            "method": method.upper()[:16] if method else None,
        })

    def record_browser_exchange(self, *, request_id: str, host: str | None,
                                status_code: int | None, url: str | None = None,
                                method: str | None = None) -> None:
        """Persist only bounded metadata from a browser exchange; never bodies or headers."""
        self._record("browser_capture", request_id=request_id, host=(host or "")[:253] or None,
                     status=str(status_code) if status_code is not None else "captured",
                     url=url, method=method)

    def _local_browser_requests(self, *, limit: int, filter_query: str | None = None) -> list[dict]:
        path = self.workspace.resolve_path("logs/proxy_history.jsonl")
        if not path.is_file():
            return []
        rows: list[dict] = []
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[-10000:]
        except OSError:
            return []
        needle = (filter_query or "").casefold()
        for line in reversed(lines):
            try:
                row = json.loads(line)
            except (ValueError, TypeError):
                continue
            if not isinstance(row, dict) or row.get("event") != "browser_capture":
                continue
            url = str(row.get("url") or "")
            if needle and needle not in url.casefold() and needle not in str(row.get("method") or "").casefold():
                continue
            rows.append({
                "id": str(row.get("request_id_hash") or ""),
                "method": str(row.get("method") or "GET"), "url": url,
                "status": int(row["status"]) if str(row.get("status", "")).isdigit() else None,
                "length": None, "time": "",
            })
            if len(rows) >= limit:
                break
        return rows

    def _local_browser_request(self, request_id: str) -> dict | None:
        wanted = hashlib.sha256(request_id.encode()).hexdigest() if len(request_id) != 64 else request_id
        path = self.workspace.resolve_path("logs/proxy_history.jsonl")
        if not path.is_file():
            return None
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[-10000:]
        except OSError:
            return None
        for line in reversed(lines):
            try:
                row = json.loads(line)
            except (ValueError, TypeError):
                continue
            if isinstance(row, dict) and row.get("event") == "browser_capture" \
                    and row.get("request_id_hash") == wanted:
                return row
        return None

    async def list_requests(self, *, limit: int = 50, filter_query: str | None = None,
                            scope_engine, scope_fingerprint: str):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if filter_query is not None and (
            not isinstance(filter_query, str) or len(filter_query) > 512
            or any(ord(char) < 32 for char in filter_query)
        ):
            raise ValueError("Invalid proxy filter")
        if scope_engine.policy.fingerprint() != scope_fingerprint:
            raise PermissionError("Scope policy changed since proxy inspection was planned")
        try:
            rows = await self.client.list_requests(limit=limit, filter_query=filter_query)
        except Exception as exc:
            from security_analyzer.integrations.proxy.backend import ProxyUnavailable
            if not isinstance(exc, ProxyUnavailable):
                raise
            # Fallback mode: list RIFTAVYR browser history recorded locally.
            self._provider_state = "DEGRADED"
            self._provider_error = type(exc).__name__
            local = self._local_browser_requests(limit=limit, filter_query=filter_query)
            output = []
            for row in local:
                try:
                    scope_engine.enforce_url(row["url"], check_dns=True)
                except Exception:  # noqa: BLE001,S112
                    continue
                output.append(ProxyRequestSummary(
                    request_id=row["id"], method=row["method"], url=_safe_url(row["url"]),
                    status_code=row["status"], timestamp=None, response_size=None,
                ).to_dict())
            return output
        output = []
        for row in rows:
            node = _value(row, "node", default=row)
            req = _value(node, "request", default=node)
            resp = _value(node, "response", default=None)
            request_id = str(_value(node, "id", default=""))
            url = str(_value(req, "url", default=_value(req, "path", default="")))
            method = str(_value(req, "method", default="GET")).upper()
            if not request_id or len(request_id) > 128 or not url:
                continue
            try:
                scope_engine.enforce_url(url, check_dns=True)
            except Exception:  # noqa: BLE001,S112
                continue
            output.append(ProxyRequestSummary(
                request_id=request_id, method=method[:16], url=_safe_url(url),
            status_code=_value(resp, "code", "status", default=_value(node, "status", default=None)),
                timestamp=str(_value(req, "created_at", default=_value(node, "time", default=""))) or None,
                response_size=_value(resp, "length", default=_value(node, "length", default=None)),
            ).to_dict())
        self._record("list_requests", status="succeeded")
        return output

    async def list_requests_paginated(
        self, *, scope_engine, scope_fingerprint: str,
        page_size: int = 100, max_results: int = 5000,
        filter_query: str | None = None,
    ) -> dict:
        """Collect bounded proxy history and report whether pagination was complete.

        Older Burp bridges expose only a single /history page. That legacy
        contract remains supported, but the result is explicitly marked
        incomplete instead of claiming full traffic coverage.
        """
        if type(page_size) is not int or not 1 <= page_size <= 100:
            raise ValueError("page_size must be between 1 and 100")
        if type(max_results) is not int or not 1 <= max_results <= 10000:
            raise ValueError("max_results must be between 1 and 10000")
        if scope_engine.policy.fingerprint() != scope_fingerprint:
            raise PermissionError("Scope policy changed since proxy inspection was planned")

        page_method = getattr(self.client, "list_requests_page", None)
        if not callable(page_method):
            rows = await self.list_requests(
                limit=min(page_size, max_results), filter_query=filter_query,
                scope_engine=scope_engine, scope_fingerprint=scope_fingerprint,
            )
            return {
                "requests": rows, "pages": 1, "pagination_supported": False,
                "complete": False, "truncated": len(rows) >= min(page_size, max_results),
                "error_code": "pagination_not_supported",
            }

        from security_analyzer.integrations.proxy.backend import ProxyUnavailable
        collected: list[dict] = []
        seen_ids: set[str] = set()
        cursor: str | None = None
        offset = 0
        cursors: set[str] = set()
        pages = 0
        pagination_supported = True
        complete = False
        error_code = None

        while len(collected) < max_results and pages < 100:
            try:
                page = await page_method(
                    limit=min(page_size, max_results - len(collected)),
                    offset=offset, cursor=cursor,
                )
            except (ProxyUnavailable, ValueError, NotImplementedError) as exc:
                if pages == 0:
                    rows = await self.list_requests(
                        limit=min(page_size, max_results), filter_query=filter_query,
                        scope_engine=scope_engine, scope_fingerprint=scope_fingerprint,
                    )
                    return {
                        "requests": rows, "pages": 1, "pagination_supported": False,
                        "complete": False,
                        "truncated": len(rows) >= min(page_size, max_results),
                        "error_code": "pagination_not_supported",
                    }
                error_code = type(exc).__name__
                break

            pages += 1
            if not isinstance(page, dict) or not isinstance(page.get("requests"), list):
                error_code = "invalid_pagination_response"
                break
            rows = page["requests"]
            if len(rows) > page_size:
                error_code = "page_size_exceeded"
                break
            for row in rows:
                if not isinstance(row, dict):
                    continue
                try:
                    url = str(row.get("url") or "")
                    scope_engine.enforce_url(url, check_dns=True)
                except Exception:  # noqa: BLE001,S112
                    continue
                request_id = str(row.get("id") or "")
                if not request_id or request_id in seen_ids:
                    continue
                seen_ids.add(request_id)
                collected.append(ProxyRequestSummary(
                    request_id=request_id,
                    method=str(row.get("method") or "GET").upper()[:16],
                    url=_safe_url(url),
                    status_code=row.get("status") if type(row.get("status")) is int else None,
                    timestamp=str(row.get("time") or "")[:64] or None,
                    response_size=row.get("length") if type(row.get("length")) is int else None,
                ).to_dict())
                if len(collected) >= max_results:
                    break

            has_more = page.get("has_more")
            next_cursor = page.get("next_cursor")
            if type(has_more) is not bool:
                error_code = "invalid_has_more"
                break
            if not has_more:
                complete = True
                break
            if next_cursor is not None:
                if not isinstance(next_cursor, str) or not next_cursor or len(next_cursor) > 512:
                    error_code = "invalid_next_cursor"
                    break
                if next_cursor in cursors:
                    error_code = "repeated_cursor"
                    break
                cursors.add(next_cursor)
                cursor = next_cursor
            else:
                if not rows:
                    error_code = "pagination_stalled"
                    break
                offset += len(rows)
                cursor = None

        truncated = len(collected) >= max_results and not complete
        if pages >= 100 and not complete:
            error_code = error_code or "page_limit_reached"
        return {
            "requests": collected,
            "pages": pages,
            "pagination_supported": pagination_supported,
            "complete": complete,
            "truncated": truncated,
            "error_code": error_code,
        }

    async def get_request(self, request_id: str, *, scope_engine, scope_fingerprint: str):
        if scope_engine.policy.fingerprint() != scope_fingerprint:
            raise PermissionError("Scope policy changed since proxy inspection was planned")
        try:
            item = await self.client.get_request(request_id)
        except Exception as exc:
            from security_analyzer.integrations.proxy.backend import ProxyUnavailable
            if not isinstance(exc, ProxyUnavailable):
                raise
            self._provider_state = "DEGRADED"
            self._provider_error = type(exc).__name__
            local = self._local_browser_request(request_id)
            if local is None:
                raise
            url = str(local.get("url") or "")
            scope_engine.enforce_url(url, check_dns=True)
            return {
                "request_id": request_id, "url": _safe_url(url),
                "request_raw_available": False, "response_raw_available": False,
                "request": {"method": local.get("method"), "path": urlsplit(url).path,
                            "headers": {}, "body_bytes": 0},
                "response": {"status_code": int(local["status"]) if str(local.get("status", "")).isdigit() else None},
            }
        req = _value(item, "request", default=None)
        resp = _value(item, "response", default=None)
        request_url = str(_value(req, "url", default=_value(item, "url", default="")))
        if not request_url:
            raise PermissionError("Captured request has no scope-checkable URL")
        scope_engine.enforce_url(request_url, check_dns=True)
        raw_req = _value(req, "raw", default=None)
        if raw_req is None and isinstance(_value(item, "request_raw_b64", default=None), str):
            try:
                raw_req = base64.b64decode(item["request_raw_b64"], validate=True)
            except (ValueError, binascii.Error):
                raw_req = None
        raw_resp = _value(resp, "raw", default=None)
        if raw_resp is None and isinstance(_value(item, "response_raw_b64", default=None), str):
            try:
                raw_resp = base64.b64decode(item["response_raw_b64"], validate=True)
            except (ValueError, binascii.Error):
                raw_resp = None
        request_metadata = {}
        if isinstance(raw_req, bytes):
            method, path, request_headers, request_body = self._parse_request(raw_req)
            request_metadata = {
                "method": method, "path": path,
                "headers": redact_headers(request_headers),
                "body_bytes": len(request_body),
                "body_sha256": hashlib.sha256(request_body).hexdigest(),
            }
        response_metadata = {}
        if isinstance(raw_resp, bytes):
            head, separator, response_body = raw_resp.partition(b"\r\n\r\n")
            if separator:
                lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
                status_parts = lines[0].split(" ", 2) if lines else []
                response_headers = {}
                for line in lines[1:]:
                    if ":" in line:
                        key, value = line.split(":", 1)
                        response_headers[key.strip()] = value.strip()
                response_metadata = {
                    "status_code": int(status_parts[1]) if len(status_parts) > 1 and status_parts[1].isdigit() else None,
                    "headers": redact_headers(response_headers),
                    "body_bytes": len(response_body),
                    "body_sha256": hashlib.sha256(response_body).hexdigest(),
                }
        self._record("get_request", request_id=request_id,
                     host=urlsplit(request_url).hostname, status="succeeded")
        return {
            "request_id": request_id, "url": _safe_url(request_url),
            "request_raw_available": raw_req is not None,
            "response_raw_available": raw_resp is not None,
            "request": request_metadata, "response": response_metadata,
        }

    @staticmethod
    def _parse_request(raw: bytes) -> tuple[str, str, dict[str, str], bytes]:
        if not isinstance(raw, bytes) or len(raw) > 1024 * 1024:
            raise ValueError("Captured request is missing or exceeds 1 MiB")
        head, sep, body = raw.partition(b"\r\n\r\n")
        if not sep:
            raise ValueError("Malformed captured HTTP request")
        lines = head.decode("iso-8859-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            raise ValueError("Malformed captured request line")
        method, path = parts[0].upper(), parts[1]
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("Unsupported HTTP method")
        headers = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip()
            if not _HEADER_NAME.fullmatch(key):
                raise ValueError("Invalid captured header name")
            headers[key] = value.strip()
        return method, path, headers, body

    async def replay_request(self, request_id: str, *, scope_engine, scope_fingerprint: str,
                             modifications: dict | None = None,
                             approved_state_change: bool = False):
        mods = modifications or {}
        if type(approved_state_change) is not bool:
            raise ValueError("approved_state_change must be boolean")
        if not isinstance(mods, dict):
            raise ValueError("modifications must be an object")
        if set(mods) - {"method", "url", "headers", "body"}:
            raise ValueError("Only method, url, headers and body modifications are supported")
        try:
            item = await self.client.get_request(request_id)
        except Exception as exc:
            from security_analyzer.integrations.proxy.backend import ProxyUnavailable
            if not isinstance(exc, ProxyUnavailable):
                raise
            self._provider_state = "DEGRADED"
            self._provider_error = type(exc).__name__
            local = self._local_browser_request(request_id)
            if local is None:
                raise
            url = scope_engine.enforce_url(str(local.get("url") or ""), check_dns=True)
            if scope_engine.policy.fingerprint() != scope_fingerprint:
                raise PermissionError("Scope policy changed since replay was approved")  # noqa: B904
            method = str(local.get("method") or "GET").upper()
            if is_destructive_request(url, method=method):
                raise PermissionError("Local-history fallback can replay only non-mutating requests")  # noqa: B904
            response = await asyncio.to_thread(
                self.replay_transport.send, method=method, url=url, headers={}, body=b""
            )
            body = response.get("body", b"")
            digest = hashlib.sha256(body).hexdigest()
            return ProxyReplayResult(
                "succeeded", int(response["status_code"]), 0, len(body), digest,
                bool(response.get("body_truncated")),
            ).to_dict()
        req = _value(item, "request", default=None)
        raw = _value(req, "raw", default=None)
        if not isinstance(raw, bytes):
            raise ValueError("Captured request does not contain raw request bytes")
        method, path, headers, body = self._parse_request(raw)
        original_url = str(_value(req, "url", default=""))
        if not original_url:
            host = headers.get("Host") or headers.get("host")
            if not host:
                raise ValueError("Captured request has no target URL or Host header")
            scheme = "https" if int(_value(req, "port", default=443)) == 443 else "http"
            original_url = f"{scheme}://{host}{path}"
        # A captured request cannot be repointed from an out-of-scope origin.
        scope_engine.enforce_url(original_url, check_dns=True)
        url = str(mods.get("url", original_url))
        parsed = urlsplit(url)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.fragment):
            raise ValueError("Replay URL must be absolute HTTP(S), without credentials or fragments")
        if scope_engine.policy.fingerprint() != scope_fingerprint:
            raise PermissionError("Scope policy changed since replay was approved")
        scope_engine.enforce_url(url, check_dns=True)
        method = str(mods.get("method", method)).upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("Unsupported replay method")
        state_changing = is_destructive_request(url, method=method)
        if state_changing and self.assessment_mode == "active":
            raise PermissionError("Proxy replay is blocked while assessment.mode=active")
        if state_changing and not approved_state_change:
            raise PermissionError("Proxy replay requires exact human approval in inactive mode")
        changed_headers = mods.get("headers", {})
        if not isinstance(changed_headers, dict) or len(changed_headers) > 64:
            raise ValueError("headers must be an object with at most 64 entries")
        for key, value in changed_headers.items():
            if not _HEADER_NAME.fullmatch(str(key)) or "\r" in str(value) or "\n" in str(value):
                raise ValueError("Invalid replay header")
            if str(key).lower() in {"host", "content-length", "transfer-encoding", "connection"}:
                raise ValueError(f"Replay cannot override {key}")
            headers[str(key)] = str(value)[:4096]
        if "body" in mods:
            body_value = mods["body"]
            if not isinstance(body_value, str) or len(body_value.encode("utf-8")) > self.max_body_bytes:
                raise ValueError("Replay body exceeds configured limit")
            body_bytes = body_value.encode("utf-8")
        else:
            if len(body) > self.max_body_bytes:
                raise ValueError("Captured request body exceeds configured limit")
            body_bytes = body
        # Never allow credentials to be introduced or modified through the replay API.
        changed_header_names = {str(k).lower() for k in changed_headers}
        if changed_header_names & _SECRET_HEADERS:
            raise ValueError("Credential headers cannot be modified by this interface")
        headers = {k: v for k, v in headers.items()
                   if k.lower() not in (_FRAMING | {"host"})}
        headers["Host"] = parsed.netloc
        if body_bytes:
            headers["Content-Length"] = str(len(body_bytes))
        path_query = parsed.path or "/"
        if parsed.query:
            path_query += "?" + parsed.query
        request_lines = [f"{method} {path_query} HTTP/1.1"]
        request_lines.extend(f"{k}: {v}" for k, v in headers.items())
        raw_out = ("\r\n".join(request_lines) + "\r\n\r\n").encode("iso-8859-1") + body_bytes
        if len(raw_out) > self.max_body_bytes + 16384:
            raise ValueError("Replay request exceeds maximum size")
        started = time.monotonic()
        response = await asyncio.to_thread(
            self.replay_transport.send, method=method, url=url,
            headers=headers, body=body_bytes,
        )
        elapsed = int((time.monotonic() - started) * 1000)
        status_code = int(response["status_code"])
        response_body = response.get("body", b"")
        response_hash = hashlib.sha256(response_body).hexdigest()
        response_bytes = len(response_body)
        record = {
            "request_id_hash": hashlib.sha256(request_id.encode()).hexdigest(),
            "url_host": parsed.hostname, "method": method, "status_code": status_code,
            "elapsed_ms": elapsed, "response_truncated": bool(response.get("body_truncated")),
            "response_bytes": response_bytes, "response_sha256": response_hash,
            "timestamp": time.time(),
        }
        self.workspace.append_jsonl("logs/proxy_history.jsonl", record)
        return ProxyReplayResult(
            "succeeded", status_code, elapsed, response_bytes,
            response_hash, bool(response.get("body_truncated")),
        ).to_dict()
