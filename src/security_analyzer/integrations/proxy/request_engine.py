"""Canonical request construction, scope checks, throttling and duplicate suppression."""
from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Any

from security_analyzer.integrations.proxy.http_models import HTTPRequest


class RequestEngine:
    def __init__(self, *, requests_per_host_per_sec: float = 2.0,
                 max_request_bytes: int = 1024 * 1024,
                 dedupe_ttl_sec: float = 30.0) -> None:
        if not 0.1 <= float(requests_per_host_per_sec) <= 50:
            raise ValueError("requests_per_host_per_sec must be between 0.1 and 50")
        if not 1024 <= max_request_bytes <= 1024 * 1024:
            raise ValueError("max_request_bytes must be between 1 KiB and 1 MiB")
        if not 0 <= dedupe_ttl_sec <= 3600:
            raise ValueError("dedupe_ttl_sec must be between 0 and 3600")
        self.interval = 1.0 / float(requests_per_host_per_sec)
        self.max_request_bytes = max_request_bytes
        self.dedupe_ttl_sec = float(dedupe_ttl_sec)
        self._lock = threading.Lock()
        self._last_host_request: dict[str, float] = defaultdict(float)
        self._host_interval: dict[str, float] = defaultdict(lambda: self.interval)
        self._host_blocked_until: dict[str, float] = defaultdict(float)
        self._seen: dict[str, float] = {}

    def build(self, value: dict[str, Any], *, source: str = "agent") -> HTTPRequest:
        if not isinstance(value, dict):
            raise ValueError("Request must be an object")
        if set(value) - {"method", "url", "headers", "body", "request_id", "identity_id"}:
            raise ValueError("Unknown request fields")
        body = value.get("body", b"")
        if isinstance(body, str):
            body = body.encode("utf-8")
        if not isinstance(body, bytes) or len(body) > self.max_request_bytes:
            raise ValueError("Request body must be bytes/text within the configured limit")
        headers = value.get("headers") or {}
        if not isinstance(headers, dict):
            raise ValueError("headers must be an object")
        return HTTPRequest(
            method=value.get("method", "GET"), url=value.get("url", ""),
            headers={str(k): str(v) for k, v in headers.items()},
            body=body, source=source,
            request_id=str(value["request_id"])[:128] if value.get("request_id") else None,
            identity_id=str(value["identity_id"])[:64] if value.get("identity_id") else None,
        )

    def validate_scope(self, request: HTTPRequest, scope_engine: Any,
                       expected_fingerprint: str | None = None) -> str:
        if expected_fingerprint and scope_engine.policy.fingerprint() != expected_fingerprint:
            raise PermissionError("Scope policy changed after the request was planned")
        return scope_engine.enforce_url(request.url, check_dns=True)

    def reserve(self, request: HTTPRequest, *, now: float | None = None) -> dict[str, Any]:
        """Reserve a request slot; callers must not send if duplicate is True."""
        now = time.monotonic() if now is None else float(now)
        with self._lock:
            expired = [key for key, stamp in self._seen.items()
                       if now - stamp > self.dedupe_ttl_sec]
            for key in expired:
                self._seen.pop(key, None)
            previous = self._seen.get(request.fingerprint)
            if previous is not None and self.dedupe_ttl_sec:
                return {"duplicate": True, "fingerprint": request.fingerprint,
                        "age_sec": round(max(0.0, now - previous), 3),
                        "retry_after_sec": round(max(0.0, self.dedupe_ttl_sec - (now - previous)), 3)}
            last = self._last_host_request[request.host]
            interval = self._host_interval[request.host]
            wait = max(0.0, interval - (now - last),
                       self._host_blocked_until[request.host] - now)
            self._last_host_request[request.host] = now + wait
            self._seen[request.fingerprint] = now
            return {"duplicate": False, "fingerprint": request.fingerprint,
                    "throttle_wait_sec": round(wait, 3)}

    def observe_response(self, host: str, *, status_code: int,
                         retry_after_seconds: float | None = None) -> dict[str, float]:
        """Adapt per-host pacing after 429/503 responses; never increases scan rate."""
        host = str(host).lower().rstrip(".")
        if not host or type(status_code) is not int or not 100 <= status_code <= 599:
            raise ValueError("Invalid host or status code")
        now = time.monotonic()
        with self._lock:
            current = self._host_interval[host]
            if status_code in {429, 503}:
                current = min(10.0, max(self.interval, current * 2.0))
                self._host_interval[host] = current
                if retry_after_seconds is not None:
                    delay = max(0.0, min(3600.0, float(retry_after_seconds)))
                    self._host_blocked_until[host] = max(self._host_blocked_until[host], now + delay)
            elif 200 <= status_code < 400:
                self._host_interval[host] = max(self.interval, current * 0.8)
            return {
                "interval_sec": round(self._host_interval[host], 3),
                "blocked_for_sec": round(max(0.0, self._host_blocked_until[host] - now), 3),
            }


    def forget(self, request: HTTPRequest) -> None:
        """Release duplicate reservation after a transport failure."""
        with self._lock:
            self._seen.pop(request.fingerprint, None)
