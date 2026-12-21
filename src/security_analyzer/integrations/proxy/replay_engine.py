"""Governed replay orchestration over RIFTAVYR's trusted egress proxy."""
from __future__ import annotations

import hashlib
import time
from typing import Any

from security_analyzer.integrations.proxy.http_models import HTTPRequest, HTTPResponse
from security_analyzer.integrations.proxy.request_engine import RequestEngine
from security_analyzer.integrations.proxy.response_analyzer import ResponseAnalyzer
from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.utils.request_safety import is_destructive_request


class ReplayEngine:
    """Replays captured or constructed requests without direct-network fallback."""

    def __init__(self, transport=None, *, request_engine: RequestEngine | None = None,
                 response_analyzer: ResponseAnalyzer | None = None,
                 timeout_sec: int = 30, max_response_bytes: int = 128 * 1024,
                 assessment_mode: str = "active") -> None:
        from security_analyzer.integrations.proxy.replay import ScopeProxyReplayTransport
        self.transport = transport or ScopeProxyReplayTransport(
            timeout_sec=timeout_sec, max_response_bytes=max_response_bytes
        )
        self.requests = request_engine or RequestEngine()
        self.responses = response_analyzer or ResponseAnalyzer()
        self.assessment_mode = get_assessment_mode({"assessment": {"mode": assessment_mode}})

    def replay(self, request: HTTPRequest, *, scope_engine: Any,
               scope_fingerprint: str, approved_state_change: bool = False,
               deduplicate: bool = True) -> dict[str, Any]:
        self.requests.validate_scope(request, scope_engine, scope_fingerprint)
        state_changing = is_destructive_request(request.url, method=request.method)
        if state_changing and self.assessment_mode == "active":
            raise PermissionError("State-changing replay is blocked while assessment.mode=active")
        if state_changing and not approved_state_change:
            raise PermissionError("State-changing replay requires exact human approval")
        reservation = self.requests.reserve(request)
        if deduplicate and reservation["duplicate"]:
            return {"status": "suppressed_duplicate", "reservation": reservation,
                    "request": request.to_dict()}
        if reservation.get("throttle_wait_sec", 0):
            time.sleep(min(reservation["throttle_wait_sec"], 10.0))
        # Re-check scope immediately before network dispatch.
        self.requests.validate_scope(request, scope_engine, scope_fingerprint)
        started = time.monotonic()
        try:
            result = self.transport.send(
                method=request.method, url=request.url, headers=dict(request.headers),
                body=request.body,
            )
        except Exception:
            self.requests.forget(request)
            raise
        elapsed = int((time.monotonic() - started) * 1000)
        raw_body = result.get("body", b"")
        if not isinstance(raw_body, bytes):
            raw_body = bytes(raw_body)
        response = HTTPResponse(
            status_code=int(result["status_code"]),
            headers={str(k): str(v) for k, v in (result.get("headers") or {}).items()},
            body=raw_body[:1024 * 1024], elapsed_ms=elapsed,
            truncated=bool(result.get("body_truncated")) or len(raw_body) > 1024 * 1024,
        )
        analysis = self.responses.analyze(
            request, response, scope_check=lambda url: scope_engine.enforce_url(url, check_dns=True)
        )
        pacing = self.requests.observe_response(
            request.host, status_code=response.status_code,
            retry_after_seconds=analysis.rate_limit.get("retry_after_seconds"),
        )
        return {
            "status": "succeeded", "reservation": reservation,
            "request": request.to_dict(), "response": response.to_dict(),
            "analysis": analysis.to_dict(), "host_pacing": pacing,
            "response_body_sha256": hashlib.sha256(response.body).hexdigest(),
        }
