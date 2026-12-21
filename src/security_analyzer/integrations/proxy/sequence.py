"""Bounded sequential replay for explicitly approved application workflows."""
from __future__ import annotations

from typing import Any

from security_analyzer.integrations.proxy.http_models import HTTPRequest
from security_analyzer.integrations.proxy.replay_engine import ReplayEngine


class ReplaySequenceEngine:
    def __init__(self, replay_engine: ReplayEngine | None = None, *, max_steps: int = 20,
                 assessment_mode: str | None = None) -> None:
        if type(max_steps) is not int or not 1 <= max_steps <= 50:
            raise ValueError("max_steps must be between 1 and 50")
        self.replay_engine = replay_engine or ReplayEngine(assessment_mode=assessment_mode or "active")
        self.max_steps = max_steps
        if (replay_engine is not None and assessment_mode is not None
                and replay_engine.assessment_mode != assessment_mode):
            raise ValueError("sequence and replay engine assessment modes must match")

    def execute(self, requests: list[HTTPRequest], *, scope_engine: Any,
                scope_fingerprint: str, approved_state_change: bool = False,
                stop_on_error: bool = True) -> dict[str, Any]:
        if not isinstance(requests, list) or not requests or len(requests) > self.max_steps:
            raise ValueError(f"Sequence must contain 1 to {self.max_steps} requests")
        results = []
        for index, request in enumerate(requests):
            if not isinstance(request, HTTPRequest):
                raise ValueError("Every sequence item must be an HTTPRequest")
            scope_engine.enforce_url(request.url, check_dns=True)
            result = self.replay_engine.replay(
                request, scope_engine=scope_engine,
                scope_fingerprint=scope_fingerprint,
                approved_state_change=approved_state_change,
            )
            results.append({"index": index, "result": result})
            status = result.get("response", {}).get("status_code")
            if stop_on_error and (result.get("status") != "succeeded" or
                                  (isinstance(status, int) and status >= 400)):
                break
        return {
            "status": "completed" if len(results) == len(requests) else "stopped",
            "steps_requested": len(requests), "steps_executed": len(results),
            "results": results,
        }
