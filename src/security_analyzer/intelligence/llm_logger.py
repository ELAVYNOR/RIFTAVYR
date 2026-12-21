"""Privacy-minimized, scan-scoped LLM audit and decision logging.

Provider retry, budgets and cost accounting are owned by AI Agent.
"""
from __future__ import annotations

import hashlib
import json
import math
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class LLMRequestEvent:
    call_id: str
    scan_id: str
    agent_id: str
    provider: str
    model: str
    outcome: str
    started_at: str
    duration_ms: int
    input_tokens: int
    output_tokens: int
    total_tokens: int
    cost_usd: float | None
    attempt: int
    error_type: str | None = None
    error_summary: str | None = None


class LLMRequestLogger:
    """Records metadata and provider usage only; prompt/completion bodies are never stored."""
    def __init__(self, workspace) -> None:
        if workspace is None or not workspace.scan_id:
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace

    def record(self, *, agent_id: str, provider: str, model: str, outcome: str,
               duration_ms: int, input_tokens: int = 0, output_tokens: int = 0,
               cost_usd: float | None = None, attempt: int = 1,
               error: BaseException | None = None) -> LLMRequestEvent:
        for name, value in (("agent_id", agent_id), ("provider", provider), ("model", model)):
            if not isinstance(value, str) or not value.strip() or len(value) > 200:
                raise ValueError(f"invalid {name}")
        counters = (duration_ms, input_tokens, output_tokens, attempt)
        if outcome not in {"success", "error"} or any(type(v) is not int or v < 0 for v in counters):
            raise ValueError("invalid LLM event counters")
        if attempt < 1:
            raise ValueError("attempt must be at least 1")
        if cost_usd is not None and (not math.isfinite(cost_usd) or cost_usd < 0):
            raise ValueError("cost_usd must be finite and non-negative")
        event = LLMRequestEvent(
            uuid.uuid4().hex, self.workspace.scan_id, agent_id, provider, model, outcome,
            datetime.now(UTC).isoformat(), duration_ms, input_tokens, output_tokens,
            input_tokens + output_tokens, cost_usd, attempt,
            type(error).__name__ if error else None,
            "Provider error details omitted for privacy" if error else None,
        )
        payload = asdict(event)
        self.workspace.append_jsonl("agent_runtime/llm_requests.jsonl", payload)
        return event

    def usage_summary(self) -> dict[str, Any]:
        path = self.workspace.resolve_path("agent_runtime/llm_requests.jsonl")
        totals = {"calls": 0, "successes": 0, "errors": 0, "input_tokens": 0,
                  "output_tokens": 0, "total_tokens": 0, "cost_usd": 0.0}
        if not path.exists():
            return totals
        with path.open("r", encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                if row.get("scan_id") != self.workspace.scan_id:
                    continue
                totals["calls"] += 1
                totals["successes" if row["outcome"] == "success" else "errors"] += 1
                for key in ("input_tokens", "output_tokens", "total_tokens"):
                    totals[key] += int(row.get(key, 0))
                totals["cost_usd"] += float(row.get("cost_usd") or 0.0)
        totals["cost_usd"] = round(totals["cost_usd"], 8)
        return totals


@dataclass(frozen=True, slots=True)
class AIDecisionEvent:
    decision_id: str
    scan_id: str
    stage: str
    purpose: str
    finding_id: str | None
    call_id: str
    prompt_hash: str
    redacted_input_summary: str
    decision: str
    evidence_ids: tuple[str, ...]
    created_at: str


class AIDecisionLogger:
    """Persist decision metadata without retaining raw prompts or completions."""

    def __init__(self, workspace) -> None:
        if workspace is None or not workspace.scan_id:
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace

    def record_decision(self, *, stage: str, purpose: str, call_id: str,
                        prompt_text: str, redacted_input_summary: str,
                        decision: str, evidence_ids: list[str],
                        finding_id: str | None = None) -> AIDecisionEvent:
        from security_analyzer.qito_client import redact_secrets

        event = AIDecisionEvent(
            decision_id=uuid.uuid4().hex, scan_id=self.workspace.scan_id,
            stage=stage[:128], purpose=purpose[:128], finding_id=finding_id,
            call_id=call_id[:128],
            prompt_hash=hashlib.sha256(prompt_text.encode("utf-8", "replace")).hexdigest()[:32],
            redacted_input_summary=redact_secrets(redacted_input_summary)[:2000],
            decision=redact_secrets(decision)[:4000],
            evidence_ids=tuple(dict.fromkeys(str(e)[:128] for e in evidence_ids if e)),
            created_at=datetime.now(UTC).isoformat(),
        )
        self.workspace.append_jsonl("agent_runtime/ai_decisions.jsonl", asdict(event))
        return event

    def decision_trail_for_finding(self, finding_id: str) -> list[dict[str, Any]]:
        path = self.workspace.resolve_path("agent_runtime/ai_decisions.jsonl")
        if not path.exists():
            return []
        result: list[dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row.get("scan_id") == self.workspace.scan_id and row.get("finding_id") == finding_id:
                    result.append(row)
        return result
