from __future__ import annotations

from typing import Any

from ai_agent.engine.agent_engine.specialists.contracts import SCHEMA_VERSION


class ReviewerAgent:
    """Independent challenger. Has no tool access and cannot alter scope, policy or authoritative findings."""

    agent_id = "independent_reviewer"
    allowed_tools: frozenset[str] = frozenset()

    def review(self, result: dict[str, Any], task: dict[str, Any], known_evidence: set[str]) -> dict[str, Any]:
        reasons: list[str] = []
        verdict = "upheld"
        refs = set(result.get("evidence_refs") or [])
        if result["verdict"] == "supported":
            if not refs:
                verdict, reasons = "challenged", ["supported claim without evidence references"]
            elif not refs <= known_evidence:
                bad = sorted(refs - known_evidence)[:5]
                verdict, reasons = "challenged", [f"evidence references not found: {bad}"]
        if result["category"] != task["category"]:
            verdict, reasons = "challenged", ["category differs from the assigned task"]
        exploit = ((task.get("context") or {}).get("exploitation") or {}).get("status")
        if verdict == "upheld" and exploit:
            if result["verdict"] == "supported" and exploit == "false_positive":
                verdict, reasons = "disagreement", ["agent supports a finding that exploitation evidence disproved"]
            elif result["verdict"] == "unsupported" and exploit == "confirmed":
                verdict, reasons = "disagreement", ["agent rejects a finding confirmed by exploitation evidence"]
        if not reasons:
            reasons = ["claim consistent with referenced evidence"]
        return {"schema_version": SCHEMA_VERSION, "task_id": result["task_id"], "agent_id": result["agent_id"],
                "reviewer": self.agent_id, "verdict": verdict, "reasons": reasons,
                "requires_human_review": verdict == "disagreement"}
