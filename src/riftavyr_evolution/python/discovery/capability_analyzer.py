"""Capability analyzer distinguishing unavailable, unsupported, untested, failed, and negative states."""

from __future__ import annotations

from typing import Any

from discovery.pattern_miner import assert_no_holdout_leakage

CAPABILITY_STATES = (
    "unavailable_tool",
    "unsupported_feature",
    "untested_feature",
    "failed_execution",
    "negative_finding",
    "verified_active",
)


def analyze_capabilities(
    observations: list[dict[str, Any]],
    registered_capabilities: list[dict[str, Any]],
    holdout_percent: int = 20,
) -> list[dict[str, Any]]:
    """Classify each registered capability/strategy into an explicit operational state."""
    assert_no_holdout_leakage(observations, holdout_percent=holdout_percent)

    by_cap_id: dict[str, list[dict[str, Any]]] = {}
    for obs in observations:
        sid = obs.get("strategy_id", "")
        comp = obs.get("component", "")
        if sid:
            by_cap_id.setdefault(sid, []).append(obs)
        if comp:
            by_cap_id.setdefault(comp, []).append(obs)

    assessments: list[dict[str, Any]] = []
    for cap in sorted(registered_capabilities, key=lambda x: x.get("id", "")):
        cap_id = cap["id"]
        supported = bool(cap.get("supported", True))
        tool_available = bool(cap.get("tool_available", True))
        matched = by_cap_id.get(cap_id, [])

        degraded_events = [x for x in matched if x.get("status") == "degraded"]
        success_events = [x for x in matched if x.get("status") == "success"]
        failed_events = [x for x in matched if x.get("status") in ("failed", "incomplete")]
        negative_events = [x for x in matched if x.get("negative_evidence")]

        if not tool_available or (degraded_events and not success_events):
            state = "unavailable_tool"
            reason = "Required worker or tool reported unavailable/degraded"
        elif not supported:
            state = "unsupported_feature"
            reason = "Capability marked unsupported in current platform environment"
        elif len(matched) == 0:
            state = "untested_feature"
            reason = "Zero verified observations recorded for this capability"
        elif len(success_events) == 0 and len(failed_events) > 0:
            state = "failed_execution"
            reason = f"All {len(failed_events)} observed executions failed or were incomplete"
        elif len(negative_events) > 0 and len(success_events) > 0:
            state = "negative_finding"
            reason = f"Mixed outcomes with {len(negative_events)} negative-evidence observations"
        else:
            state = "verified_active"
            reason = f"Observed {len(success_events)} successful executions"

        assessments.append(
            {
                "capability_id": cap_id,
                "state": state,
                "reason": reason,
                "observation_count": len(matched),
                "success_count": len(success_events),
                "failure_count": len(failed_events),
                "negative_evidence_count": len(negative_events),
            }
        )

    return assessments
