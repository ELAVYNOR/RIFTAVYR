"""Step 3 (8-step roadmap): explicit nine-phase SAST workflow over existing modules.

Phases 1-8 map to existing functions used by session.run_agentic_analysis
(inventory -> per-file source/sink -> architecture/call-graph/trust -> hypotheses
-> research/enrich -> independent review). This module adds the phase registry,
phase 9 (root-cause dedup + risk calibration) and runtime correlation (3.5):
a source hypothesis is never confirmed as a runtime vulnerability on code alone.
"""
from __future__ import annotations

from typing import Any

PHASES = ("repository_reconnaissance", "vulnerability_triage", "architecture_analysis",
          "threat_modeling", "source_to_sink_research", "hypothesis_planning",
          "independent_confirmation", "critic_review", "deduplication_and_risk_calibration")

# framework intelligence already detected in repository_inventory.FRAMEWORKS
FRAMEWORK_HINTS = {"fastapi": "route decorators + Depends auth", "flask": "route decorators + request",
                   "django": "urls/views + ORM", "express": "app/router handlers", "react": "frontend fetch/axios"}


def _root_cause(h: dict[str, Any]) -> tuple:
    flow = h.get("flow") or {}
    return (h.get("file"), h.get("line"), flow.get("sink_type") or h.get("category"), h.get("category"))


def dedupe_and_calibrate(hypotheses: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Phase 9: merge duplicate root causes (keeping all hypothesis IDs), calibrate confidence."""
    best: dict[tuple, dict[str, Any]] = {}
    for h in hypotheses:
        key, cur = _root_cause(h), best.get(_root_cause(h))
        if cur is None:
            best[key] = {**h, "duplicate_ids": []}
        else:
            cur["duplicate_ids"].append(h.get("id") or h.get("hypothesis_id", ""))
            if h.get("status") == "accepted":
                cur["status"] = "accepted"
    out = []
    for h in best.values():
        conf = float(h.get("confidence", 0.5))
        if h.get("status") == "accepted" and (h.get("flow") or {}).get("reachable"):
            conf = min(1.0, conf + 0.1)          # traced + reviewed + reachable
        elif h.get("status") != "accepted":
            conf = min(conf, 0.5)                  # unaccepted hypotheses stay low-confidence
        out.append({**h, "confidence": round(conf, 3), "phase": PHASES[-1]})
    return out


def correlate_runtime(hypotheses: list[dict[str, Any]], runtime_routes: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Mark normalized source/runtime route matches; never treat correlation as proof."""
    from security_analyzer.integrations.sast.agentic.route_analysis import route_key

    seen: set[tuple[str, str]] = set()
    for row in runtime_routes or []:
        if not isinstance(row, dict):
            continue
        path = str(row.get("path") or row.get("route") or "")
        if not path:
            continue
        method = str(row.get("method") or "GET").upper()
        seen.add((method, route_key(path)))
    out = []
    for hypothesis in hypotheses:
        route = str(hypothesis.get("route") or hypothesis.get("endpoint") or "")
        method = str(hypothesis.get("method") or "GET").upper()
        path = route.split(" ", 1)[-1] if " " in route else route
        correlated = bool(seen) and (method, route_key(path)) in seen
        out.append({
            **hypothesis,
            "runtime_correlated": correlated,
            "runtime_status": "runtime_correlated" if correlated else "source_only",
        })
    return out
