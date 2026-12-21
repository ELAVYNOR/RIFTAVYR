"""Model reasoning combined with deterministic rules, memory, grounding checks and calibrated confidence."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from pathlib import Path
from typing import Any

from ai.prompts import build_request
from ai.router import ModelRouter
from context.assembler import assemble, load_executions, repeat_counts
from memory.store import MemoryStore
from reasoning.failure_taxonomy import CAUSES, UNKNOWN

CATEGORY = {
    "timing_too_short": "resource_or_timing", "stage_skipped_or_crashed": "integration_or_execution", "state_auth_missing": "configuration",
    "no_probe_sent": "incomplete_capability", "wrong_probe": "probe_logic", "probe_blocked": "probe_logic", "blind_no_visible_output": "incomplete_capability",
    "second_order_trigger_missing": "incomplete_capability", "duplicate_suppression_too_aggressive": "configuration",
    "response_not_recognized": "rule_logic", "weak_signal_trusted": "rule_logic", "reflection_mistaken_for_execution": "rule_logic",
    "generic_error_page": "rule_logic", "shared_template_noise": "rule_logic", "confidence_too_high_for_evidence": "configuration",
    UNKNOWN: "unknown",
}
PREVIOUSLY_SEEN = 0.8


def group_rows(rows: list[dict[str, Any]]) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        groups[(r["cause"], r["vuln_class"], r["stage_id"])].append(r)
    return dict(sorted(groups.items()))


def reconcile(rule: dict[str, Any], model: dict[str, Any] | None, grounded: bool, occurrences: int) -> dict[str, Any]:
    cap = round(1 - 1 / (occurrences + 1), 6)
    if model is None:
        return {"cause": rule["cause"], "confidence": round(min(rule["confidence"], max(cap, 0.5)), 4), "decision": "rule_only", "classification": "contributing_factor", "disputed": False}
    m_cause, m_conf = model["cause"], float(model["confidence"])
    valid = m_cause in CAUSES
    if not grounded or not valid:
        return {"cause": rule["cause"], "confidence": round(min(rule["confidence"], max(cap, 0.5)), 4), "decision": "model_unsupported", "classification": "contributing_factor", "disputed": False}
    if m_cause == rule["cause"]:
        conf = round(min(0.5 * rule["confidence"] + 0.5 * m_conf, max(cap, 0.5)), 4)
        return {"cause": rule["cause"], "confidence": conf, "decision": "agreement", "classification": model["classification"], "disputed": False}
    if m_conf >= rule["confidence"] + 0.15 and m_conf >= 0.7:
        return {"cause": m_cause, "confidence": round(min(m_conf - 0.1, max(cap, 0.5)), 4), "decision": "model_override", "classification": model["classification"], "disputed": True}
    return {"cause": rule["cause"], "confidence": round(rule["confidence"] - 0.05, 4), "decision": "rule_kept_disputed", "classification": "contributing_factor", "disputed": True}


def reason_over(root: Path, db_path: str | Path, rows: list[dict[str, Any]], router: ModelRouter, memory: MemoryStore, index: dict[str, Any] | None,
                budget_tokens: int = 3000) -> list[dict[str, Any]]:
    executions = load_executions(db_path)
    analyses: list[dict[str, Any]] = []
    for (cause, cls, stage), members in group_rows(rows).items():
        info = CAUSES.get(cause, CAUSES[UNKNOWN])
        counts = repeat_counts(db_path, cause, cls, stage)
        rule = {"cause": cause, "confidence": round(sum(m["confidence"] for m in members) / len(members), 4), "rule": members[0]["rule"]}
        ctx = assemble(root, {"cause": cause, "vuln_class": cls, "stage_id": stage}, members, executions, memory, index, budget_tokens, info["artifact"])
        ctx.update(rule_diagnosis=rule, repeat_count=counts["occurrences"], distinct_runs=counts["distinct_runs"], allowed_causes=sorted(CAUSES))
        request = build_request("root_cause", ctx, "Classify this recurring scanner failure as symptom, contributing_factor or root_cause and name the cause.")
        resp = router.call(request)
        parsed = resp.parsed if resp.ok else None
        grounding = (parsed or {}).get("_grounding", {"supported": False, "invalid_refs": [], "valid_refs": []})
        final = reconcile(rule, parsed, bool(grounding["supported"]), counts["occurrences"])
        previously_seen = memory.search(f"{cause} {cls} {stage}", category="failure_pattern", vuln_class=cls, limit=1)
        seen_before = bool(previously_seen and previously_seen[0]["similarity"] >= PREVIOUSLY_SEEN)
        supporting = grounding["valid_refs"] if parsed else [f"ev:{m['id']}" for m in members[:5]]
        analysis = {
            "analysis_id": "",
            "cause": final["cause"], "rule_cause": cause, "model_cause": (parsed or {}).get("cause"), "confidence": final["confidence"],
            "classification": final["classification"], "decision": final["decision"], "disputed": final["disputed"],
            "failure_category": CATEGORY.get(final["cause"], "unknown"), "vuln_class": cls, "stage_id": stage,
            "occurrences": counts["occurrences"], "distinct_runs": counts["distinct_runs"], "previously_seen": seen_before,
            "supporting_evidence": supporting, "contradicting_evidence": (parsed or {}).get("contradicting_refs", []),
            "alternatives": (parsed or {}).get("alternatives", []),
            "falsification_test": (parsed or {}).get("falsification_test") or f"A run with stage {stage} healthy and class {cls} still missed would contradict {final['cause']}.",
            "verified": False, "provenance": resp.provenance() if resp.ok else {"provider": "none", "error": resp.error},
            "context_tokens": ctx["tokens"], "root_cause_ids": [m["id"] for m in members],
        }
        analysis["analysis_id"] = "an_" + hashlib.sha256(f"{cause}|{cls}|{stage}|{final['cause']}".encode()).hexdigest()[:16]
        analyses.append(analysis)
        if final["decision"] in ("agreement", "model_override") and grounding["supported"]:
            memory.remember("successful_reasoning", f"{final['cause']} explains {cls} failures at {stage}: {analysis['falsification_test']}", vuln_class=cls,
                            stage_id=stage, cause=final["cause"], confidence=final["confidence"], provenance=analysis["provenance"])
        memory.remember("failure_pattern", f"{cls} at {stage} fails with {final['cause']} ({counts['occurrences']} occurrences)", vuln_class=cls, stage_id=stage,
                        cause=final["cause"], confidence=final["confidence"], provenance={"root_cause_ids": analysis["root_cause_ids"][:20]})
    return analyses
