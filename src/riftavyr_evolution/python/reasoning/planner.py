"""Traceable improvement plans with competing strategies compared by historical outcome, risk and evidence."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from ai.prompts import build_request
from ai.router import ModelRouter
from memory.store import MemoryStore
from reasoning.hypothesis_builder import build_hypotheses

STRATEGIES = {
    "conservative": {"risk": 0.2, "gain": 0.4, "description": "smallest change that touches one artifact"},
    "targeted": {"risk": 0.4, "gain": 0.7, "description": "change the diagnosed rule, threshold or probe for the affected class and stage"},
    "structural": {"risk": 0.7, "gain": 0.9, "description": "refactor the owning component"},
}
MAX_ITEMS = 5


def _strategy_scores(memory: MemoryStore, opportunity: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for name, spec in STRATEGIES.items():
        hits = memory.search(f"{opportunity['kind']} {name}", category="improvement_outcome", limit=10, min_relevance=0.3)
        mine = [h for h in hits if h["provenance"].get("strategy") == name]
        rate = (sum(1 for h in mine if h["provenance"].get("success")) + 1) / (len(mine) + 2)
        rejected = any(h["provenance"].get("success") is False for h in mine) and len(mine) >= 3 and rate < 0.3
        score = round(spec["gain"] * (1 - spec["risk"]) * rate * (0.3 if rejected else 1.0) * (1 - opportunity["uncertainty"]), 6)
        out.append({"strategy": name, **spec, "historical_success_rate": round(rate, 4), "history_samples": len(mine), "score": score, "previously_failed": rejected})
    out.sort(key=lambda s: (-s["score"], s["strategy"]))
    return out


def build_plan(root: Path, assessment: dict[str, Any], analyses: list[dict[str, Any]], memory: MemoryStore, router: ModelRouter | None, failed_ids: set[str]) -> dict[str, Any]:
    diagnoses = [{"cause": a["cause"], "confidence": a["confidence"], "vuln_class": a["vuln_class"], "stage_id": a["stage_id"], "ref_id": "", "finding_id": r}
                 for a in analyses for r in a["root_cause_ids"][:1] * max(1, min(a["occurrences"], 50))]
    rejected = {h["hypothesis_id"] for h in build_hypotheses(diagnoses) if memory.was_rejected(h["hypothesis_id"])}
    hypotheses = build_hypotheses(diagnoses, failed_ids=failed_ids | rejected)
    by_key = {(h["vuln_class"], h["stage_id"], h["cause"]): h for h in hypotheses}
    items = []
    for opp in assessment["opportunities"][:MAX_ITEMS]:
        strategies = _strategy_scores(memory, opp)
        hypothesis = None
        if opp["kind"].startswith("repeated_"):
            cls_stage, _, cause = opp["target"].rpartition(":")
            cls, _, stage = cls_stage.partition("@")
            hypothesis = by_key.get((cls, stage, cause))
        chosen = strategies[0]
        items.append({
            "opportunity_id": opp["opportunity_id"], "kind": opp["kind"], "target": opp["target"], "why": opp["why"],
            "hypothesis_id": hypothesis["hypothesis_id"] if hypothesis else None,
            "expected_behavior": hypothesis["expected_improvement"] if hypothesis else {"metric": "capability_status", "direction": "increase"},
            "falsification_test": hypothesis["falsification_test"] if hypothesis else "The capability status must become operational and its tests must pass.",
            "alternatives": strategies, "selected_strategy": chosen["strategy"], "selection_reason": f"highest score {chosen['score']} among {len(strategies)} strategies",
            "priority_score": opp["score"], "uncertainty": opp["uncertainty"], "confidence": round(1 - opp["uncertainty"], 4),
            "trace": {"evidence": opp["evidence"], "analysis_ids": [a["analysis_id"] for a in analyses if a["analysis_id"] in opp["evidence"]],
                      "root_cause_ids": sorted({r for a in analyses if a["analysis_id"] in opp["evidence"] for r in a["root_cause_ids"]})[:50]},
        })
    plan: dict[str, Any] = {"plan_type": "r-aee-improvement-plan-v1", "index_hash": assessment["index_hash"], "items": items,
                            "excluded_hypotheses": sorted(failed_ids | rejected), "deferred": [o["opportunity_id"] for o in assessment["deferred_high_uncertainty"]]}
    plan["review"] = _review(router, items) if router else {"status": "skipped"}
    plan["plan_id"] = "plan_" + hashlib.sha256(json.dumps({k: v for k, v in plan.items() if k != "review"}, sort_keys=True).encode()).hexdigest()[:16]
    return plan


def _review(router: ModelRouter, items: list[dict[str, Any]]) -> dict[str, Any]:
    ids = [e for i in items for e in i["trace"]["evidence"]][:40]
    ctx = {"items": [{"id": i["opportunity_id"], "text": f"{i['kind']} {i['target']}: {i['why']}"} for i in items], "evidence_ids": ids}
    resp = router.call(build_request("plan_review", ctx, "Review this plan for unsupported claims and regression risk.", max_tokens=600))
    if not resp.ok:
        return {"status": "unavailable", "error": resp.error}
    parsed = resp.parsed or {}
    return {"status": "reviewed", "approved": bool(parsed.get("approved")) and parsed["_grounding"]["supported"], "concerns": parsed.get("concerns", []),
            "grounded": parsed["_grounding"]["supported"], "provenance": resp.provenance()}


def write_plan(root: Path, plan: dict[str, Any]) -> Path:
    out = root / "state" / "plans" / f"{plan['plan_id']}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, out)
    return out
