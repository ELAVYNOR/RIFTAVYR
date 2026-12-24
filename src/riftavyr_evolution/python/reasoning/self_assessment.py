"""Capability assessment: compare expected with observed capabilities and rank improvement opportunities with evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from context.code_index import callers_of, disconnected, duplicated, tests_for
from memory.store import MemoryStore

PRIOR_SUCCESS = 0.5


def load_expected(root: Path) -> list[dict[str, Any]]:
    return json.loads((root / "config" / "expected_capabilities.json").read_text(encoding="utf-8"))["capabilities"]


def assess_capabilities(root: Path, index: dict[str, Any]) -> list[dict[str, Any]]:
    report = []
    for cap in load_expected(root):
        modules = []
        for rel in cap["modules"]:
            info = index["files"].get(rel)
            modules.append({
                "module": rel, "present": info is not None, "parses": bool(info) and not info["syntax_error"],
                "connected": bool(info) and (bool(callers_of(index, rel)) or rel.endswith(("step2_cli.py",))),
                "tests": tests_for(index, rel) if info else [],
            })
        present = all(m["present"] for m in modules)
        connected = present and all(m["connected"] for m in modules)
        tested = present and all(m["tests"] for m in modules)
        status = "missing" if not present else "disconnected" if not connected else "untested" if not tested else "operational"
        report.append({"capability": cap["id"], "status": status, "modules": modules})
    return report


def _history_rate(memory: MemoryStore, kind: str) -> tuple[float, int]:
    hits = memory.search(kind, category="improvement_outcome", limit=10, min_relevance=0.3)
    outcomes = [h for h in hits if h["provenance"].get("kind") == kind]
    if not outcomes:
        return PRIOR_SUCCESS, 0
    wins = sum(1 for h in outcomes if h["provenance"].get("success"))
    return (wins + 1) / (len(outcomes) + 2), len(outcomes)


def _opportunity(kind: str, target: str, severity: float, benefit: float, complexity: float, evidence: list[str], memory: MemoryStore, why: str) -> dict[str, Any]:
    rate, history_n = _history_rate(memory, kind)
    uncertainty = round(1 / (1 + len(evidence) + history_n), 4)
    score = round(severity * benefit * (1 - 0.5 * complexity) * rate * (1 - uncertainty), 6)
    oid = "opp_" + hashlib.sha256(f"{kind}|{target}".encode()).hexdigest()[:16]
    return {"opportunity_id": oid, "kind": kind, "target": target, "why": why, "severity": severity, "expected_benefit": benefit, "complexity": complexity,
            "historical_success_rate": round(rate, 4), "history_samples": history_n, "uncertainty": uncertainty, "evidence": evidence[:10], "score": score}


def find_opportunities(root: Path, index: dict[str, Any], capabilities: list[dict[str, Any]], analyses: list[dict[str, Any]], memory: MemoryStore,
                       max_uncertainty: float = 0.6) -> dict[str, Any]:
    ops: list[dict[str, Any]] = []
    for cap in capabilities:
        if cap["status"] in ("missing", "disconnected", "untested"):
            sev = {"missing": 0.9, "disconnected": 0.7, "untested": 0.5}[cap["status"]]
            targets = [m["module"] for m in cap["modules"]]
            ops.append(_opportunity(f"capability_{cap['status']}", cap["capability"], sev, 0.7, 0.5 if cap["status"] != "missing" else 0.8,
                                    [f"cap:{cap['capability']}:{cap['status']}"] + [f"code:{t}" for t in targets], memory, f"capability {cap['capability']} is {cap['status']}"))
    dis = disconnected(index)
    for rel in dis["modules"][:10]:
        ops.append(_opportunity("disconnected_module", rel, 0.5, 0.5, 0.4, [f"code:{rel}"], memory, f"{rel} is imported by nothing"))
    for group in duplicated(index)[:5]:
        ops.append(_opportunity("duplicated_implementation", ",".join(group), 0.3, 0.3, 0.5, [f"code:{g}" for g in group], memory, "same public function name defined in several files"))
    for a in analyses:
        if a["occurrences"] >= 2 and a["cause"] != "cause_unknown" and a["confidence"] >= 0.5:
            sev = min(1.0, 0.4 + 0.1 * a["occurrences"] + (0.2 if a["distinct_runs"] >= 2 else 0))
            ops.append(_opportunity(f"repeated_{a['failure_category']}", f"{a['vuln_class']}@{a['stage_id']}:{a['cause']}", round(sev, 3), round(a["confidence"], 3),
                                    0.3 if a["failure_category"] in ("configuration", "rule_logic") else 0.6, a["supporting_evidence"] + [a["analysis_id"]], memory,
                                    f"{a['cause']} recurred {a['occurrences']} times across {a['distinct_runs']} runs"))
    ops.sort(key=lambda o: (-o["score"], o["opportunity_id"]))
    actionable = [o for o in ops if o["uncertainty"] <= max_uncertainty]
    deferred = [o for o in ops if o["uncertainty"] > max_uncertainty]
    return {"opportunities": actionable, "deferred_high_uncertainty": deferred}


def assess(root: Path, index: dict[str, Any], analyses: list[dict[str, Any]], memory: MemoryStore) -> dict[str, Any]:
    caps = assess_capabilities(root, index)
    counts: dict[str, int] = {}
    for c in caps:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    found = find_opportunities(root, index, caps, analyses, memory)
    return {"report_type": "r-aee-self-assessment-v1", "index_hash": index["root_hash"], "capabilities": caps, "status_counts": dict(sorted(counts.items())),
            "disconnected": disconnected(index), **found}
