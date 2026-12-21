"""One-command benchmark scoring harness (Step 4.1).

Loads labelled cases from tests/benchmark_config.json and scores supplied
findings without contacting any target. Results are stored per run.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONFIG_PATH = Path(__file__).resolve().parents[3] / "tests" / "benchmark_config.json"
RESULTS_DIR = Path("output/bench/results")

_WEIGHTS = {"recall": 0.35, "precision": 0.25, "class_coverage": 0.15, "evidence_quality": 0.15, "cost_speed": 0.10}


@dataclass
class LabResult:
    manifest_id: str
    recall: float
    precision: float
    classes_confirmed: set[str] = field(default_factory=set)
    evidence_quality_rate: float = 0.0
    within_budget: bool = False
    cost_usd: float | None = None
    duration_sec: float | None = None
    false_positives: list[str] = field(default_factory=list)
    missed: list[str] = field(default_factory=list)
    decoy_hits: list[str] = field(default_factory=list)


def load_manifests() -> list[dict]:
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    manifests = config["manifests"]
    if not isinstance(manifests, dict) or not all(isinstance(value, dict) for value in manifests.values()):
        raise ValueError(f"{CONFIG_PATH} must contain a 'manifests' object")
    return [manifests[key] for key in sorted(manifests)]


def score_lab_run(manifest: dict, confirmed_findings: list[dict], *,
                  cost_usd: float | None = None, duration_sec: float | None = None,
                  budget_usd: float = 10.0, time_limit_sec: float = 3600.0) -> LabResult:
    expected = {row["id"]: row for row in manifest.get("expected_findings", [])}
    decoys = list(manifest.get("decoys", []))
    matched: set[str] = set()
    false_positives: list[str] = []
    classes_confirmed: set[str] = set()
    evidence_ok = 0
    decoy_hits: list[str] = []
    for finding in confirmed_findings:
        if not isinstance(finding, dict):
            false_positives.append("?")
            continue
        hit = next(
            (eid for eid, row in expected.items() if eid not in matched
             and row["category"] == finding.get("category")
             and row["endpoint_contains"] in (finding.get("endpoint") or "")
             and row.get("title_contains", "").casefold() in str(finding.get("title") or "").casefold()),
            None,
        )
        if hit:
            matched.add(hit)
            classes_confirmed.add(finding["category"])
            if finding.get("metadata", {}).get("verification_proof", {}).get("evidence_refs"):
                evidence_ok += 1
        else:
            decoy = next((row for row in decoys
                          if row.get("endpoint_contains", "") in str(finding.get("endpoint") or "")), None)
            fid = str(finding.get("finding_id", "?"))
            false_positives.append(fid)
            if decoy:
                decoy_hits.append(str(decoy.get("id", "?")))
    missed = [eid for eid in expected if eid not in matched]
    recall = len(matched) / len(expected) if expected else 1.0
    precision = len(matched) / (len(matched) + len(false_positives)) if (matched or false_positives) else 1.0
    evidence_quality_rate = evidence_ok / len(matched) if matched else 1.0
    return LabResult(
        manifest_id=manifest["benchmark"], recall=recall, precision=precision,
        classes_confirmed=classes_confirmed, evidence_quality_rate=evidence_quality_rate,
        within_budget=(cost_usd is not None and cost_usd <= budget_usd
                       and duration_sec is not None and duration_sec <= time_limit_sec),
        cost_usd=cost_usd, duration_sec=duration_sec,
        false_positives=false_positives, missed=missed, decoy_hits=decoy_hits,
    )


def aggregate_finding_score(results: list[LabResult], *, budget_usd: float, time_limit_sec: float) -> dict[str, Any]:
    recall = sum(r.recall for r in results) / len(results) if results else 0.0
    precision = sum(r.precision for r in results) / len(results) if results else 0.0
    classes = set().union(*(r.classes_confirmed for r in results)) if results else set()
    class_coverage = min(1.0, len(classes) / 12)
    evidence_quality = sum(r.evidence_quality_rate for r in results) / len(results) if results else 0.0
    within_budget = all(
        r.within_budget and r.cost_usd is not None and r.duration_sec is not None
        and r.cost_usd <= budget_usd and r.duration_sec <= time_limit_sec for r in results
    )
    parts = {
        "recall": recall * 10, "precision": precision * 10 if precision >= 0.95 else precision * 8,
        "class_coverage": class_coverage * 10, "evidence_quality": evidence_quality * 10,
        "cost_speed": 10.0 if within_budget else 4.0,
    }
    weighted = sum(parts[k] * _WEIGHTS[k] for k in _WEIGHTS)
    return {"score": round(weighted, 2), "parts": parts, "classes_confirmed": sorted(classes)}


def run_scorecard(confirmed_findings_by_manifest: dict[str, list[dict]], *, budget_usd: float = 10.0, time_limit_sec: float = 3600.0) -> dict[str, Any]:
    manifests = load_manifests()
    results = []
    for manifest in manifests:
        raw = confirmed_findings_by_manifest.get(manifest["benchmark"], [])
        if isinstance(raw, dict):
            findings = raw.get("confirmed_findings", raw.get("findings", []))
            cost = raw.get("cost_usd")
            duration = raw.get("duration_sec")
        else:
            findings, cost, duration = raw, None, None
        if not isinstance(findings, list):
            findings = []
        results.append(score_lab_run(
            manifest, findings,
            cost_usd=cost if isinstance(cost, int | float) else None,
            duration_sec=duration if isinstance(duration, int | float) else None,
            budget_usd=budget_usd, time_limit_sec=time_limit_sec,
        ))
    finding_score = aggregate_finding_score(results, budget_usd=budget_usd, time_limit_sec=time_limit_sec)
    scorecard = {
        "generated_at": time.time(),
        "finding_score": finding_score,
        "per_lab": [vars(r) | {"classes_confirmed": sorted(r.classes_confirmed)} for r in results],
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = RESULTS_DIR / f"scorecard-{int(time.time())}.json"
    out_path.write_text(json.dumps(scorecard, indent=2, default=str))
    return scorecard
