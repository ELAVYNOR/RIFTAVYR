"""Offline replay of recorded scan results under a candidate artifact.

Only changes that can be evaluated from recorded findings are replayed (confidence cut-offs and disabled rules).
Candidates that need new probes return status 'needs_live_analyzer'. No numbers are invented for them.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evaluation.corpus_loader import iter_cases, load_manifest
from evaluation.metrics_v2 import aggregate
from ingest.ground_truth_matcher import match_case
from ingest.result_ingestor import normalize_ground_truth, normalize_scan_result


def _filter(scan: dict[str, Any], cutoffs: dict[str, float], disabled_classes: set[str]) -> dict[str, Any]:
    kept = [
        finding for finding in scan["findings"]
        if finding["vuln_class"] not in disabled_classes
        and finding["confidence"] >= cutoffs.get(finding["vuln_class"], cutoffs.get("*", 0.0))
    ]
    return {**scan, "findings": kept}


def candidate_to_filter(
    candidate: dict[str, Any] | None, state_rules: list[dict[str, Any]]
) -> tuple[dict[str, float], set[str]] | None:
    """Return (cutoffs, disabled_classes) or None when the candidate cannot be replayed offline."""
    if candidate is None:
        return {}, set()
    artifact = candidate["artifact_type"]
    if artifact == "threshold" and "confidence_cutoff" in candidate["after"]:
        return {"*": float(candidate["after"]["confidence_cutoff"])}, set()
    if artifact == "rule" and candidate["mutation"] in ("tighten", "remove"):
        cutoffs: dict[str, float] = {}
        disabled: set[str] = set()
        by_class: dict[str, list[dict[str, Any]]] = {}
        for rule in candidate["after"]:
            by_class.setdefault(rule["class"], []).append(rule)
        for vuln_class, rules in by_class.items():
            enabled = [rule for rule in rules if rule["enabled"]]
            if not enabled:
                disabled.add(vuln_class)
            else:
                cutoffs[vuln_class] = min(rule["min_confidence"] for rule in enabled)
        return cutoffs, disabled
    return None


def evaluate(root: Path, candidate: dict[str, Any] | None, split: str = "holdout") -> dict[str, Any]:
    if split not in ("train", "holdout", "all"):
        raise ValueError("split must be train, holdout, or all")
    plan = candidate_to_filter(candidate, [])
    if plan is None:
        return {"status": "needs_live_analyzer", "metrics": None}
    cutoffs, disabled = plan
    manifest = load_manifest(root)
    outcomes: list[dict[str, Any]] = []
    for case in iter_cases(root, manifest):
        if split != "all" and case["split"] != split:
            continue
        scan = _filter(normalize_scan_result(case["recorded_scan_result"]), cutoffs, disabled)
        outcomes.extend(match_case(scan, normalize_ground_truth(case["ground_truth"]))["outcomes"])
    return {"status": "ok", "metrics": aggregate(outcomes)}
