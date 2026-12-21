#!/usr/bin/env python3
"""Run the full Step 1 baseline: load corpus, ingest, match, compute metrics, write the report."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime_paths import project_paths, runtime_file  # noqa: E402

from evaluation.corpus_loader import corpus_summary, iter_cases, load_manifest  # noqa: E402
from evaluation.metrics_v2 import aggregate  # noqa: E402
from ingest.ground_truth_matcher import match_case  # noqa: E402
from ingest.result_ingestor import load_strict_json, normalize_ground_truth, normalize_scan_result  # noqa: E402


def run(root: Path) -> dict:
    thresholds = load_strict_json((root / "benchmarks" / "manifests" / "thresholds-v2.json").read_bytes())
    manifest = load_manifest(root)
    min_samples, z = thresholds["min_samples_for_metric"], thresholds["wilson_z"]

    outcomes = {"all": [], "train": [], "holdout": []}
    reasons: dict[str, int] = {}
    stage_failures = duplicates = 0
    for case in iter_cases(root, manifest):
        scan = normalize_scan_result(case["recorded_scan_result"])
        truth = normalize_ground_truth(case["ground_truth"])
        result = match_case(scan, truth)
        outcomes["all"].extend(result["outcomes"])
        outcomes[case["split"]].extend(result["outcomes"])
        stage_failures += len(result["failed_stages"])
        duplicates += result["duplicates_removed"]
        for o in result["outcomes"]:
            if o["kind"] in ("fn", "fp"):
                key = f"{o['kind']}:{o['reason']}"
                reasons[key] = reasons.get(key, 0) + 1

    metrics = {split: aggregate(items, min_samples, z) for split, items in outcomes.items()}
    summary = corpus_summary(manifest)
    holdout_recall = metrics["holdout"]["overall"]["recall"]["value"]
    holdout_precision = metrics["holdout"]["overall"]["precision"]["value"]
    holdout_fpr = metrics["holdout"]["overall"]["false_positive_rate"]["value"]
    target = None
    if holdout_recall is not None:
        target = round(min(1.0, holdout_recall * (1 + thresholds["required_recall_improvement_ratio"])), 6)

    checks = {
        "corpus_has_minimum_cases": summary["total_cases"] >= thresholds["minimum_cases"],
        "corpus_has_minimum_classes": summary["classes"] >= thresholds["minimum_classes"],
        "holdout_fraction_ok": (summary["holdout_fraction"] or 0) >= thresholds["minimum_holdout_fraction"],
        "holdout_per_class_ok": all(v["holdout"] >= thresholds["minimum_holdout_cases_per_class"] for v in summary["per_class"].values()),
        "baseline_precision_meets_floor": None if holdout_precision is None else holdout_precision >= thresholds["minimum_precision"],
        "baseline_fpr_meets_ceiling": None if holdout_fpr is None else holdout_fpr <= thresholds["maximum_false_positive_rate"],
    }
    report = {
        "report_type": "q-aee-baseline-v1",
        "benchmark_id": manifest["benchmark_id"],
        "benchmark_cases_hash": manifest["cases_hash"],
        "thresholds_version": thresholds["thresholds_version"],
        "corpus": summary,
        "corpus_checks": checks,
        "metrics": metrics,
        "miss_and_fp_reasons": {k: reasons[k] for k in sorted(reasons)},
        "ingestion": {"stage_failures_seen": stage_failures, "duplicate_findings_removed": duplicates},
        "targets_for_later_steps": {"holdout_recall_target": target, "required_improvement_ratio": thresholds["required_recall_improvement_ratio"]},
        "provenance_warning": "Corpus recorded results come from a baseline simulator, not the real analyzer; replace with real recordings.",
    }
    report["metrics_hash"] = hashlib.sha256(json.dumps(metrics, sort_keys=True).encode("utf-8")).hexdigest()
    report["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--out", default="reports/baseline-v1.json")
    args = parser.parse_args()
    root = project_paths(args.root)
    report = run(root)
    out = Path(args.out)
    if not out.is_absolute():
        out = root / out
    out = runtime_file(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    overall = report["metrics"]["holdout"]["overall"]
    print(json.dumps({
        "report": str(out), "cases": report["corpus"]["total_cases"],
        "holdout_precision": overall["precision"]["value"], "holdout_recall": overall["recall"]["value"],
        "holdout_fpr": overall["false_positive_rate"]["value"],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())