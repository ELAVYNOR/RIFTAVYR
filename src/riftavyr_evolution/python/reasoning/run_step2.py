#!/usr/bin/env python3
"""Run Step 2 end to end on the benchmark: diagnose, hypothesize, calibrate, mine patterns, write a report."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime_paths import project_paths, runtime_file  # noqa: E402

from evaluation.corpus_loader import iter_cases, load_manifest  # noqa: E402
from ingest.ground_truth_matcher import match_case  # noqa: E402
from ingest.result_ingestor import normalize_ground_truth, normalize_scan_result  # noqa: E402
from knowledge.knowledge_store import KnowledgeStore  # noqa: E402
from learning.pattern_miner_v2 import mine  # noqa: E402
from reasoning.confidence_calibrator import build_correction_map, ece_after, reliability  # noqa: E402
from reasoning.hypothesis_builder import build_hypotheses  # noqa: E402
from reasoning.root_cause_engine import coverage, diagnose_all  # noqa: E402


def run(root: Path) -> dict:
    store = KnowledgeStore(root)
    manifest = load_manifest(root)
    outcomes = {"train": [], "holdout": []}
    diagnoses = []
    for case in iter_cases(root, manifest):
        scan = normalize_scan_result(case["recorded_scan_result"])
        result = match_case(scan, normalize_ground_truth(case["ground_truth"]))
        outcomes[case["split"]].extend(result["outcomes"])
        diagnoses.extend(diagnose_all(result["outcomes"], store, {**scan, "duplicates_removed": result["duplicates_removed"]}))
    all_outcomes = outcomes["train"] + outcomes["holdout"]
    correction = build_correction_map(outcomes["train"])
    cause_counts: dict[str, int] = {}
    for d in diagnoses:
        cause_counts[d["cause"]] = cause_counts.get(d["cause"], 0) + 1
    hypotheses = build_hypotheses(diagnoses)
    return {
        "report_type": "q-aee-step2-v1",
        "knowledge": store.summary(),
        "diagnosis_coverage": coverage(diagnoses),
        "cause_counts": {k: cause_counts[k] for k in sorted(cause_counts)},
        "hypotheses": hypotheses,
        "calibration": {
            "train_reliability": reliability(outcomes["train"]),
            "holdout_ece_before": reliability(outcomes["holdout"])["ece"],
            "holdout_ece_after": ece_after(outcomes["holdout"], correction),
            "correction_map": correction,
        },
        "patterns": mine(outcomes["train"], outcomes["holdout"]),
        "diagnoses": diagnoses,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--out", default="reports/step2-v1.json")
    args = parser.parse_args()
    root = project_paths(args.root)
    report = run(root)
    out = Path(args.out)
    if not out.is_absolute():
        out = root / out
    out = runtime_file(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    cal = report["calibration"]
    print(json.dumps({"report": str(out), "knowledge_entries": report["knowledge"]["entries"], "coverage": report["diagnosis_coverage"],
                      "hypotheses": len(report["hypotheses"]), "ece_before": cal["holdout_ece_before"], "ece_after": cal["holdout_ece_after"],
                      "patterns_accepted": len(report["patterns"]["accepted"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())