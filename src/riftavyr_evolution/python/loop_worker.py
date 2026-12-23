#!/usr/bin/env python3
"""One read-only analysis pass: grade, diagnose, build threshold candidates. Prints JSON to stdout."""

from __future__ import annotations

import argparse
import hashlib
import json
import resource
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluation.corpus_loader import iter_cases, load_manifest  # noqa: E402
from evaluation.replay_eval import _filter  # noqa: E402
from ingest.ground_truth_matcher import match_case  # noqa: E402
from ingest.result_ingestor import load_strict_json, normalize_ground_truth, normalize_scan_result  # noqa: E402
from knowledge.knowledge_store import KnowledgeStore  # noqa: E402
from reasoning.root_cause_engine import diagnose_all  # noqa: E402
from runtime_paths import project_paths  # noqa: E402

CRITICAL = ("sqli", "command_injection", "broken_auth", "broken_access_control",
            "insecure_deserialization", "api_bola")


def score(pairs, cutoffs):
    outcomes = []
    for scan, truth in pairs:
        outcomes.extend(match_case(_filter(scan, cutoffs, set()), truth)["outcomes"])
    return outcomes


def metrics(outcomes, failed=(0, 0)):
    count = lambda kind, items: sum(1 for o in items if o["kind"] == kind)  # noqa: E731
    critical = {}
    for cls in CRITICAL:
        items = [o for o in outcomes if o["vuln_class"] == cls]
        total = count("tp", items) + count("fn", items)
        if total:
            critical[cls] = count("tp", items) / total
    result = {k: count(k, outcomes) for k in ("tp", "fn", "fp", "tn")}
    result.update(critical_recall=critical, crashes=failed[0], timeouts=failed[1])
    return result


def run(root: Path, active: dict, max_candidates: int) -> dict:
    cases = {"train": [], "holdout": []}
    digest = hashlib.sha256()
    manifest = load_manifest(root)
    digest.update(manifest["cases_hash"].encode())
    for case in iter_cases(root, manifest):
        cases[case["split"]].append((normalize_scan_result(case["recorded_scan_result"]),
                                     normalize_ground_truth(case["ground_truth"])))

    # Inbox data is graded only when the operator supplies ground truth, and never enters holdout.
    live, rejected, ungraded = [], [], 0
    inbox = root / "state" / "inbox"
    for path in sorted(inbox.glob("*.json"))[:200] if inbox.is_dir() else []:
        try:
            if path.is_symlink() or path.stat().st_size > 1 << 20:
                raise ValueError("unsafe file")
            data = path.read_bytes()
            scan = normalize_scan_result(load_strict_json(data))
            truth_path = inbox / "truth" / f"{scan['target_id']}.json"
            if not truth_path.is_file() or truth_path.is_symlink():
                ungraded += 1
                continue
            truth = normalize_ground_truth(load_strict_json(truth_path.read_bytes()))
            file_hash = hashlib.sha256(data + truth_path.read_bytes()).hexdigest()
            digest.update(file_hash.encode())
            item = metrics(score([(scan, truth)], active))
            live.append({"hash": file_hash, **{k: item[k] for k in ("tp", "fn", "fp", "tn")}})
            cases["train"].append((scan, truth))
        except (ValueError, OSError, KeyError) as exc:
            rejected.append(f"{path.name}: {str(exc)[:120]}")

    train = score(cases["train"], active)
    holdout = score(cases["holdout"], active)
    store = KnowledgeStore(root)
    causes: dict[str, int] = {}
    for scan, truth in cases["train"]:
        result = match_case(_filter(scan, active, set()), truth)
        context = {**scan, "duplicates_removed": result["duplicates_removed"]}
        for d in diagnose_all(result["outcomes"], store, context):
            causes[d["cause"]] = causes.get(d["cause"], 0) + 1

    # Candidates are chosen on train only; holdout is used only to judge them.
    options = {round(o["confidence"] + 0.01, 3) for o in train if o["kind"] == "fp" and o["confidence"] < 0.99}
    ranked = []
    for cut in sorted(options):
        cutoffs = {**active, "*": max(cut, active.get("*", 0.0))}
        if cutoffs == active:
            continue
        m = metrics(score(cases["train"], cutoffs))
        f1 = 2 * m["tp"] / max(1, 2 * m["tp"] + m["fp"] + m["fn"])
        ranked.append((-f1, cut, cutoffs, m))
    candidates = []
    for _, cut, cutoffs, train_metrics in sorted(ranked, key=lambda r: (r[0], r[1]))[:max_candidates]:  # noqa: B007
        after = metrics(score(cases["holdout"], cutoffs))
        recall = lambda m: m["tp"] / max(1, m["tp"] + m["fn"])  # noqa: E731
        folds = [cases["holdout"][i::3] for i in range(3)]
        again = [metrics(score(fold, cutoffs)) for fold in folds if fold]
        candidates.append({
            "id": "thr_" + hashlib.sha256(json.dumps(cutoffs, sort_keys=True).encode()).hexdigest()[:16],
            "statement": f"Raise the global confidence cut-off to {cutoffs['*']} to remove weak false positives",
            "risk": "low", "cutoffs": cutoffs, "train": train_metrics, "holdout": after,
            "repeat_recalls": [recall(m) for m in again],
        })
    usage = resource.getrusage(resource.RUSAGE_SELF)
    base = metrics(holdout)
    cpu, mem = usage.ru_utime + usage.ru_stime, usage.ru_maxrss / 1024
    for m in [base] + [c["holdout"] for c in candidates]:
        m.update(cpu_seconds=cpu, peak_mem_mb=mem)
    return {"data_hash": digest.hexdigest(), "baseline_train": metrics(train), "baseline_holdout": base,
            "causes": causes, "candidates": candidates, "live": live, "ungraded": ungraded,
            "rejected_inputs": rejected[:20], "knowledge_entries": store.summary()["entries"],
            "cases": len(cases["train"]) + len(cases["holdout"])}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--active", default="{}")
    parser.add_argument("--max-candidates", type=int, default=4)
    args = parser.parse_args()
    active = {str(k): float(v) for k, v in json.loads(args.active).items()}
    print(json.dumps(run(project_paths(args.root), active, args.max_candidates)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
