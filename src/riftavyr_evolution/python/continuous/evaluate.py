"""Run original and candidate trees on identical inputs and compare statistically."""

from __future__ import annotations

import hashlib
import json
import math
import platform
import random
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from continuous import dataset
from evaluation.corpus_loader import iter_cases, load_manifest
from evaluation.intel_bench import FAULTS, _inject
from evaluation.replay_eval import _filter
from evolution.patchset import copy_tree
from evolution.validator import Runner
from ingest.ground_truth_matcher import match_case
from ingest.result_ingestor import normalize_ground_truth, normalize_scan_result

CRITICAL = ("sqli", "command_injection", "broken_auth", "broken_access_control", "insecure_deserialization", "api_bola")

FACTS = {
    "timing_too_short": ("stage timeout ended before the blind injection signal appeared", "blind signal arrived after the stage timeout"),
    "wrong_probe": ("probe payload did not fit the parameter context", "payload not suitable for this parameter"),
    "generic_error_page": ("generic error page matched the vulnerability signature", "error page mistaken for a signature"),
    "state_auth_missing": ("endpoint needs an authenticated session that the scan lacked", "scan had no authenticated session"),
    "shared_template_noise": ("footer banner shared by every page matched the rule", "shared footer content triggered the rule"),
}

PROBE = r'''
import json, pathlib, resource, sys, tempfile
sys.path.insert(0, "python")
from ingest.result_ingestor import normalize_scan_result
from reasoning.root_cause_engine import diagnose_all
from knowledge.knowledge_store import KnowledgeStore
from memory.store import MemoryStore
data = json.loads(pathlib.Path("probe_input.json").read_text())
out = {"scans": [None] * len(data["scans"]), "causes": [], "retrieval": [], "errors": 0}
for i in data["order"]:
    try:
        scan = normalize_scan_result(data["scans"][i])
        for f in scan["findings"]:
            f.pop("evidence", None)
        out["scans"][i] = scan
    except Exception:
        out["errors"] += 1
store = KnowledgeStore(".")
for item in data["diagnoses"]:
    try:
        d = diagnose_all(item["outcomes"], store, item["scan"])
        out["causes"].append(d[0]["cause"] if d else None)
    except Exception:
        out["causes"].append(None)
        out["errors"] += 1
mem = MemoryStore(pathlib.Path(tempfile.mkdtemp()) / "m.db")
for cause, text in data["facts"]:
    mem.remember("failure_pattern", text, cause=cause, confidence=0.8)
for query in data["queries"]:
    hit = mem.search(query, limit=1)
    out["retrieval"].append(hit[0]["cause"] if hit else None)
use = resource.getrusage(resource.RUSAGE_SELF)
out["cpu_seconds"] = use.ru_utime + use.ru_stime
out["peak_mem_mb"] = use.ru_maxrss / 1024
pathlib.Path("probe_output.json").write_text(json.dumps(out, separators=(",", ":")), encoding="utf-8")
'''


_SHARED_MODULES = (
    "ai_agent/__init__.py",
    "ai_agent/engine/__init__.py",
    "ai_agent/engine/evolution/__init__.py",
    "ai_agent/engine/evolution/schema.py",
)


def _vendor_shared_modules(tree: Path, work: Path) -> None:
    """The probe runs in a copy of this tree, so give it the stdlib-only modules its aliases resolve to."""
    for parent in (*tree.resolve().parents, *Path(__file__).resolve().parents):
        if (parent / "ai_agent" / "__init__.py").is_file():
            for rel in _SHARED_MODULES:
                target = work / "python" / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(parent / rel, target)
            return


def config(root: Path) -> dict[str, Any]:
    return json.loads((root / "config" / "continuous.json").read_text(encoding="utf-8"))


def active_cutoffs(root: Path) -> dict[str, float]:
    path = root / "artifacts" / "active.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8")).get("thresholds", {}).get("confidence_cutoff", {})


def build_inputs(root: Path) -> dict[str, Any]:
    cfg = config(root)
    manifest = load_manifest(root)
    cases, diagnoses, expected = [], [], []
    for case in iter_cases(root, manifest):
        cases.append({"id": case["case_id"], "split": case["split"], "scan": case["recorded_scan_result"],
                      "truth": case["ground_truth"], "real": False})
        if case["split"] == "holdout" and case["category"] == "positive":
            scan = normalize_scan_result(case["recorded_scan_result"])
            truth = normalize_ground_truth(case["ground_truth"])
            for fault, cause in FAULTS.items():
                mutated = _inject(scan, truth, fault)
                if mutated is not None:
                    diagnoses.append({"scan": mutated, "outcomes": match_case(mutated, truth)["outcomes"]})
                    expected.append(cause)
    cases += dataset.load(root, cfg["max_cases"])
    digest = hashlib.sha256((manifest["cases_hash"] + dataset.describe(root)["dataset_hash"]).encode()).hexdigest()
    return {"cases": cases, "diagnoses": diagnoses, "expected": expected, "data_hash": digest, "cutoffs": active_cutoffs(root)}


def probe(tree: Path, inputs: dict[str, Any], runner: Runner, seed: int) -> dict[str, Any]:
    order = list(range(len(inputs["cases"])))
    random.Random(seed).shuffle(order)
    payload = {"order": order, "scans": [c["scan"] for c in inputs["cases"]], "diagnoses": inputs["diagnoses"],
               "facts": [[c, t] for c, (t, _) in FACTS.items()], "queries": [q for _, q in FACTS.values()]}
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "tree"
        copy_tree(tree, work)
        _vendor_shared_modules(tree, work)
        (work / "probe.py").write_text(PROBE, encoding="utf-8")
        (work / "probe_input.json").write_text(json.dumps(payload), encoding="utf-8")
        out = runner(work, "python3 -B probe.py", 300)
        if out["exit_code"] != 0 or out["timed_out"]:
            raise RuntimeError(f"probe failed: {out['stderr'][-400:]}")
        result_path = work / "probe_output.json"
        if result_path.is_symlink() or not result_path.is_file() or result_path.stat().st_size > 64 << 20:
            raise RuntimeError("probe produced no valid result file")
        result = json.loads(result_path.read_text(encoding="utf-8"))
    result["duration_ms"] = out["duration_ms"]
    return result


def rate(num: int, den: int) -> float | None:
    return None if den == 0 else num / den


def summarize(outcomes: list[dict[str, Any]]) -> dict[str, Any]:
    n = {k: sum(o["kind"] == k for o in outcomes) for k in ("tp", "fn", "fp", "tn")}

    def recall_by(key: str) -> dict[str, float]:
        out = {}
        for value in sorted({str(o.get(key)) for o in outcomes if o["kind"] in ("tp", "fn")}):
            items = [o for o in outcomes if str(o.get(key)) == value and o["kind"] in ("tp", "fn")]
            out[value] = sum(o["kind"] == "tp" for o in items) / len(items)
        return out

    return {**n, "recall": rate(n["tp"], n["tp"] + n["fn"]), "precision": rate(n["tp"], n["tp"] + n["fp"]),
            "fpr": rate(n["fp"], n["fp"] + n["tn"]), "fnr": rate(n["fn"], n["tp"] + n["fn"]),
            "per_class": recall_by("vuln_class"), "per_severity": recall_by("severity"), "per_stage": recall_by("stage_id")}


def grade(inputs: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    per_case = []
    for case, scan in zip(inputs["cases"], raw["scans"], strict=False):
        truth = normalize_ground_truth(case["truth"])
        scan = scan or {**normalize_scan_result(case["scan"]), "findings": []}
        per_case.append(match_case(_filter(scan, inputs["cutoffs"], set()), truth)["outcomes"])
    groups = {}
    for name in ("train", "validation", "holdout", "real"):
        idx = [i for i, c in enumerate(inputs["cases"])
               if (c["real"] and c["split"] == "holdout" if name == "real" else c["split"] == name)]
        groups[name] = {"cases": len(idx), "index": idx, **summarize([o for i in idx for o in per_case[i]])}
    correct = [got == want for got, want in zip(raw["causes"], inputs["expected"], strict=False)]
    return {"per_case": per_case, "groups": groups, "diagnosis_correct": correct,
            "diagnosis_accuracy": rate(sum(correct), len(correct)),
            "retrieval_precision": sum(g == c for g, c in zip(raw["retrieval"], FACTS, strict=False)) / len(FACTS),
            "errors": raw["errors"], "cpu_seconds": raw["cpu_seconds"], "peak_mem_mb": raw["peak_mem_mb"],
            "duration_ms": raw["duration_ms"]}


def bootstrap_ci(a: list[list[dict]], b: list[list[dict]], idx: list[int], metric: str, seed: int, rounds: int = 1000) -> list[float] | None:
    if not idx:
        return None
    rng, deltas = random.Random(seed), []
    for _ in range(rounds):
        pick = [rng.choice(idx) for _ in idx]
        x = summarize_counts([a[i] for i in pick], metric)
        y = summarize_counts([b[i] for i in pick], metric)
        if x is not None and y is not None:
            deltas.append(y - x)
    if not deltas:
        return None
    deltas.sort()
    return [deltas[int(0.025 * (len(deltas) - 1))], deltas[int(0.975 * (len(deltas) - 1))]]


def summarize_counts(cases: list[list[dict]], metric: str) -> float | None:
    n = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    for outcomes in cases:
        for o in outcomes:
            if o["kind"] in n:
                n[o["kind"]] += 1
    other = {"recall": "fn", "precision": "fp"}[metric]
    return rate(n["tp"], n["tp"] + n[other])


def mcnemar_p(before: list[bool], after: list[bool]) -> float:
    gained = sum(not x and y for x, y in zip(before, after, strict=False))
    lost = sum(x and not y for x, y in zip(before, after, strict=False))
    n = gained + lost
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, k) for k in range(min(gained, lost) + 1)) / 2 ** n)


def regressions(before: dict[str, Any], after: dict[str, Any], ratio_limit: float) -> list[str]:
    out = []
    for name, old in before["groups"].items():
        new = after["groups"][name]
        for key, worse_if_lower in (("recall", True), ("precision", True), ("fpr", False)):
            if old[key] is None:
                continue
            if new[key] is None or (new[key] < old[key] - 1e-9 if worse_if_lower else new[key] > old[key] + 1e-9):
                out.append(f"{name}: {key} regressed")
        for cls, value in old["per_class"].items():
            if new["per_class"].get(cls, 0.0) < value - 1e-9:
                out.append(f"{name}: {'critical ' if cls in CRITICAL else ''}class {cls} recall regressed")
    for key in ("diagnosis_accuracy", "retrieval_precision"):
        if before[key] is not None and (after[key] is None or after[key] < before[key] - 1e-9):
            out.append(f"{key} regressed")
    if after["errors"] > before["errors"]:
        out.append("new runtime errors")
    if after["cpu_seconds"] > before["cpu_seconds"] * ratio_limit + 1.0:
        out.append("cpu cost regressed")
    if after["peak_mem_mb"] > before["peak_mem_mb"] * ratio_limit + 16:
        out.append("memory cost regressed")
    return out


def judge(base: dict[str, Any], cand: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    seed, min_gain = cfg["seeds"][0], cfg["min_gain"]
    reasons = regressions(base, cand, cfg["max_resource_ratio"])
    gains, intervals = [], {}
    for name in ("real", "train", "validation"):
        for metric in ("recall", "precision"):
            ci = bootstrap_ci(base["per_case"], cand["per_case"], base["groups"][name]["index"], metric, seed)
            intervals[f"{name}_{metric}"] = ci
            old, new = base["groups"][name][metric], cand["groups"][name][metric]
            if old is not None and new is not None and new - old >= min_gain and ci and ci[0] > 0:
                gains.append(f"{name}_{metric}")
    p_value = mcnemar_p(base["diagnosis_correct"], cand["diagnosis_correct"])
    if (base["diagnosis_accuracy"] is not None and cand["diagnosis_accuracy"] - base["diagnosis_accuracy"] >= min_gain
            and p_value < 0.05):
        gains.append("diagnosis_accuracy")
    if cand["retrieval_precision"] - base["retrieval_precision"] >= min_gain:
        gains.append("retrieval_precision")
    real = base["groups"]["real"]["cases"]
    confirmed = [g for g in gains if g.startswith(("real_", "diagnosis", "retrieval"))]
    if reasons:
        verdict = "regressed"
    elif real < cfg["min_real_holdout_cases"]:
        verdict, reasons = "insufficient_evidence", [f"{real} real holdout cases, need {cfg['min_real_holdout_cases']}"]
    elif confirmed:
        verdict = "improved"
    elif gains:
        verdict, reasons = "overfit", ["gain seen only on train or validation data"]
    else:
        verdict, reasons = "unchanged", ["no measurable gain"]
    score = len(confirmed) - len(reasons) if verdict != "improved" else len(confirmed)
    return {"verdict": verdict, "reasons": reasons, "gains": gains, "intervals": intervals,
            "diagnosis_p_value": p_value, "quality_score": score}


def public(graded: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in graded.items() if k not in ("per_case", "diagnosis_correct")}
    out["groups"] = {n: {k: v for k, v in g.items() if k != "index"} for n, g in graded["groups"].items()}
    return out


def measure(tree: Path, inputs: dict[str, Any], runner: Runner, seeds: list[int]) -> tuple[dict[str, Any], bool]:
    runs = [grade(inputs, probe(tree, inputs, runner, s)) for s in seeds]
    stable = len({json.dumps([r["per_case"], r["diagnosis_correct"], r["retrieval_precision"]], sort_keys=True) for r in runs}) == 1
    best = runs[0]
    for key in ("cpu_seconds", "peak_mem_mb", "duration_ms"):
        best[key] = sorted(r[key] for r in runs)[len(runs) // 2]
    return best, stable


def manifest_hash(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(manifest["files"], sort_keys=True).encode()).hexdigest()


def environment() -> dict[str, str]:
    return {"python": platform.python_version(), "system": platform.system(), "machine": platform.machine()}


def evaluate_candidate(root: Path, cid: str, record: dict[str, Any], runner: Runner) -> dict[str, Any]:
    base_dir = root / "workspaces" / "candidates" / cid
    if not (base_dir / "candidate").is_dir() or "manifest" not in record:
        raise ValueError(f"candidate {cid} has no workspace")
    cfg, inputs = config(root), build_inputs(root)
    original, stable_a = measure(base_dir / "original", inputs, runner, cfg["seeds"])
    candidate, stable_b = measure(base_dir / "candidate", inputs, runner, cfg["seeds"])
    result = judge(original, candidate, cfg)
    if not (stable_a and stable_b):
        result["verdict"] = "not_reproducible"
        result["reasons"] = ["results differ between seeded runs"]
    report = {"candidate_id": cid, **result, "baseline": public(original), "candidate": public(candidate),
              "data_hash": inputs["data_hash"], "manifest_hash": manifest_hash(record["manifest"]),
              "seeds": cfg["seeds"], "environment": environment(), "created_at": time.time()}
    out = root / "state" / "evaluations" / f"{cid}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return report

