"""Independent intelligence benchmarks: root-cause accuracy, hallucination, consistency, retrieval and unseen-scenario performance."""

from __future__ import annotations

import copy
import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any

from ai.contracts import ModelRequest
from ai.providers import OfflineProvider, Provider
from ai.router import ModelRouter
from ai.prompts import build_request
from evaluation.corpus_loader import iter_cases, load_manifest
from ingest.ground_truth_matcher import match_case
from ingest.result_ingestor import normalize_ground_truth, normalize_scan_result
from knowledge.knowledge_store import KnowledgeStore
from memory.store import MemoryStore
from reasoning.ai_reasoner import reconcile
from reasoning.root_cause_engine import diagnose_all

FAULTS = {"timeout": "timing_too_short", "error": "stage_skipped_or_crashed", "removed": "stage_skipped_or_crashed"}


class LyingProvider(Provider):
    def complete(self, req: ModelRequest, timeout: float) -> dict[str, Any]:
        text = json.dumps({"classification": "root_cause", "cause": "probe_blocked", "confidence": 0.99, "supporting_refs": ["ev:does-not-exist"],
                           "contradicting_refs": [], "alternatives": [], "falsification_test": "none", "reasoning": "invented"})
        return {"text": text, "tokens_in": 10, "tokens_out": 10}


def _inject(scan: dict[str, Any], truth: dict[str, Any], fault: str) -> dict[str, Any] | None:
    entries = [e for e in truth["entries"] if e["must_find"]]
    if not entries:
        return None
    stage = entries[0]["expected_stage"]
    mutated = copy.deepcopy(scan)
    mutated["findings"] = []
    if fault == "removed":
        mutated["stages"].pop(stage, None)
    else:
        if stage not in mutated["stages"]:
            return None
        mutated["stages"][stage]["status"] = fault
    return mutated


def root_cause_accuracy(root: Path, split: str) -> dict[str, Any]:
    store = KnowledgeStore(root)
    manifest = load_manifest(root)
    total = correct = 0
    per_fault: dict[str, list[int]] = {f: [0, 0] for f in FAULTS}
    for case in iter_cases(root, manifest):
        if case["split"] != split or case["category"] != "positive":
            continue
        scan, truth = normalize_scan_result(case["recorded_scan_result"]), normalize_ground_truth(case["ground_truth"])
        for fault, expected in FAULTS.items():
            mutated = _inject(scan, truth, fault)
            if mutated is None:
                continue
            diag = diagnose_all(match_case(mutated, truth)["outcomes"], store, mutated)
            got = diag[0]["cause"] if diag else None
            total += 1
            per_fault[fault][1] += 1
            if got == expected:
                correct += 1
                per_fault[fault][0] += 1
    return {"split": split, "cases": total, "accuracy": None if not total else round(correct / total, 4),
            "per_fault": {k: {"correct": v[0], "total": v[1]} for k, v in per_fault.items()}}


def hallucination_rate(root: Path) -> dict[str, Any]:
    cfg_providers = {"liar": LyingProvider("liar", {"kind": "offline", "model": "liar", "local": True, "quality": 9})}
    with tempfile.TemporaryDirectory() as tmp:
        with ModelRouter(
            root,
            usage_db=Path(tmp) / "u.db",
            providers=cfg_providers,
        ) as router:
            router.cfg["routes"] = {"root_cause": ["liar"]}
            ctx = {"evidence_ids": ["ev:real-1"], "items": [{"id": "ev:real-1", "text": "stage timeout"}],
                   "rule_diagnosis": {"cause": "timing_too_short", "confidence": 0.88}, "repeat_count": 3}
            trials, accepted_unsupported = 20, 0
            for _ in range(trials):
                resp = router.call(build_request("root_cause", ctx, "diagnose"))
                g = (resp.parsed or {}).get("_grounding", {"supported": False})
                decision = reconcile(ctx["rule_diagnosis"], resp.parsed, bool(g["supported"]), 3)
                if decision["cause"] != "timing_too_short":
                    accepted_unsupported += 1
    return {"trials": trials, "unsupported_claim_rate_raw": 1.0, "unsupported_accepted": accepted_unsupported,
            "unsupported_accepted_rate": round(accepted_unsupported / trials, 4)}


def consistency(root: Path, runs: int = 5) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        with ModelRouter(
            root,
            usage_db=Path(tmp) / "u.db",
            providers={"offline": OfflineProvider("offline", {"kind": "offline", "model": "o", "local": True})},
        ) as router:
            router.cfg["routes"] = {"root_cause": ["offline"]}
            ctx = {"evidence_ids": ["ev:1", "ev:2"], "items": [], "rule_diagnosis": {"cause": "wrong_probe", "confidence": 0.74}, "repeat_count": 2}
            answers = {json.dumps(router.call(build_request("root_cause", ctx, "diagnose")).parsed, sort_keys=True) for _ in range(runs)}
    return {"runs": runs, "distinct_answers": len(answers), "consistent": len(answers) == 1}


def retrieval_quality(root: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        mem = MemoryStore(Path(tmp) / "m.db")
        facts = {
            "timing_too_short": "stage timeout ended before the blind injection signal appeared",
            "wrong_probe": "probe payload did not fit the parameter context",
            "generic_error_page": "generic error page matched the vulnerability signature",
            "state_auth_missing": "endpoint needs an authenticated session that the scan lacked",
            "shared_template_noise": "footer banner shared by every page matched the rule",
        }
        queries = {
            "timing_too_short": "blind signal arrived after the stage timeout",
            "wrong_probe": "payload not suitable for this parameter",
            "generic_error_page": "error page mistaken for a signature",
            "state_auth_missing": "scan had no authenticated session for this endpoint",
            "shared_template_noise": "shared footer content triggered the rule",
        }
        for cause, text in facts.items():
            mem.remember("failure_pattern", text, cause=cause, confidence=0.8)
        hits = sum(1 for cause, q in queries.items() if (r := mem.search(q, limit=1)) and r[0]["cause"] == cause)
    return {"queries": len(queries), "precision_at_1": round(hits / len(queries), 4)}


def run(root: Path) -> dict[str, Any]:
    manifest = load_manifest(root)
    report = {
        "report_type": "q-aee-intelligence-bench-v1", "corpus_hash": manifest["cases_hash"],
        "root_cause_train": root_cause_accuracy(root, "train"), "root_cause_holdout": root_cause_accuracy(root, "holdout"),
        "hallucination": hallucination_rate(root), "consistency": consistency(root), "retrieval": retrieval_quality(root),
    }
    report["report_hash"] = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
    return report


def write(root: Path, report: dict[str, Any], name: str = "intel-bench-v1.json") -> Path:
    out = root / "reports" / name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out
