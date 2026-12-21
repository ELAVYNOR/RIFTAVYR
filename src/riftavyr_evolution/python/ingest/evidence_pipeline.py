#!/usr/bin/env python3
"""Turn inbox scan results into one execution-evidence bundle for the Go store. Read-only."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime_paths import runtime_file, source_root  # noqa: E402

from config_contract import load_contract  # noqa: E402
from ingest.ground_truth_matcher import match_case  # noqa: E402
from ingest.result_ingestor import load_strict_json, normalize_ground_truth, normalize_scan_result  # noqa: E402
from knowledge.knowledge_store import KnowledgeStore  # noqa: E402
from reasoning.hypothesis_builder import build_hypotheses  # noqa: E402
from reasoning.root_cause_engine import diagnose_all  # noqa: E402

MAX_FILES = 500
MAX_FILE_BYTES = 1 << 20


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x00".join(parts).encode()).hexdigest()


def execution_id(target_id: str, run_id: str, raw_sha256: str) -> str:
    return "exec_" + _digest(target_id, run_id, raw_sha256)[:24]


def _read_optional(path: Path) -> bytes | None:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
        return None
    return path.read_bytes()


def _record(target: str, status: str, item: dict, stage_id: str) -> dict:
    endpoint, parameter = item.get("endpoint", ""), item.get("parameter", "")
    cls = item.get("vuln_class", "")
    return {
        "dedup_key": _digest(target, cls, endpoint, parameter),
        "status": status,
        "vuln_class": cls,
        "endpoint": endpoint,
        "parameter": parameter,
        "severity": item.get("severity", "info"),
        "confidence": float(item.get("confidence") or 0.0),
        "stage_id": stage_id,
        "normalized_json": json.dumps(item, sort_keys=True),
    }


def build_execution(path: Path, inbox: Path, store: KnowledgeStore, fingerprint: str) -> tuple[dict, list]:
    raw = _read_optional(path)
    if raw is None:
        raise ValueError("not a regular file within the size limit")
    document = load_strict_json(raw)
    scan = normalize_scan_result(document)
    target, run_id = scan["target_id"], scan["run_id"]
    raw_sha = hashlib.sha256(raw).hexdigest()

    provenance_raw = _read_optional(inbox.parent.parent / "provenance" / f"{run_id}.json")
    provenance = load_strict_json(provenance_raw) if provenance_raw else {}
    trusted = provenance.get("verified") is True and provenance.get("target_id") == target

    truth_raw = _read_optional(inbox / "truth" / f"{target}.json")
    records, diagnoses = [], []
    if truth_raw:
        result = match_case(scan, normalize_ground_truth(load_strict_json(truth_raw)))
        names = {"tp": "verified", "tp_optional": "verified", "fp": "false_positive", "fn": "missed"}
        for outcome in result["outcomes"]:
            if outcome["kind"] in names:
                records.append(_record(target, names[outcome["kind"]], outcome, outcome["stage_id"]))
        context = {**scan, "duplicates_removed": result["duplicates_removed"]}
        diagnoses = diagnose_all(result["outcomes"], store, context)
    else:
        for finding in scan["findings"]:
            confirmed = trusted and finding["evidence"].startswith("verdict=CONFIRMED ")
            records.append(_record(target, "verified" if confirmed else "unverified", finding, finding["stage_id"]))

    stages = list(scan["stages"].values())
    failed = [s for s in stages if s["status"] in ("error", "timeout")]
    for stage in failed:
        records.append(_record(target, "incomplete", {**stage, "vuln_class": "", "endpoint": stage["stage_id"]},
                               stage["stage_id"]))
    executed = [s for s in stages if s["status"] != "skipped"]
    completeness = (len(executed) - len(failed)) / len(executed) if executed else 0.0

    exec_id = execution_id(target, run_id, raw_sha)
    for d in diagnoses:
        d["id"] = "rc_" + _digest(exec_id, str(d["ref_id"]), str(d["finding_id"]), d["cause"])[:24]

    execution = {
        "execution_id": exec_id,
        "scan_id": run_id,
        "target_id": target,
        "analyzer_version": scan["analyzer_version"],
        "observed_at": document["timestamp"],
        "config_fingerprint": fingerprint,
        "environment": f"{platform.system()}-{platform.machine()}-py{platform.python_version()}",
        "status": "complete" if executed and not failed else "incomplete",
        "completeness": round(completeness, 6),
        "duration_ms": sum(s["duration_ms"] for s in stages),
        "duplicates_removed": scan["duplicates_removed"],
        "provenance_verified": trusted,
        "raw_sha256": raw_sha,
        "raw_json": raw.decode("utf-8"),
        "stages_json": json.dumps(stages, sort_keys=True),
        "records": records,
        "root_causes": [{
            "id": d["id"], "outcome_kind": d["kind"], "vuln_class": d["vuln_class"], "stage_id": d["stage_id"],
            "cause": d["cause"], "confidence": d["confidence"], "rule": d["rule"],
            "ref_id": d["ref_id"] or "", "evidence": d["evidence"],
        } for d in diagnoses],
    }
    return execution, diagnoses


def build_bundle(root: Path, inbox: Path) -> dict:
    fingerprint = load_contract(root)["fingerprint"]
    store = KnowledgeStore(root)
    executions, diagnoses, rejected = [], [], []
    files = sorted(inbox.glob("*.json"), key=lambda p: (p.lstat().st_mtime, p.name))[-MAX_FILES:]
    for path in files:
        try:
            execution, found = build_execution(path, inbox, store, fingerprint)
            executions.append(execution)
            diagnoses.extend(found)
        except (ValueError, OSError, KeyError) as exc:
            rejected.append({"file": path.name, "code": type(exc).__name__, "message": str(exc)[:200]})
    hypotheses = [{
        "hypothesis_id": h["hypothesis_id"], "cause": h["cause"], "vuln_class": h["vuln_class"],
        "stage_id": h["stage_id"], "artifact_type": h["artifact_type"], "mutation": h["mutation"],
        "rank": h["rank"], "rank_score": h["scores"]["rank_score"], "payload": h,
    } for h in build_hypotheses(diagnoses)]
    return {"contract": "evidence-bundle-v1", "executions": executions,
            "hypotheses": hypotheses, "rejected": rejected}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--inbox", required=True)
    args = parser.parse_args()
    inbox = runtime_file(args.inbox)
    if not inbox.is_dir():
        print(json.dumps({"error": "inbox directory not found"}), file=sys.stderr)
        return 1
    print(json.dumps(build_bundle(source_root(args.root), inbox)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
