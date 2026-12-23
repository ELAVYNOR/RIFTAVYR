"""Load the benchmark corpus, verifying hashes, structure and embedded documents."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterator

from ingest.result_ingestor import IngestError, load_strict_json, validate_document

CASE_KEYS = {"case_id", "vuln_class", "category", "split", "provenance", "ground_truth", "recorded_scan_result"}
CATEGORIES = {"positive", "edge", "negative", "malformed", "false_positive_trap"}


class CorpusError(ValueError):
    pass


def _canonical(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def load_manifest(root: Path) -> dict[str, Any]:
    path = root / "benchmarks" / "manifests" / "real-v1.json"
    if path.is_symlink() or not path.is_file():
        raise CorpusError("manifest missing or not a regular file")
    manifest = load_strict_json(path.read_bytes())
    for key in ("benchmark_id", "version", "seed", "cases", "cases_hash"):
        if key not in manifest:
            raise CorpusError(f"manifest missing '{key}'")
    expected = hashlib.sha256(_canonical(manifest["cases"])).hexdigest()
    if expected != manifest["cases_hash"]:
        raise CorpusError("manifest cases_hash mismatch")
    return manifest


def iter_cases(root: Path, manifest: dict[str, Any]) -> Iterator[dict[str, Any]]:
    corpus = root / "benchmarks" / "corpus"
    seen: set[str] = set()
    for entry in manifest["cases"]:
        if entry["case_id"] in seen:
            raise CorpusError(f"duplicate case_id {entry['case_id']}")
        seen.add(entry["case_id"])
        path = (corpus / entry["path"]).resolve()
        if corpus.resolve() not in path.parents or path.is_symlink() or not path.is_file():
            raise CorpusError(f"unsafe or missing case path {entry['path']}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise CorpusError(f"hash mismatch for {entry['case_id']}")
        case = load_strict_json(data)
        if set(case) != CASE_KEYS:
            raise CorpusError(f"case {entry['case_id']} has missing or unexpected fields")
        if case["case_id"] != entry["case_id"] or case["split"] != entry["split"] or case["category"] != entry["category"]:
            raise CorpusError(f"case {entry['case_id']} disagrees with manifest")
        if case["category"] not in CATEGORIES or case["split"] not in ("train", "holdout"):
            raise CorpusError(f"case {entry['case_id']} has invalid category or split")
        try:
            validate_document(case["ground_truth"], "ground-truth-v1.schema.json")
            validate_document(case["recorded_scan_result"], "scan-result-v1.schema.json")
        except IngestError as exc:
            raise CorpusError(f"case {entry['case_id']} invalid embedded document: {exc}") from exc
        yield case


def corpus_summary(manifest: dict[str, Any]) -> dict[str, Any]:
    cases = manifest["cases"]
    holdout = [c for c in cases if c["split"] == "holdout"]
    per_class: dict[str, dict[str, int]] = {}
    for c in cases:
        slot = per_class.setdefault(c["vuln_class"], {"total": 0, "holdout": 0})
        slot["total"] += 1
        slot["holdout"] += 1 if c["split"] == "holdout" else 0
    return {
        "total_cases": len(cases),
        "classes": len(per_class),
        "holdout_cases": len(holdout),
        "holdout_fraction": round(len(holdout) / len(cases), 6) if cases else None,
        "per_class": {k: per_class[k] for k in sorted(per_class)},
    }
