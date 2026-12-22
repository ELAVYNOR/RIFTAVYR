"""Strict ingestion and normalization of scan-result-v1 and ground-truth-v1 documents."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ingest.schema_validator import validate
from ingest.taxonomy import canonical_class, normalize_endpoint, normalize_parameter

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = PROJECT_ROOT / "contracts" / "schemas"
MAX_DOCUMENT_BYTES = 8 * 1024 * 1024


class IngestError(ValueError):
    """Raised for any malformed, oversized or schema-invalid input."""


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise IngestError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise IngestError(f"non-standard JSON constant: {value}")


def load_strict_json(raw: bytes | str) -> Any:
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(data) > MAX_DOCUMENT_BYTES:
        raise IngestError("document exceeds size limit")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_strict_object, parse_constant=_reject_constant)
    except IngestError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IngestError(f"invalid JSON: {exc}") from exc


_SCHEMA_CACHE: dict[str, dict[str, Any]] = {}


def _schema(name: str) -> dict[str, Any]:
    if name not in _SCHEMA_CACHE:
        _SCHEMA_CACHE[name] = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    return _SCHEMA_CACHE[name]


def validate_document(doc: Any, schema_name: str) -> None:
    errors = validate(doc, _schema(schema_name))
    if errors:
        raise IngestError("; ".join(errors[:10]))


def _norm_location(loc: dict[str, Any]) -> tuple[str, str]:
    return normalize_endpoint(loc["endpoint"]), normalize_parameter(loc.get("parameter"))


def normalize_scan_result(doc: Any) -> dict[str, Any]:
    """Validate, canonicalize classes and locations, and collapse duplicate findings."""
    validate_document(doc, "scan-result-v1.schema.json")
    stage_ids = [s["stage_id"] for s in doc["stages"]]
    if len(stage_ids) != len(set(stage_ids)):
        raise IngestError("duplicate stage_id in stages")
    stages = {s["stage_id"]: dict(s) for s in doc["stages"]}

    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    seen_ids: set[str] = set()
    duplicates = 0
    for f in doc["findings"]:
        if f["finding_id"] in seen_ids:
            raise IngestError(f"duplicate finding_id {f['finding_id']}")
        seen_ids.add(f["finding_id"])
        endpoint, parameter = _norm_location(f["location"])
        cls = canonical_class(f["vuln_class"])
        key = (cls, endpoint, parameter)
        norm = {
            "finding_id": f["finding_id"],
            "vuln_class": cls,
            "raw_class": f["vuln_class"],
            "cwe": f["cwe"],
            "owasp": f["owasp"],
            "severity": f["severity"],
            "confidence": float(f["confidence"]),
            "endpoint": endpoint,
            "parameter": parameter,
            "evidence": f["evidence"],
            "stage_id": f["stage_id"],
            "duration_ms": float(f["duration_ms"]),
        }
        if key in merged:
            duplicates += 1
            if norm["confidence"] > merged[key]["confidence"]:
                merged[key] = norm
        else:
            merged[key] = norm
    return {
        "run_id": doc["run_id"],
        "target_id": doc["target_id"],
        "analyzer_version": doc["analyzer_version"],
        "stages": stages,
        "findings": sorted(merged.values(), key=lambda x: x["finding_id"]),
        "duplicates_removed": duplicates,
    }


def normalize_ground_truth(doc: Any) -> dict[str, Any]:
    validate_document(doc, "ground-truth-v1.schema.json")
    ids = [e["entry_id"] for e in doc["entries"]] + [t["trap_id"] for t in doc["traps"]] + [
        c["check_id"] for c in doc["clean_locations"]
    ]
    if len(ids) != len(set(ids)):
        raise IngestError("duplicate identifiers in ground truth")
    entries = []
    for e in doc["entries"]:
        endpoint, parameter = _norm_location(e["location"])
        entries.append({
            "entry_id": e["entry_id"], "vuln_class": canonical_class(e["vuln_class"]),
            "severity": e["severity"], "endpoint": endpoint, "parameter": parameter,
            "must_find": e["must_find"], "expected_stage": e["expected_stage"],
        })
    traps = []
    for t in doc["traps"]:
        endpoint, parameter = _norm_location(t["location"])
        traps.append({
            "trap_id": t["trap_id"], "vuln_class": canonical_class(t["vuln_class"]),
            "endpoint": endpoint, "parameter": parameter, "expected_stage": t["expected_stage"],
        })
    clean = [{
        "check_id": c["check_id"], "vuln_class": canonical_class(c["vuln_class"]),
        "endpoint": normalize_endpoint(c["endpoint"]), "expected_stage": c["expected_stage"],
    } for c in doc["clean_locations"]]
    return {"target_id": doc["target_id"], "entries": entries, "traps": traps, "clean_locations": clean}


def load_scan_result_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise IngestError("scan result must be a regular file")
    return normalize_scan_result(load_strict_json(p.read_bytes()))
