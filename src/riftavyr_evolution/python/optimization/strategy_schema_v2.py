"""Schemas and the closed mutation set for the four evolvable artifact types."""

from __future__ import annotations

from typing import Any

ARTIFACT_TYPES = ("rule", "payload", "threshold", "stage_order")

ALLOWED_MUTATIONS: dict[str, frozenset[str]] = {
    "rule": frozenset({"add", "remove", "tighten", "loosen", "split", "merge"}),
    "payload": frozenset({"add", "remove", "split"}),
    "threshold": frozenset({"tighten", "loosen"}),
    "stage_order": frozenset({"reorder", "remove"}),
}

THRESHOLD_KEYS = {
    "confidence_cutoff": (0.05, 0.99),
    "timeout_ms": (100, 120000),
    "retry_budget": (0, 10),
    "dedup_strictness": (0.0, 1.0),
}


class SchemaError(ValueError):
    pass


def validate_mutation(artifact_type: str, mutation: str) -> None:
    if artifact_type not in ALLOWED_MUTATIONS:
        raise SchemaError(f"unknown artifact type {artifact_type!r}")
    if mutation not in ALLOWED_MUTATIONS[artifact_type]:
        raise SchemaError(f"mutation {mutation!r} not allowed for {artifact_type}")


def validate_artifact(artifact_type: str, doc: Any) -> None:
    if artifact_type == "rule":
        need = {
            "rule_id": str, "class": str, "stage_id": str, "kind": str,
            "min_confidence": (int, float), "enabled": bool, "version": int,
        }
        if not isinstance(doc, dict) or any(
            not isinstance(doc.get(key), expected)
            or isinstance(doc.get(key), bool) and expected is not bool
            for key, expected in need.items()
        ):
            raise SchemaError("invalid rule")
        if not 0.0 <= float(doc["min_confidence"]) <= 1.0:
            raise SchemaError("rule min_confidence out of range")
    elif artifact_type == "payload":
        if (
            not isinstance(doc, dict)
            or not isinstance(doc.get("family_id"), str)
            or not isinstance(doc.get("probes"), list)
            or not doc["probes"]
        ):
            raise SchemaError("invalid payload family")
        if any(not isinstance(probe, str) for probe in doc["probes"]):
            raise SchemaError("probes must be strings")
    elif artifact_type == "threshold":
        if not isinstance(doc, dict) or not doc:
            raise SchemaError("invalid thresholds")
        for key, value in doc.items():
            if key not in THRESHOLD_KEYS:
                raise SchemaError(f"unknown threshold {key}")
            lo, hi = THRESHOLD_KEYS[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not lo <= value <= hi:
                raise SchemaError(f"threshold {key} out of range")
    elif artifact_type == "stage_order":
        if not isinstance(doc, list) or not doc or any(not isinstance(stage, str) for stage in doc) or len(set(doc)) != len(doc):
            raise SchemaError("invalid stage order")
    else:
        raise SchemaError(f"unknown artifact type {artifact_type!r}")
