"""Schema validation of model output and grounding checks. Unsupported claims are never treated as verified facts."""

from __future__ import annotations

from typing import Any

from ai_agent.core.errors import InvalidModelOutputError
from ai_agent.engine.evolution.schema import validate
from ai_agent.verification.output import parse_json_object as _parse_json_object


def parse_json_object(text: str) -> dict[str, Any]:
    try:
        return _parse_json_object(text)
    except InvalidModelOutputError as exc:
        raise ValueError(str(exc)) from exc


def check_schema(parsed: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    return validate(parsed, schema)


def ref_fields(parsed: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for key in ("supporting_refs", "contradicting_refs", "evidence_refs"):
        refs.extend(parsed.get(key, []) or [])
    for item in parsed.get("hypotheses", []) or []:
        refs.extend(item.get("evidence_refs", []) or [])
    return refs


def grounding(parsed: dict[str, Any], allowed_ids: set[str]) -> dict[str, Any]:
    refs = ref_fields(parsed)
    invalid = sorted({r for r in refs if r not in allowed_ids})
    valid = [r for r in refs if r in allowed_ids]
    supported = bool(valid) and not invalid
    claims = 1 + len(parsed.get("hypotheses", []) or [])
    unsupported = 0 if supported else claims
    return {"supported": supported, "invalid_refs": invalid, "valid_refs": sorted(set(valid)),
            "claims": claims, "unsupported_claims": unsupported}
