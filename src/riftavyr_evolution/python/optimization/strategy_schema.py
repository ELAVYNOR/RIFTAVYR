"""Strategy representation, validation, complexity caps, and canonical SHA-256 hashing."""

from __future__ import annotations

import hashlib
import json
from typing import Any

ALLOWED_RISK_LEVELS = {"low", "medium", "high"}
MAX_PREREQUISITES = 8


def compute_candidate_hash(
    strategy_id: str,
    version: str,
    template_name: str,
    parameters: dict[str, Any],
    prerequisites: list[str],
    intended_scope: str,
    risk_classification: str,
) -> str:
    canonical_obj = {
        "strategy_id": strategy_id,
        "version": version,
        "template_name": template_name,
        "parameters": parameters,
        "prerequisites": sorted(prerequisites),
        "intended_scope": intended_scope,
        "risk_classification": risk_classification,
    }
    encoded = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_and_validate_candidate(
    *,
    strategy_id: str,
    version: str,
    template_name: str,
    parameters: dict[str, Any],
    prerequisites: list[str],
    intended_scope: str,
    expected_benefit: dict[str, Any],
    resource_cost: dict[str, Any],
    risk_classification: str,
    search_seed: int,
    search_params: dict[str, Any],
    confidence: float,
    sample_size: int,
    provenance: dict[str, Any],
    max_parameters: int = 6,
) -> dict[str, Any]:
    """Construct and validate an isolated candidate strategy hypothesis."""
    if not strategy_id or not version or not template_name or not intended_scope:
        raise ValueError("strategy_id, version, template_name, and intended_scope are required")
    if risk_classification not in ALLOWED_RISK_LEVELS:
        raise ValueError(f"Invalid risk_classification: {risk_classification!r}")
    if not isinstance(parameters, dict) or len(parameters) == 0:
        raise ValueError("parameters must be a non-empty dict")
    if len(parameters) > max_parameters:
        raise ValueError(f"Candidate exceeds parameter complexity cap ({len(parameters)} > {max_parameters})")
    if len(prerequisites) > MAX_PREREQUISITES:
        raise ValueError(f"Candidate exceeds prerequisite complexity cap ({len(prerequisites)} > {MAX_PREREQUISITES})")
    if not (0.0 <= confidence <= 1.0):
        raise ValueError("confidence must be in [0.0, 1.0]")
    if sample_size < 0:
        raise ValueError("sample_size must be >= 0")

    cand_hash = compute_candidate_hash(
        strategy_id=strategy_id,
        version=version,
        template_name=template_name,
        parameters=parameters,
        prerequisites=prerequisites,
        intended_scope=intended_scope,
        risk_classification=risk_classification,
    )
    cand_id = f"cand_{cand_hash[:16]}"

    return {
        "candidate_id": cand_id,
        "candidate_hash": cand_hash,
        "strategy_id": strategy_id,
        "version": version,
        "template_name": template_name,
        "classification": "hypothesis",
        "verified": False,
        "promotion_eligible": False,
        "parameters": dict(sorted(parameters.items())),
        "prerequisites": sorted(prerequisites),
        "intended_scope": intended_scope,
        "expected_benefit": expected_benefit,
        "resource_cost": resource_cost,
        "risk_classification": risk_classification,
        "search_seed": int(search_seed),
        "search_params": search_params,
        "confidence": round(float(confidence), 4),
        "sample_size": int(sample_size),
        "provenance": provenance,
    }
