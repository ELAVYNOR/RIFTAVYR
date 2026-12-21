"""Shared evidence contract (Step 1.6).

Every producer of evidence (agent reports, replay, scanners, adapters) must
fill these fields at *creation* time. The critic (verification/critic.py)
downgrades findings that are missing them; this module is what makes the
gap visible at the point the evidence is created instead of at the end.
"""
from __future__ import annotations

from dataclasses import dataclass

REQUIRED_EVIDENCE_FIELDS: tuple[str, ...] = (
    "task_id",
    "producer_id",
    "invocation_id",
    "scan_id",
    "created_at",
)


class EvidenceContractError(ValueError):
    """Raised at creation time when a producer omits a required field."""


@dataclass(frozen=True, slots=True)
class EvidenceContractCheck:
    ok: bool
    missing_fields: tuple[str, ...]


def check_evidence_contract(payload: dict) -> EvidenceContractCheck:
    missing = tuple(f for f in REQUIRED_EVIDENCE_FIELDS if not payload.get(f))
    return EvidenceContractCheck(ok=not missing, missing_fields=missing)


def enforce_evidence_contract(payload: dict, *, producer_name: str) -> None:
    """Call this at the point each producer constructs evidence, not later.

    Raising here (instead of silently downgrading at critic time) is what
    turns "fewer than 2% of findings downgraded for missing metadata" from a
    hoped-for outcome into something the producers cannot skip.
    """
    result = check_evidence_contract(payload)
    if not result.ok:
        raise EvidenceContractError(
            f"{producer_name} created evidence missing required fields: "
            f"{', '.join(result.missing_fields)}. See models/evidence_contract.py."
        )


def missing_metadata_rate(findings: list[dict]) -> float:
    """Quality metric required by 1.6: share of findings downgraded ONLY for
    missing contract metadata (used by reporting/run_quality.py)."""
    if not findings:
        return 0.0
    downgraded_for_metadata_only = sum(
        1
        for f in findings
        if f.get("downgrade_reason") == "missing_metadata"
    )
    return downgraded_for_metadata_only / len(findings)
