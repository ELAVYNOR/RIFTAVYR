"""Independent evidence and scope critic used by final finding publication.

The critic is advisory but mandatory in the production review path. It never
changes scope, deletes findings, or silently downgrades already confirmed proof.
"""
from __future__ import annotations

import re
from typing import Any

REQUIRED_EVIDENCE_FIELDS = (
    "evidence_id", "scan_id", "finding_id", "task_id", "producer_id",
    "invocation_id", "evidence_type", "created_at", "source",
    "normalized_artifact", "payload_sha256",
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$", re.I)
_BLOCKING_CONCERNS = frozenset({
    "affected resource outside authorized scope",
    "scope authorization decision unavailable",
    "no evidence supports the claim",
    "counterevidence present; impact not fully demonstrated",
    "counterevidence was recorded but never actually tested",
    "claimed severity exceeds what the proof level supports",
})


def _is_blocking(concern: str) -> bool:
    return concern in _BLOCKING_CONCERNS or (
        concern.startswith("evidence ") and "missing or invalid" in concern
    )


def classify_concerns(concerns: list[str]) -> dict[str, list[str]]:
    return {
        "blocking": [item for item in concerns if _is_blocking(item)],
        "advisory": [item for item in concerns if not _is_blocking(item)],
    }


def consistency_checks(finding: dict[str, Any], evidence: list[dict[str, Any]]) -> list[str]:
    issues: list[str] = []
    try:
        proof_level = int(finding.get("proof_level", 0))
    except (TypeError, ValueError):
        proof_level = 0
    if str(finding.get("severity") or "").upper() in {"HIGH", "CRITICAL"} and proof_level < 2:
        issues.append("claimed severity exceeds what the proof level supports")
    if finding.get("counterevidence") and not finding.get("counterevidence_tested"):
        issues.append("counterevidence was recorded but never actually tested")
    return issues


def evidence_gaps(evidence: dict[str, Any]) -> list[str]:
    missing = [field for field in REQUIRED_EVIDENCE_FIELDS if not evidence.get(field)]
    raw_metadata = evidence.get("metadata")
    metadata = raw_metadata if isinstance(raw_metadata, dict) else {}
    confidence = evidence.get("confidence", metadata.get("confidence"))
    if confidence is None:
        missing.append("confidence")
    digest = str(evidence.get("payload_sha256") or "")
    if digest and not _SHA256.fullmatch(digest):
        missing.append("payload_sha256_invalid")
    return missing


def critique(
    finding: dict[str, Any],
    evidence: list[dict[str, Any]],
    *,
    in_scope: bool | None = None,
) -> dict[str, Any]:
    """Critique a finding; ``None`` scope is unknown and therefore not authorized."""
    concerns: list[str] = []
    proof = finding.get("proof_level", 0)
    try:
        proof = max(0, min(3, int(proof)))
    except (TypeError, ValueError):
        proof = 0
        concerns.append("invalid proof level")

    if in_scope is None:
        concerns.append("scope authorization decision unavailable")
    elif in_scope is not True:
        concerns.append("affected resource outside authorized scope")

    finding_id = str(finding.get("finding_id") or "")
    scan_id = str(finding.get("scan_id") or "")
    if not evidence:
        concerns.append("no evidence supports the claim")
    for ev in evidence:
        if not isinstance(ev, dict):
            concerns.append("malformed evidence record")
            continue
        gaps = evidence_gaps(ev)
        if gaps:
            concerns.append(f"evidence {ev.get('evidence_id', '?')} missing or invalid: {', '.join(gaps)}")
        if ev.get("scan_id") != scan_id:
            concerns.append("evidence belongs to a different or unidentified scan")
        if ev.get("finding_id") != finding_id:
            concerns.append("evidence is not bound to this finding")
    if finding.get("counterevidence"):
        concerns.append("counterevidence present; impact not fully demonstrated")

    concerns.extend(consistency_checks(finding, evidence))
    classification = classify_concerns(list(dict.fromkeys(concerns)))

    if proof >= 2 and classification["blocking"]:
        verdict = "needs_human_review"
    elif classification["blocking"]:
        verdict = "unproven"
    else:
        verdict = "publish"
    return {
        "finding_id": finding.get("finding_id"),
        "verdict": verdict,
        "concerns": list(dict.fromkeys(concerns)),
        "blocking_concerns": classification["blocking"],
        "advisory_concerns": classification["advisory"],
        "proof_level": proof,
        "severity_justified": not concerns,
        "disagreements_recorded": list(dict.fromkeys(concerns)) if verdict == "needs_human_review" else [],
        "scope_authorized": in_scope is True,
    }
