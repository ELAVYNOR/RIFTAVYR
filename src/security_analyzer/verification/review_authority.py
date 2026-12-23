"""Explicit, bounded rules for what an AI verdict is allowed to change
(Step 3.2). This is the single gate every caller (ai_decision_stage.py,
ai_final_review.py) must go through before applying an AI-proposed change.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from security_analyzer.models.finding import FindingRecord, Verdict


class ReviewAuthorityError(PermissionError):
    pass


@dataclass(frozen=True, slots=True)
class ProposedChange:
    kind: str          # "raise_priority" | "lower_confidence" | "mark_likely_false_positive" | "set_confirmed"(always rejected)
    reason: str
    cited_evidence_ids: tuple[str, ...]
    requested_retest: str | None = None


_ALLOWED_KINDS = {"raise_priority", "lower_confidence", "mark_likely_false_positive"}


def apply_ai_verdict_change(
    finding: FindingRecord, change: ProposedChange, *, deterministic_check_agrees: bool,
) -> FindingRecord:
    """The AI may raise priority, lower confidence, or mark likely-false-positive
    with cited evidence. It may NEVER set status to confirmed — only
    deterministic replay with hash-verified evidence can do that (enforced
    here by simply never accepting that kind). A finding is only actually
    removed when BOTH the AI's reasoning and a deterministic check agree.
    """
    if change.kind == "set_confirmed":
        raise ReviewAuthorityError("AI review may never set a finding to confirmed")
    if change.kind not in _ALLOWED_KINDS:
        raise ReviewAuthorityError(f"unrecognized AI review change kind: {change.kind}")
    if not change.cited_evidence_ids:
        raise ReviewAuthorityError("AI review change requires cited evidence")
    valid_evidence = set(getattr(finding, "evidence_ids", []) or [])
    if not set(change.cited_evidence_ids).issubset(valid_evidence):
        raise ReviewAuthorityError("AI review change cites evidence not attached to this finding")

    if change.kind == "raise_priority":
        entry = asdict(change) | {
            "previous_priority_raised": finding.metadata.get("priority_raised"),
            "previous_requested_retest": finding.metadata.get("requested_retest"),
            "applied": True,
        }
        finding.metadata.setdefault("review_log", []).append(entry)
        finding.metadata["priority_raised"] = True
        if change.requested_retest:
            finding.metadata["requested_retest"] = change.requested_retest
        return finding

    if change.kind == "lower_confidence":
        previous = finding.confidence
        finding.confidence = max(0.0, finding.confidence - 0.15)
        finding.metadata.setdefault("review_log", []).append(
            asdict(change) | {"previous_confidence": previous, "applied": True}
        )
        return finding

    if change.kind == "mark_likely_false_positive":
        if not deterministic_check_agrees:
            finding.metadata.setdefault("review_log", []).append({
                **asdict(change), "applied": False, "reason_rejected": "deterministic check did not agree",
            })
            return finding
        previous_verdict = finding.verdict
        finding.verdict = Verdict.FALSE_POSITIVE
        finding.metadata.setdefault("review_log", []).append(
            asdict(change) | {"previous_verdict": previous_verdict.value, "applied": True}
        )
        return finding

    raise ReviewAuthorityError("unreachable")


def undo_last_change(finding: FindingRecord) -> FindingRecord:
    """Every change is logged and can be undone (Step 3.2 requirement)."""
    log = finding.metadata.get("review_log") or []
    if not log:
        return finding
    entry = log.pop()
    if entry.get("applied"):
        if entry.get("kind") == "lower_confidence":
            finding.confidence = entry["previous_confidence"]
        elif entry.get("kind") == "mark_likely_false_positive":
            finding.verdict = Verdict(entry["previous_verdict"])
        elif entry.get("kind") == "raise_priority":
            for key, previous_key in (("priority_raised", "previous_priority_raised"),
                                      ("requested_retest", "previous_requested_retest")):
                previous = entry.get(previous_key)
                if previous is None:
                    finding.metadata.pop(key, None)
                else:
                    finding.metadata[key] = previous
    finding.metadata["review_log"] = log
    return finding
