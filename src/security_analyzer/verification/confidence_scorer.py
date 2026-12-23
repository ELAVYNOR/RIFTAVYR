from __future__ import annotations

from typing import Any

from security_analyzer.models.finding import FindingRecord, Verdict
from security_analyzer.verification.poc_replayer import ReplayOutcome


class ConfidenceScorer:
    """Deterministic confidence score; every adjustment cites its supporting artifact."""

    @staticmethod
    def explain(
        finding: FindingRecord,
        outcome: ReplayOutcome,
        *,
        evidence_integrity: bool | None = None,
    ) -> tuple[float, dict[str, Any]]:
        meta = finding.metadata
        ev = outcome.evidence_record
        replay_ref = ev.evidence_id if ev is not None and getattr(ev, "evidence_id", None) else None
        repeat_ids = [str(i) for i in (outcome.telemetry.get("repeat_evidence_ids") or [])]
        har_ref = meta.get("har_entry") or meta.get("har_ref")
        nuclei_ref = meta.get("template_id")
        factors: list[dict[str, Any]] = []

        def add(name: str, delta: float, **refs: Any) -> float:
            factors.append({"factor": name, "delta": delta,
                            "artifact": {k: v for k, v in refs.items() if v}})
            return delta

        base = add("baseline", 0.35)
        if outcome.reproducible:
            base += add("replay_reproducible", 0.35, replay_evidence_id=replay_ref,
                        repeat_evidence_ids=repeat_ids, har_entry=har_ref)
        elif outcome.replayed:
            base += add("replayed_not_reproducible", -0.10, replay_evidence_id=replay_ref)
        if outcome.identity_contrast_verified:
            base += add("identity_contrast", 0.15, replay_evidence_id=replay_ref)
        if evidence_integrity is True:
            base += add("evidence_integrity_ok", 0.10, replay_evidence_id=replay_ref,
                        sha256=getattr(ev, "sha256", None))
        elif evidence_integrity is False:
            base += add("evidence_integrity_failed", -0.25, replay_evidence_id=replay_ref)
        elif ev is not None and getattr(ev, "sha256", None):
            base += add("evidence_hash_present", 0.05, replay_evidence_id=replay_ref)
        sources = meta.get("corroborating_sources") or []
        uniq = sorted(set(map(str, sources))) if isinstance(sources, list) else []
        if len(uniq) > 1:
            base += add("corroborating_sources", min(0.05, 0.025 * (len(uniq) - 1)),
                        nuclei_template_id=nuclei_ref, sources=uniq)

        if outcome.verdict == Verdict.FALSE_POSITIVE:
            score = max(0.05, min(0.25, base))
        elif outcome.verdict == Verdict.NEEDS_HUMAN_REVIEW:
            score = max(0.30, min(0.79, base))
        elif outcome.verdict == Verdict.INCONCLUSIVE:
            score = max(0.10, min(0.55, base))
        elif outcome.verdict == Verdict.CONFIRMED and (evidence_integrity is False or not outcome.replayed):
            score = min(0.79, max(0.0, base))
        elif outcome.verdict == Verdict.CONFIRMED:
            score = max(0.82 if getattr(outcome, "registered_verifier", False) else 0.70,
                        min(0.99, base))
        else:
            score = max(0.0, min(0.55, base))
        score = round(score, 2)
        return score, {
            "score": score, "verdict": outcome.verdict.value, "factors": factors,
            "primary_evidence": {
                "replay_evidence_id": replay_ref, "repeat_evidence_ids": repeat_ids,
                "har_entry": har_ref, "nuclei_template_id": nuclei_ref,
                "finding_evidence_ids": list(finding.evidence_ids),
            },
        }

    @staticmethod
    def score(finding: FindingRecord, outcome: ReplayOutcome, *,
              evidence_integrity: bool | None = None) -> float:
        return ConfidenceScorer.explain(finding, outcome, evidence_integrity=evidence_integrity)[0]


EVIDENCE_TYPE_WEIGHT = {
    "source_hypothesis": 1, "scanner_observation": 2, "browser_observation": 3,
    "authentication_contrast": 3, "reproducible_poc": 5, "deterministic_replay": 5,
}
_CONFIRMING_TYPES = frozenset({"reproducible_poc", "deterministic_replay"})


def evidence_quality(evidence_types: list[str]) -> dict[str, object]:
    """Score evidence breadth; only a reproducible PoC or deterministic replay may allow confirmation."""
    kinds = sorted({t for t in evidence_types if t in EVIDENCE_TYPE_WEIGHT})
    return {"types": kinds, "score": sum(EVIDENCE_TYPE_WEIGHT[k] for k in kinds),
            "confirmation_eligible": bool(_CONFIRMING_TYPES.intersection(kinds)),
            "note": "score and AI confidence never confirm a finding by themselves"}


def calibration_gap(predicted_scores: list[float], actual_outcomes: list[bool]) -> float:
    """Absolute calibration error for the 0.85–0.95 confidence bucket."""
    if len(predicted_scores) != len(actual_outcomes) or not predicted_scores:
        return 0.0
    bucket = [(score, actual) for score, actual in zip(predicted_scores, actual_outcomes, strict=False)
              if 0.85 <= score <= 0.95]
    if not bucket:
        return 0.0
    rate = sum(bool(actual) for _, actual in bucket) / len(bucket)
    return abs(rate - 0.90)
