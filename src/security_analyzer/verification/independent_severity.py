"""Independent severity/confidence at file time (Step 2.6).

Computes CVSS/severity from VERIFIED FACTS ONLY (the VerificationOutcome
produced by verification_toolbox.py), never from the agent's own claim.
Compares against the agent's claim and flags large gaps for review, instead
of trusting the agent's self-assessment.
"""
from __future__ import annotations

from dataclasses import dataclass

from security_analyzer.models.finding import Severity
from security_analyzer.verification.cvss import compute_cvss  # existing module, reused
from security_analyzer.verification.verification_toolbox import VerificationOutcome, VerificationResult

_SEVERITY_GAP_THRESHOLD = 2  # ordinal steps between Severity members

_SEVERITY_ORDER = (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


@dataclass(frozen=True, slots=True)
class SeverityComparison:
    computed_severity: Severity
    agent_claimed_severity: Severity
    agrees: bool
    gap_steps: int
    sent_to_review: bool


def compute_independent_severity(
    category: str, outcome: VerificationOutcome, *, impact_facts: dict,
) -> Severity:
    """Derives severity strictly from what was actually proven in `outcome`
    and `impact_facts` (e.g. cross-tenant data read, rollback-verified write),
    never from free-text agent claims."""
    if outcome.result != VerificationResult.CONFIRMED:
        return Severity.INFO
    try:
        result = compute_cvss(category=category, impact_facts=impact_facts)
    except (TypeError, ValueError):
        return Severity.INFO
    return Severity.INFO if result["base_severity"] == "NONE" else Severity(result["base_severity"])


def compare_with_agent_claim(computed: Severity, agent_claimed: Severity) -> SeverityComparison:
    gap = abs(_SEVERITY_ORDER.index(computed) - _SEVERITY_ORDER.index(agent_claimed))
    return SeverityComparison(
        computed_severity=computed,
        agent_claimed_severity=agent_claimed,
        agrees=gap == 0,
        gap_steps=gap,
        sent_to_review=gap >= _SEVERITY_GAP_THRESHOLD,
    )


def calibrate_confidence(outcome: VerificationOutcome, *, independent_confirmations: int) -> float:
    base = {
        VerificationResult.CONFIRMED: 0.6,
        VerificationResult.INCONCLUSIVE: 0.25,
        VerificationResult.REFUTED: 0.0,
    }[outcome.result]
    bonus = min(0.35, 0.1 * max(0, independent_confirmations - 1))
    return round(min(1.0, base + bonus), 4)
