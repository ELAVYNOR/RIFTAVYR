"""Independent final audit checklist (Step 4.8).

Re-scores all three AI stages with the rubric from the top of the plan
document, intended to be run/filled by someone (or an agent session) that
did not write the Step 1-3 changes. This module only structures the audit
record; it does not compute a score on its own, so it cannot rubber-stamp.
"""
from __future__ import annotations

from dataclasses import dataclass, field

DESIGN_PARTS = (
    "correctness_of_staging_and_data_flow", "safety_and_scope_enforcement",
    "anti_hallucination_guards", "failure_handling_and_resume", "observability",
    "config_clarity", "test_coverage", "documentation", "performance_and_cost_control",
    "maintainability",
)


@dataclass
class DesignAuditRecord:
    scores: dict[str, float] = field(default_factory=dict)
    evidence_links: dict[str, str] = field(default_factory=dict)
    auditor: str = ""

    def record(self, part: str, score: float, evidence_link: str) -> None:
        if part not in DESIGN_PARTS:
            raise ValueError(f"unknown design-quality part: {part}")
        if not 0 <= score <= 10:
            raise ValueError("score must be between 0 and 10")
        self.scores[part] = score
        self.evidence_links[part] = evidence_link

    def passes(self) -> bool:
        """Step 'How 9/10 is defined': no part below 8, and at least seven
        parts at 9 or above."""
        if len(self.scores) != len(DESIGN_PARTS):
            return False
        if any(s < 8 for s in self.scores.values()):
            return False
        return sum(1 for s in self.scores.values() if s >= 9) >= 7

    def overall(self) -> float:
        return round(sum(self.scores.values()) / len(self.scores), 2) if self.scores else 0.0


def audit_report(record: DesignAuditRecord, finding_scorecard: dict) -> dict:
    return {
        "auditor": record.auditor,
        "design_quality": {"overall": record.overall(), "parts": record.scores,
                            "evidence": record.evidence_links, "passes_9_of_10": record.passes()},
        "vulnerability_finding": finding_scorecard["finding_score"],
        "release_recommendation": "pass" if record.passes() and finding_scorecard["finding_score"]["score"] >= 9.0 else "fix_and_rerun",
    }
