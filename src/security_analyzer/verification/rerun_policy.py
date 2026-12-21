"""Expanded, measured reruns (Step 3.8).

Allows the reviewer to request any registered verification method from Step 2.2 /
3.3 for a specific finding, within caps, plus a pre-approved safe set that
runs automatically within scope. Tracks how many reruns changed a verdict.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from security_analyzer.verification import replay_methods

# Pre-approved: read-only or marker-based only. Anything else keeps the
# existing human-approval gate in ai_decision_stage.py's RERUN_TOOLS/gateway.
PRE_APPROVED_AUTO_RERUN = frozenset({
    "reflected_xss", "open_redirect", "path_traversal", "jwt_flaws",
})


@dataclass
class RerunLedger:
    requested: int = 0
    auto_approved: int = 0
    human_approved: int = 0
    verdict_changed: int = 0
    max_requests: int = 10

    def record(self, *, category: str, verdict_before: str, verdict_after: str, auto: bool) -> None:
        if self.requested >= self.max_requests:
            raise ValueError("rerun ledger request cap reached")
        self.requested += 1
        if auto:
            self.auto_approved += 1
        else:
            self.human_approved += 1
        if verdict_before != verdict_after:
            self.verdict_changed += 1

    def resolution_rate(self) -> float:
        """Step 3.8 'done when': a measurable share of reruns resolve an
        inconclusive finding."""
        return 0.0 if self.requested == 0 else self.verdict_changed / self.requested


def request_rerun(category: str, *, finding_id: str, ledger: RerunLedger,
                  run_fn, verdict_before: str, scope_guard, human_approved: bool = False) -> str:
    if not finding_id or not callable(scope_guard) or scope_guard() is not True:
        return verdict_before
    spec = replay_methods.get(category)
    if spec is None:
        return verdict_before
    auto = category in PRE_APPROVED_AUTO_RERUN
    if not auto and not human_approved:
        return verdict_before
    outcome = run_fn(spec)
    verdict_after = outcome.result.value
    ledger.record(category=category, verdict_before=verdict_before, verdict_after=verdict_after, auto=auto)
    return verdict_after
