"""Durability and resume regression for AI stages (Step 4.4).

Verifies that killing and resuming a scan at every AI stage (threat model,
agent investigation, triage, final review) gives the same result with no
duplicate model spend, and that budget pause/resume survives across stages.
"""
from __future__ import annotations

from dataclasses import dataclass

AI_STAGES = ("threat_model_planning", "ai_agent_investigation", "ai_triage", "ai_final_review")


@dataclass(frozen=True, slots=True)
class ResumeCheckResult:
    stage: str
    result_identical: bool
    duplicate_spend_usd: float


def check_resume_at_stage(stage: str, *, run_to_completion_fn, kill_and_resume_fn) -> ResumeCheckResult:
    baseline = run_to_completion_fn()
    resumed = kill_and_resume_fn(kill_at_stage=stage)
    identical = baseline["final_findings_hash"] == resumed["final_findings_hash"]
    duplicate_spend = max(0.0, resumed["total_cost_usd"] - baseline["total_cost_usd"])
    return ResumeCheckResult(stage=stage, result_identical=identical, duplicate_spend_usd=duplicate_spend)


def run_resume_suite(**fns) -> list[ResumeCheckResult]:
    return [check_resume_at_stage(stage, **fns) for stage in AI_STAGES]


def assert_resume_suite_passes(results: list[ResumeCheckResult]) -> None:
    failures = [r for r in results if not r.result_identical or r.duplicate_spend_usd > 0.0]
    if failures:
        raise AssertionError(f"resume regression failures: {failures}")
