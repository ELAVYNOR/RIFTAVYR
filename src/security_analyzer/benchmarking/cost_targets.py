"""Cost and performance targets (Step 4.5).

Per-lab budget/time targets; the benchmark fails when exceeded. Tracks input
tokens per request, cache hit rate, and cost per confirmed finding.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

DEFAULT_PER_LAB_BUDGET_USD = 10.0
DEFAULT_PER_LAB_TIME_LIMIT_SEC = 3600.0


@dataclass(frozen=True, slots=True)
class CostReport:
    lab: str
    cost_usd: float
    duration_sec: float
    confirmed_findings: int
    input_tokens_total: int
    cached_tokens_total: int
    within_budget: bool
    within_time: bool
    cost_per_confirmed_finding: float
    cache_hit_rate: float


def build_cost_report(
    lab: str, *, cost_usd: float, duration_sec: float, confirmed_findings: int,
    input_tokens_total: int, cached_tokens_total: int,
    budget_usd: float = DEFAULT_PER_LAB_BUDGET_USD, time_limit_sec: float = DEFAULT_PER_LAB_TIME_LIMIT_SEC,
) -> CostReport:
    counters = (cost_usd, duration_sec)
    if any(not math.isfinite(value) or value < 0 for value in counters):
        raise ValueError("cost and duration must be finite and non-negative")
    if any(type(value) is not int or value < 0 for value in
           (confirmed_findings, input_tokens_total, cached_tokens_total)):
        raise ValueError("finding and token counts must be non-negative integers")
    if cached_tokens_total > input_tokens_total:
        raise ValueError("cached tokens cannot exceed input tokens")
    if not math.isfinite(budget_usd) or budget_usd < 0 or not math.isfinite(time_limit_sec) or time_limit_sec < 0:
        raise ValueError("cost/time limits must be finite and non-negative")
    return CostReport(
        lab=lab, cost_usd=cost_usd, duration_sec=duration_sec, confirmed_findings=confirmed_findings,
        input_tokens_total=input_tokens_total, cached_tokens_total=cached_tokens_total,
        within_budget=cost_usd <= budget_usd, within_time=duration_sec <= time_limit_sec,
        cost_per_confirmed_finding=(cost_usd / confirmed_findings) if confirmed_findings else float("inf"),
        cache_hit_rate=(cached_tokens_total / input_tokens_total) if input_tokens_total else 0.0,
    )


def assert_within_targets(reports: list[CostReport], *, max_cost_per_finding: float) -> None:
    failures = [
        r for r in reports
        if not r.within_budget or not r.within_time or r.cost_per_confirmed_finding > max_cost_per_finding
    ]
    if failures:
        raise AssertionError(f"cost/perf targets missed: {[r.lab for r in failures]}")
