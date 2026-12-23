"""Coverage analyzer with explicit denominators and zero-denominator / missing-data guards."""

from __future__ import annotations

from typing import Any

from discovery.pattern_miner import assert_no_holdout_leakage


def analyze_coverage(
    observations: list[dict[str, Any]],
    benchmark_expectations: dict[str, list[str]],
    holdout_percent: int = 20,
) -> list[dict[str, Any]]:
    """Compute benchmark coverage using explicit numerators and denominators.

    Args:
        observations: Verified training observations.
        benchmark_expectations: Mapping of benchmark_id -> expected list of operations/fixtures.
        holdout_percent: Holdout split percentage enforced against leakage.
    """
    assert_no_holdout_leakage(observations, holdout_percent=holdout_percent)

    observed_by_bench: dict[str, set[str]] = {}
    for obs in observations:
        bench_id = obs.get("benchmark_id", "")
        if not bench_id:
            continue
        op = obs.get("operation", "")
        if op:
            observed_by_bench.setdefault(bench_id, set()).add(op)

    all_benchmarks = sorted(set(benchmark_expectations.keys()) | set(observed_by_bench.keys()))
    results: list[dict[str, Any]] = []

    for bench_id in all_benchmarks:
        expected_items = sorted(set(benchmark_expectations.get(bench_id, [])))
        observed_items = sorted(observed_by_bench.get(bench_id, set()))
        denominator = len(expected_items)

        if denominator == 0:
            results.append(
                {
                    "benchmark_id": bench_id,
                    "status": "missing_expectation_denominator",
                    "numerator": len(observed_items),
                    "denominator": 0,
                    "coverage_ratio": None,
                    "covered_items": observed_items,
                    "uncovered_items": [],
                }
            )
            continue

        covered = sorted(set(expected_items) & set(observed_items))
        uncovered = sorted(set(expected_items) - set(observed_items))
        ratio = round(len(covered) / denominator, 4)

        results.append(
            {
                "benchmark_id": bench_id,
                "status": "complete" if not uncovered else "partial_coverage",
                "numerator": len(covered),
                "denominator": denominator,
                "coverage_ratio": ratio,
                "covered_items": covered,
                "uncovered_items": uncovered,
            }
        )

    return results
