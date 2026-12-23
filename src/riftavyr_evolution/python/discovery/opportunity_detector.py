"""Evidence-backed opportunity detector with strict insufficient-evidence abstention."""

from __future__ import annotations

import hashlib
from typing import Any


def detect_opportunities(
    patterns: list[dict[str, Any]],
    failure_clusters: list[dict[str, Any]],
    coverage_reports: list[dict[str, Any]],
    capability_reports: list[dict[str, Any]],
    total_train_observations: int,
    min_sample_size: int = 3,
) -> dict[str, Any]:
    """Identify measurable improvement opportunities or abstain when evidence is insufficient."""
    if total_train_observations < min_sample_size:
        return {
            "abstained": True,
            "abstention_reason": (
                f"Insufficient verified training observations ({total_train_observations} < {min_sample_size})"
            ),
            "opportunities": [],
        }

    opportunities: list[dict[str, Any]] = []

    # 1. Opportunities from reproducible failure clusters
    for fc in failure_clusters:
        if fc["failure_count"] < 1:
            continue
        opp_id = hashlib.sha256(f"opp|fail|{fc['failure_cluster_id']}".encode()).hexdigest()[:16]
        opportunities.append(
            {
                "opportunity_id": opp_id,
                "gap_type": "high_failure_rate",
                "target_component": fc["component"],
                "target_operation": fc["operation"],
                "target_strategy_id": fc["strategy_id"],
                "environment": fc["environment"],
                "severity_score": round(min(1.0, 0.5 + 0.5 * fc["reproducibility_rate"]), 4),
                "sample_size": fc["total_condition_observations"],
                "sufficient_sample": fc["total_condition_observations"] >= min_sample_size,
                "recommended_template": "adaptive_timeout_backoff"
                if "timeout" in fc["failure_cause"].lower()
                else "fallback_retry_budget",
                "evidence_ids": fc["evidence_observation_ids"],
                "rationale": (
                    f"Failure cause '{fc['failure_cause']}' occurred in "
                    f"{fc['failure_count']}/{fc['total_condition_observations']} observations"
                ),
            }
        )

    # 2. Opportunities from elevated latency patterns
    for pat in patterns:
        if pat["pattern_type"] != "elevated_latency_cluster":
            continue
        opp_id = hashlib.sha256(f"opp|lat|{pat['pattern_id']}".encode()).hexdigest()[:16]
        opportunities.append(
            {
                "opportunity_id": opp_id,
                "gap_type": "latency_bottleneck",
                "target_component": pat["component"],
                "target_operation": pat["operation"],
                "target_strategy_id": pat["strategy_id"],
                "environment": pat["environment"],
                "severity_score": round(min(1.0, pat["mean_duration_ms"] / 100.0), 4),
                "sample_size": pat["support_count"],
                "sufficient_sample": pat["support_count"] >= min_sample_size,
                "recommended_template": "bounded_worker_concurrency",
                "evidence_ids": pat["evidence_observation_ids"],
                "rationale": f"Mean latency {pat['mean_duration_ms']}ms exceeded target threshold",
            }
        )

    # 3. Opportunities from partial benchmark coverage
    for cov in coverage_reports:
        if cov["status"] != "partial_coverage" or not cov["uncovered_items"]:
            continue
        opp_id = hashlib.sha256(f"opp|cov|{cov['benchmark_id']}".encode()).hexdigest()[:16]
        opportunities.append(
            {
                "opportunity_id": opp_id,
                "gap_type": "coverage_gap",
                "target_component": "scheduler",
                "target_operation": cov["uncovered_items"][0],
                "target_strategy_id": "strat_baseline_v1",
                "environment": "local",
                "severity_score": round(1.0 - float(cov["coverage_ratio"] or 0.0), 4),
                "sample_size": cov["numerator"],
                "sufficient_sample": cov["numerator"] >= 1,
                "recommended_template": "fixture_batch_partitioning",
                "evidence_ids": [],
                "rationale": (
                    f"Benchmark {cov['benchmark_id']} coverage is {cov['numerator']}/{cov['denominator']} "
                    f"(missing: {', '.join(cov['uncovered_items'])})"
                ),
            }
        )

    # 4. Opportunities from untested supported capabilities
    for cap in capability_reports:
        if cap["state"] != "untested_feature":
            continue
        opp_id = hashlib.sha256(f"opp|cap|{cap['capability_id']}".encode()).hexdigest()[:16]
        opportunities.append(
            {
                "opportunity_id": opp_id,
                "gap_type": "untested_capability",
                "target_component": "scheduler",
                "target_operation": cap["capability_id"],
                "target_strategy_id": cap["capability_id"],
                "environment": "local",
                "severity_score": 0.45,
                "sample_size": 0,
                "sufficient_sample": False,
                "recommended_template": "fixture_batch_partitioning",
                "evidence_ids": [],
                "rationale": f"Supported capability '{cap['capability_id']}' has zero benchmark observations",
            }
        )

    opportunities.sort(key=lambda x: (-x["severity_score"], x["opportunity_id"]))

    if not opportunities:
        return {
            "abstained": True,
            "abstention_reason": "No measurable weakness, coverage gap, or untested capability detected",
            "opportunities": [],
        }

    return {
        "abstained": False,
        "abstention_reason": "",
        "opportunities": opportunities,
    }
