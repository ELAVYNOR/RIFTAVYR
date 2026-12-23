"""Deterministic, isolated candidate strategy generator with deduplication and sample-size guards."""

from __future__ import annotations

from typing import Any

from discovery.pattern_miner import assert_no_holdout_leakage
from optimization.parameter_search import bounded_ucb1_parameter_search
from optimization.strategy_schema import build_and_validate_candidate

STRATEGY_TEMPLATES: dict[str, dict[str, Any]] = {
    "adaptive_timeout_backoff": {
        "strategy_id": "strat_adaptive_timeout_v1",
        "version": "1.0.0",
        "intended_scope": "scheduler:timeout_resilience",
        "prerequisites": ["python_worker_ready", "sqlite_store_v3"],
        "risk_classification": "low",
        "parameter_domains": {
            "timeout_multiplier": [1.5, 2.0, 2.5],
            "max_retries": [1, 2],
            "backoff_base_ms": [25, 50, 100],
        },
    },
    "fallback_retry_budget": {
        "strategy_id": "strat_fallback_retry_v1",
        "version": "1.0.0",
        "intended_scope": "scheduler:failure_recovery",
        "prerequisites": ["python_worker_ready"],
        "risk_classification": "low",
        "parameter_domains": {
            "max_retries": [1, 2, 3],
            "backoff_base_ms": [20, 40],
            "fail_fast_on_protocol_error": [True],
        },
    },
    "bounded_worker_concurrency": {
        "strategy_id": "strat_bounded_concurrency_v1",
        "version": "1.0.0",
        "intended_scope": "workers:throughput_optimization",
        "prerequisites": ["python_worker_ready"],
        "risk_classification": "medium",
        "parameter_domains": {
            "worker_concurrency": [2, 3, 4],
            "batch_size": [4, 8, 16],
        },
    },
    "fixture_batch_partitioning": {
        "strategy_id": "strat_fixture_partition_v1",
        "version": "1.0.0",
        "intended_scope": "benchmarks:coverage_expansion",
        "prerequisites": ["sqlite_store_v3"],
        "risk_classification": "low",
        "parameter_domains": {
            "batch_size": [2, 4, 8],
            "priority_uncovered_first": [True],
        },
    },
}


def generate_candidate_strategies(
    *,
    observations: list[dict[str, Any]],
    opportunities: list[dict[str, Any]],
    strategy_memory: list[dict[str, Any]],
    seed: int = 42,
    max_candidates: int = 4,
    max_search_evaluations: int = 24,
    max_strategy_parameters: int = 6,
    min_sample_size: int = 3,
    holdout_percent: int = 20,
) -> list[dict[str, Any]]:
    """Generate deduplicated, bounded candidate strategy hypotheses without mutating active state."""
    assert_no_holdout_leakage(observations, holdout_percent=holdout_percent)

    if not opportunities or max_candidates < 1:
        return []

    candidates: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()

    for opp_idx, opp in enumerate(opportunities):
        if len(candidates) >= max_candidates:
            break

        tmpl_name = opp.get("recommended_template", "adaptive_timeout_backoff")
        if tmpl_name not in STRATEGY_TEMPLATES:
            tmpl_name = "adaptive_timeout_backoff"
        tmpl = STRATEGY_TEMPLATES[tmpl_name]

        # Derive distinct deterministic seed per opportunity index
        opp_seed = int(seed) + opp_idx
        top_configs, search_meta = bounded_ucb1_parameter_search(
            parameter_domains=tmpl["parameter_domains"],
            strategy_memory=strategy_memory,
            seed=opp_seed,
            max_evaluations=max_search_evaluations,
            top_k=2,
        )

        sample_size = int(opp.get("sample_size", 0))
        raw_conf = float(opp.get("severity_score", 0.5)) * min(1.0, sample_size / max(1, min_sample_size))
        confidence = round(min(0.95, max(0.05, raw_conf)), 4)

        for cfg_choice in top_configs:
            if len(candidates) >= max_candidates:
                break

            params = cfg_choice["parameters"]
            cand = build_and_validate_candidate(
                strategy_id=tmpl["strategy_id"],
                version=tmpl["version"],
                template_name=tmpl_name,
                parameters=params,
                prerequisites=list(tmpl["prerequisites"]),
                intended_scope=tmpl["intended_scope"],
                expected_benefit={
                    "target_gap": opp["gap_type"],
                    "ucb_surrogate_score": cfg_choice["ucb_score"],
                    "sufficient_sample": sample_size >= min_sample_size,
                },
                resource_cost={
                    "bounded_parameters": len(params),
                    "max_search_evaluations": max_search_evaluations,
                },
                risk_classification=tmpl["risk_classification"],
                search_seed=opp_seed,
                search_params=search_meta,
                confidence=confidence,
                sample_size=sample_size,
                provenance={
                    "opportunity_id": opp["opportunity_id"],
                    "gap_type": opp["gap_type"],
                    "evidence_observation_ids": opp.get("evidence_ids", []),
                    "classification": "hypothesis",
                    "verified": False,
                },
                max_parameters=max_strategy_parameters,
            )

            if cand["candidate_hash"] in seen_hashes:
                continue
            seen_hashes.add(cand["candidate_hash"])
            candidates.append(cand)

    return candidates
