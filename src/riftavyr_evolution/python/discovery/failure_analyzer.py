"""Failure analyzer grouping failed/incomplete observations by cause, component, config, and environment."""

from __future__ import annotations

import hashlib
from typing import Any

from discovery.pattern_miner import assert_no_holdout_leakage


def analyze_failures(
    observations: list[dict[str, Any]],
    holdout_percent: int = 20,
) -> list[dict[str, Any]]:
    """Group failed/incomplete observations into reproducible failure clusters."""
    assert_no_holdout_leakage(observations, holdout_percent=holdout_percent)

    # Track total runs per (component, operation, strategy_id, environment) for denominator accuracy
    condition_totals: dict[tuple[str, str, str, str], int] = {}
    failure_buckets: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = {}

    for obs in observations:
        comp = obs.get("component", "")
        op = obs.get("operation", "")
        strat = obs.get("strategy_id", "") or "unassigned"
        env = obs.get("environment", "local")
        cond_key = (comp, op, strat, env)
        condition_totals[cond_key] = condition_totals.get(cond_key, 0) + 1

        if obs.get("status") not in ("failed", "incomplete"):
            continue

        prov = obs.get("provenance") or {}
        cause = str(prov.get("failure_class") or prov.get("reason") or obs.get("status") or "unknown_failure")
        bucket_key = (cause, comp, op, strat, env)
        failure_buckets.setdefault(bucket_key, []).append(obs)

    clusters: list[dict[str, Any]] = []
    for (cause, comp, op, strat, env), failed_items in sorted(failure_buckets.items()):
        total_under_condition = condition_totals.get((comp, op, strat, env), len(failed_items))
        reproducibility_rate = round(len(failed_items) / max(1, total_under_condition), 4)
        input_fps = sorted({x.get("input_fingerprint", "") for x in failed_items if x.get("input_fingerprint")})

        cluster_id = hashlib.sha256(f"fail|{cause}|{comp}|{op}|{strat}|{env}".encode()).hexdigest()[:16]
        clusters.append(
            {
                "failure_cluster_id": cluster_id,
                "classification": "derived_metric",
                "failure_cause": cause,
                "component": comp,
                "operation": op,
                "strategy_id": strat,
                "environment": env,
                "failure_count": len(failed_items),
                "total_condition_observations": total_under_condition,
                "reproducibility_rate": reproducibility_rate,
                "reproducible_conditions": {
                    "component": comp,
                    "operation": op,
                    "strategy_id": strat,
                    "environment": env,
                    "input_fingerprints": input_fps,
                },
                "negative_evidence_only": True,
                "evidence_observation_ids": [x["id"] for x in failed_items],
            }
        )

    return clusters
