"""Strategy memory tracking successes, failures, untested states, and Wilson confidence bounds."""

from __future__ import annotations

import math
import statistics
from typing import Any

from discovery.pattern_miner import assert_no_holdout_leakage


def wilson_score_lower_bound(successes: int, total: int, z: float = 1.96) -> float:
    """Compute conservative lower bound of Bernoulli success probability."""
    if total <= 0:
        return 0.0
    phat = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = phat + z2 / (2.0 * total)
    radius = z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * total)) / total)
    return round(max(0.0, (center - radius) / denom), 6)


def build_strategy_memory(
    observations: list[dict[str, Any]],
    known_strategy_ids: list[str],
    min_sample_size: int = 3,
    holdout_percent: int = 20,
) -> list[dict[str, Any]]:
    """Aggregate strategy outcomes across training observations and mark untested strategies."""
    assert_no_holdout_leakage(observations, holdout_percent=holdout_percent)

    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for obs in observations:
        sid = obs.get("strategy_id", "")
        if not sid:
            continue
        bench = obs.get("benchmark_id", "") or "default_bench"
        env = obs.get("environment", "local")
        grouped.setdefault((sid, bench, env), []).append(obs)

    seen_strategies: set[str] = set()
    records: list[dict[str, Any]] = []

    for (sid, bench, env), items in sorted(grouped.items()):
        seen_strategies.add(sid)
        total = len(items)
        succ = sum(1 for x in items if x.get("status") == "success")
        fail = sum(1 for x in items if x.get("status") in ("failed", "incomplete"))
        mean_dur = round(statistics.fmean(int(x["duration_ms"]) for x in items), 3)
        wilson = wilson_score_lower_bound(succ, total)

        if total < min_sample_size:
            status = "insufficient_sample"
        elif fail == 0 and succ > 0:
            status = "succeeded"
        elif succ == 0 and fail > 0:
            status = "failed"
        else:
            status = "mixed"

        records.append(
            {
                "memory_key": f"{sid}|{bench}|{env}",
                "strategy_id": sid,
                "benchmark_id": bench,
                "environment": env,
                "status": status,
                "total_runs": total,
                "success_count": succ,
                "failure_count": fail,
                "mean_duration_ms": mean_dur,
                "wilson_lower_bound": wilson,
                "sufficient_sample": total >= min_sample_size,
                "provenance": {
                    "observation_ids": [x["id"] for x in items],
                    "min_sample_size": min_sample_size,
                },
            }
        )

    for sid in sorted(set(known_strategy_ids) - seen_strategies):
        records.append(
            {
                "memory_key": f"{sid}|unassigned|local",
                "strategy_id": sid,
                "benchmark_id": "unassigned",
                "environment": "local",
                "status": "untested",
                "total_runs": 0,
                "success_count": 0,
                "failure_count": 0,
                "mean_duration_ms": 0.0,
                "wilson_lower_bound": 0.0,
                "sufficient_sample": False,
                "provenance": {"reason": "no_training_observations_recorded"},
            }
        )

    return records
