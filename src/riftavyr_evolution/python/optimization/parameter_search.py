"""Seeded, budget-bounded parameter optimization using UCB1 bandit scoring over discrete domains."""

from __future__ import annotations

import itertools
import math
import random
from typing import Any


def bounded_ucb1_parameter_search(
    parameter_domains: dict[str, list[Any]],
    strategy_memory: list[dict[str, Any]],
    seed: int = 42,
    max_evaluations: int = 24,
    top_k: int = 2,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Search bounded parameter combinations deterministically within max_evaluations budget."""
    if max_evaluations < 1:
        raise ValueError("max_evaluations must be >= 1")
    if top_k < 1:
        raise ValueError("top_k must be >= 1")

    keys = sorted(parameter_domains.keys())
    value_lists = [parameter_domains[k] for k in keys]
    all_combos = [dict(zip(keys, combo, strict=False)) for combo in itertools.product(*value_lists)]

    rng = random.Random(seed)
    if len(all_combos) > max_evaluations:
        evaluated_combos = rng.sample(all_combos, max_evaluations)
    else:
        evaluated_combos = list(all_combos)

    # Prior empirical baseline from strategy memory
    prior_runs = sum(int(m.get("total_runs", 0)) for m in strategy_memory)
    prior_succ = sum(int(m.get("success_count", 0)) for m in strategy_memory)
    base_reward = (prior_succ / prior_runs) if prior_runs > 0 else 0.5

    scored: list[tuple[float, int, dict[str, Any]]] = []
    total_arm_pulls = max(1, len(evaluated_combos) + prior_runs)

    for idx, params in enumerate(evaluated_combos):
        # Deterministic surrogate utility balancing reliability margin vs resource cost
        cost_penalty = 0.0
        gain_bonus = 0.0
        for k, v in params.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                domain = parameter_domains[k]
                hi = max(domain)
                lo = min(domain)
                norm = (v - lo) / max(1e-9, (hi - lo))
                if "timeout" in k or "retry" in k or "backoff" in k:
                    gain_bonus += 0.25 * norm
                    cost_penalty += 0.10 * norm
                elif "concurrency" in k or "batch" in k:
                    gain_bonus += 0.20 * (1.0 - abs(norm - 0.5))
                    cost_penalty += 0.08 * norm

        exploration_bonus = 0.15 * math.sqrt(math.log(total_arm_pulls + 1.0) / (1.0 + idx))
        tie_breaker = rng.uniform(0.0, 1e-6)
        ucb_score = round(base_reward + gain_bonus - cost_penalty + exploration_bonus + tie_breaker, 6)
        scored.append((ucb_score, idx, params))

    scored.sort(key=lambda item: (-item[0], item[1]))
    selected = [
        {"parameters": item[2], "ucb_score": item[0], "evaluation_rank": rank + 1}
        for rank, item in enumerate(scored[:top_k])
    ]

    search_metadata = {
        "algorithm": "seeded_bounded_ucb1_grid",
        "seed": int(seed),
        "max_evaluations": int(max_evaluations),
        "evaluations_executed": len(evaluated_combos),
        "total_domain_combinations": len(all_combos),
        "base_empirical_reward": round(base_reward, 4),
    }
    return selected, search_metadata
