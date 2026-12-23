"""Provider-output accounting helpers; no request policy or dispatch behavior."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Mapping


def optional_count(value: Any) -> int | None:
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        try:
            value = int(value)
        except ValueError:
            return None
    return value if type(value) is int and value >= 0 else None


def optional_cost(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        cost = float(value)
    except (ValueError, OverflowError):
        return None
    return cost if math.isfinite(cost) and cost >= 0 else None


@dataclass(frozen=True, slots=True)
class ProviderUsage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    cached_input_tokens: int | None = None
    cost_usd: float | None = None

    @property
    def uncached_input_tokens(self) -> int | None:
        if self.input_tokens is None or self.cached_input_tokens is None:
            return None
        return self.input_tokens - self.cached_input_tokens

    def merge(self, newer: ProviderUsage) -> ProviderUsage:
        """SSE usage values are cumulative snapshots, not token deltas."""
        values = tuple(new if new is not None else old for old, new in zip(
            (self.input_tokens, self.output_tokens, self.cached_input_tokens, self.cost_usd),
            (newer.input_tokens, newer.output_tokens, newer.cached_input_tokens, newer.cost_usd), strict=False,
        ))
        return normalized_usage(*values)


def normalized_usage(tin=None, tout=None, cached=None, cost=None) -> ProviderUsage:
    tin, tout, cached = map(optional_count, (tin, tout, cached))
    if tin is not None and cached is not None and cached > tin:
        cached = None
    return ProviderUsage(tin, tout, cached, optional_cost(cost))


def parse_compatible_usage(payload: Any, provider: str = "") -> ProviderUsage:
    """Read known response fields only. Missing/invalid metadata remains unknown."""
    if not isinstance(payload, Mapping):
        return ProviderUsage()
    details = payload.get("prompt_tokens_details")
    cached = details.get("cached_tokens") if isinstance(details, Mapping) else None
    if cached is None:
        cached = payload.get("prompt_cache_hit_tokens")
    cost = optional_cost(payload.get("cost_usd"))
    if cost is None and provider.strip().lower() in {"openrouter", "open_router"}:
        cost = optional_cost(payload.get("cost"))
    return normalized_usage(payload.get("prompt_tokens"), payload.get("completion_tokens"), cached, cost)


def price_usage(usage: ProviderUsage, input_rate: float | None, output_rate: float | None,
                cached_rate: float | None = None) -> tuple[float | None, str]:
    if usage.cost_usd is not None:
        return usage.cost_usd, "provider_reported"
    if None in (usage.input_tokens, usage.output_tokens, input_rate, output_rate):
        return None, "unknown"
    if usage.cached_input_tokens is not None and cached_rate is not None:
        cost = (usage.uncached_input_tokens * input_rate
                + usage.cached_input_tokens * cached_rate
                + usage.output_tokens * output_rate) / 1000
        value = optional_cost(round(cost, 8))
        return value, "estimated_cached_rates" if value is not None else "unknown"
    cost = (usage.input_tokens * input_rate + usage.output_tokens * output_rate) / 1000
    value = optional_cost(round(cost, 8))
    return value, "estimated_standard_rates" if value is not None else "unknown"
