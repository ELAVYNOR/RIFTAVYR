"""Operator-maintained price table for models LiteLLM does not know (Step 1.3).

Prices are per 1,000,000 tokens, in USD, matching LiteLLM's own convention.
Edit this table (or point RIFTAVYR_PRICE_OVERRIDES_FILE at a YAML file with the
same shape) whenever a new/unpriced model is configured in riftavyr.yaml.
"""
from __future__ import annotations

import math
import os
from functools import lru_cache

import yaml

# model name (as configured in riftavyr.yaml, e.g. "llama-4-maverick") ->
# (input_cost_per_million, cached_input_cost_per_million, output_cost_per_million)
_BUILTIN_OVERRIDES: dict[str, tuple[float, float, float]] = {
    "llama-4-maverick": (0.27, 0.07, 0.85),
    "llama-4-scout": (0.11, 0.03, 0.34),
    "llama3.3-70b": (0.60, 0.15, 0.60),
}


@lru_cache(maxsize=8)
def _external_overrides(path: str) -> dict[str, tuple[float, float, float]]:
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError):
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, tuple[float, float, float]] = {}
    for name, row in data.items():
        try:
            rates = (
                float(row["input_cost_per_million"]),
                float(row.get("cached_input_cost_per_million", row["input_cost_per_million"])),
                float(row["output_cost_per_million"]),
            )
            if any(not math.isfinite(rate) or rate < 0 for rate in rates):
                continue
            out[str(name)] = rates
        except (KeyError, TypeError, ValueError):
            continue
    return out


def lookup_override_price(model: str) -> tuple[float, float, float] | None:
    name = (model or "").strip()
    for prefix in ("litellm/", "any-llm/", "openai/"):
        if name.startswith(prefix):
            name = name.removeprefix(prefix)
    bare = name.rsplit("/", 1)[-1]
    path = os.environ.get("RIFTAVYR_PRICE_OVERRIDES_FILE", "").strip()
    overrides = {**_BUILTIN_OVERRIDES, **_external_overrides(path)}
    return overrides.get(name) or overrides.get(bare)
