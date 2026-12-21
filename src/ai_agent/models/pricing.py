# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""LiteLLM model-name resolution for local cost estimates."""

from __future__ import annotations

from functools import lru_cache
from typing import Any, cast

from ai_agent.models.price_overrides import lookup_override_price


def completion_cost(*, completion_response: Any, model: str | None = None) -> Any:
    """Delegate response cost lookup to the central provider metadata layer."""
    import litellm

    if model is None:
        return litellm.completion_cost(completion_response=completion_response)
    return litellm.completion_cost(completion_response=completion_response, model=model)


@lru_cache(maxsize=512)
def resolve_litellm_model(model: str) -> str | None:
    """Return a provider-qualified model name that LiteLLM can price."""
    try:
        import litellm

        normalized = model.strip()
        for prefix in ("litellm/", "any-llm/", "openai/"):
            if normalized.startswith(prefix):
                normalized = normalized.removeprefix(prefix)
                break
        if not normalized:
            return None

        model_cost = cast(
            "dict[str, dict[str, Any]]",
            getattr(litellm, "model_cost"),  # noqa: B009
        )
        bare_entry = model_cost.get(normalized)
        if "/" not in normalized and isinstance(bare_entry, dict):
            provider = bare_entry.get("litellm_provider")
            if isinstance(provider, str) and provider:
                return f"{provider}/{normalized}"
        if "/" in normalized and isinstance(bare_entry, dict):
            return normalized

        names = [normalized]
        if "/" in normalized:
            names.append(normalized.rsplit("/", 1)[-1])
        for name in names:
            matches = sorted(key for key in model_cost if key.endswith(f"/{name}"))
            if not matches:
                continue
            prices = {
                (
                    model_cost[key].get("input_cost_per_token"),
                    model_cost[key].get("output_cost_per_token"),
                )
                for key in matches
                if isinstance(model_cost.get(key), dict)
            }
            if len(matches) == 1 or len(prices) == 1:
                return matches[0]
        return None  # noqa: TRY300
    except Exception:  # noqa: BLE001
        return None



def estimate_usage_cost(
    model: str,
    *,
    input_tokens: int,
    output_tokens: int = 0,
    cached_input_tokens: int = 0,
) -> float | None:
    """Estimate with LiteLLM, then configured operator overrides; unknown stays None."""
    prompt = max(0, int(input_tokens))
    completion = max(0, int(output_tokens))
    cached = min(prompt, max(0, int(cached_input_tokens)))
    if prompt + completion <= 0:
        return 0.0

    resolved = resolve_litellm_model(model)
    if resolved:
        try:
            import litellm

            usage: dict[str, Any] = {
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "total_tokens": prompt + completion,
            }
            if cached:
                usage["prompt_tokens_details"] = {"cached_tokens": cached}
            cost = litellm.completion_cost(
                completion_response={"model": resolved, "usage": usage}, model=resolved
            )
            if isinstance(cost, int | float) and cost >= 0:
                return round(float(cost), 10)
        except Exception:  # noqa: BLE001 - missing prices fall back to explicit overrides
            pass

    override = lookup_override_price(model)
    if override is None:
        return None
    input_rate, cached_rate, output_rate = override
    cost = ((prompt - cached) * input_rate + cached * cached_rate + completion * output_rate) / 1_000_000
    return round(max(0.0, cost), 10)


def has_known_price(model: str) -> bool:
    """Whether the model can be priced through LiteLLM or explicit overrides."""
    resolved = resolve_litellm_model(model)
    if resolved:
        try:
            import litellm

            row = litellm.model_cost.get(resolved, {})
            if row.get("input_cost_per_token") is not None or row.get("output_cost_per_token") is not None:
                return True
        except Exception:  # noqa: BLE001 - unavailable metadata is not a known price
            pass
    return lookup_override_price(model) is not None
