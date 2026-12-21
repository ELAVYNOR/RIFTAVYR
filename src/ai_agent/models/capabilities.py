"""Per-model capability profile (Step 1.4).

Turn limits, compaction thresholds and prompt sizing all read from this
profile instead of assuming a fixed context window / output limit / single
tool call per turn. The profile is seeded from static knowledge, then
overwritten by whatever the Step 1.2 preflight probe actually measures, then
overridden again by anything explicit in riftavyr.yaml.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace


@dataclass(frozen=True, slots=True)
class ModelCapabilityProfile:
    model: str
    context_window: int = 128_000
    output_limit: int = 8_192
    supports_parallel_tool_calls: bool = False
    supports_json_mode: bool = True
    reasoning_mode: str | None = None       # None | "effort" | "budget_tokens"
    json_reliability: str = "unknown"       # "unknown" | "reliable" | "flaky"
    measured: bool = False                  # True once the preflight probe confirmed this

    def with_probe_result(
        self,
        *,
        context_window: int | None = None,
        output_limit: int | None = None,
        supports_parallel_tool_calls: bool | None = None,
        supports_json_mode: bool | None = None,
        reasoning_mode: str | None = None,
        json_reliability: str | None = None,
    ) -> "ModelCapabilityProfile":
        updates = {
            k: v
            for k, v in {
                "context_window": context_window,
                "output_limit": output_limit,
                "supports_parallel_tool_calls": supports_parallel_tool_calls,
                "supports_json_mode": supports_json_mode,
                "reasoning_mode": reasoning_mode,
                "json_reliability": json_reliability,
            }.items()
            if v is not None
        }
        return replace(self, measured=True, **updates)


# Static seed knowledge for well-known model families; anything not listed
# here starts from the conservative defaults above until the preflight probe
# (security_analyzer/ai/gateway.py) measures it directly.
_KNOWN_PROFILES: dict[str, ModelCapabilityProfile] = {
    "gpt-4o": ModelCapabilityProfile("gpt-4o", 128_000, 16_384, True, True),
    "gpt-4o-mini": ModelCapabilityProfile("gpt-4o-mini", 128_000, 16_384, True, True),
    "claude-opus-4": ModelCapabilityProfile(
        "claude-opus-4", 200_000, 32_000, True, True, reasoning_mode="budget_tokens"
    ),
    "claude-sonnet-4": ModelCapabilityProfile(
        "claude-sonnet-4", 200_000, 64_000, True, True, reasoning_mode="budget_tokens"
    ),
    "llama-4-maverick": ModelCapabilityProfile("llama-4-maverick", 1_000_000, 8_192, False, True),
    "llama-4-scout": ModelCapabilityProfile("llama-4-scout", 10_000_000, 8_192, False, True),
}


def seed_profile(model: str) -> ModelCapabilityProfile:
    bare = (model or "").rsplit("/", 1)[-1]
    return _KNOWN_PROFILES.get(bare, ModelCapabilityProfile(model=model))


def known_profile(model: str) -> ModelCapabilityProfile | None:
    bare = (model or "").rsplit("/", 1)[-1]
    return _KNOWN_PROFILES.get(bare)


class ModelCapabilityRegistry:
    """Run-scoped store: seed -> preflight-measured -> riftavyr.yaml override."""

    def __init__(self) -> None:
        self._profiles: dict[str, ModelCapabilityProfile] = {}

    def get(self, model: str) -> ModelCapabilityProfile:
        if model not in self._profiles:
            self._profiles[model] = seed_profile(model)
        return self._profiles[model]

    def record_probe(self, model: str, **probe_kwargs) -> ModelCapabilityProfile:
        updated = self.get(model).with_probe_result(**probe_kwargs)
        self._profiles[model] = updated
        return updated

    def apply_config_override(self, model: str, overrides: dict) -> ModelCapabilityProfile:
        current = self.get(model)
        allowed = {"context_window", "output_limit", "supports_parallel_tool_calls"}
        clean = {k: v for k, v in overrides.items() if k in allowed and v is not None}
        for key in ("context_window", "output_limit"):
            if key in clean and (type(clean[key]) is not int or not 1 <= clean[key] <= 10_000_000):
                raise ValueError(f"{key} must be an integer from 1 to 10000000")
        if "supports_parallel_tool_calls" in clean and type(clean["supports_parallel_tool_calls"]) is not bool:
            raise ValueError("supports_parallel_tool_calls must be boolean")
        updated = replace(current, **clean)
        self._profiles[model] = updated
        return updated

    def as_run_record(self) -> dict:
        """Serialized for run.json so the profile actually used is visible (1.4 'done when')."""
        return {m: asdict(p) for m, p in self._profiles.items()}
