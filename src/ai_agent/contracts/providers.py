"""Provider and model contracts."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable
from urllib.parse import urlsplit

from ai_agent.core.errors import ContractValidationError

__all__ = ["ProviderSpec", "ModelSpec", "ProviderRequest", "ProviderResult", "ModelProvider"]

_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


@dataclass(frozen=True, slots=True)
class ProviderSpec:
    name: str
    kind: str
    base_url: str = ""
    api_key_env: str = ""
    local: bool = False
    enabled: bool = True
    required: bool = False
    options: Mapping[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        if not _NAME.match(self.name or ""):
            raise ContractValidationError(f"invalid provider name {self.name!r}")
        if not self.kind:
            raise ContractValidationError(f"provider {self.name!r} requires a kind")
        if self.base_url:
            parts = urlsplit(self.base_url)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
                raise ContractValidationError(f"provider {self.name!r} has an invalid base_url")
        if self.api_key_env and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", self.api_key_env):
            raise ContractValidationError(f"provider {self.name!r} api_key_env must be an environment variable name")


@dataclass(frozen=True, slots=True)
class ModelSpec:
    model_id: str
    provider: str
    context_window: int = 8192
    max_output_tokens: int = 2048
    supports_structured_output: bool = True
    supports_tools: bool = False
    input_cost_per_1k: float | None = None
    output_cost_per_1k: float | None = None
    tasks: tuple[str, ...] = ()
    quality: int = 1

    @property
    def key(self) -> str:
        return f"{self.provider}/{self.model_id}"

    def validate(self) -> None:
        if not isinstance(self.model_id, str) or not self.model_id.strip():
            raise ContractValidationError("model_id is required")
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ContractValidationError("provider is required")
        if (isinstance(self.context_window, bool) or not isinstance(self.context_window, int)
                or self.context_window <= 0):
            raise ContractValidationError(f"model {self.key!r} has an invalid context_window")
        if (isinstance(self.max_output_tokens, bool) or not isinstance(self.max_output_tokens, int)
                or self.max_output_tokens <= 0 or self.max_output_tokens >= self.context_window):
            raise ContractValidationError(f"model {self.key!r} has invalid token limits")
        if isinstance(self.quality, bool) or not isinstance(self.quality, int):
            raise ContractValidationError(f"model {self.key!r} has invalid quality")
        for price in (self.input_cost_per_1k, self.output_cost_per_1k):
            if price is not None and (isinstance(price, bool) or not isinstance(price, (int, float))
                                      or not math.isfinite(price) or price < 0):
                raise ContractValidationError(f"model {self.key!r} has an invalid price")

    def supports(self, task: str) -> bool:
        return not self.tasks or task in self.tasks

    def cost(self, tokens_in: int, tokens_out: int) -> float | None:
        if self.input_cost_per_1k is None or self.output_cost_per_1k is None:
            return None
        return round(tokens_in / 1000 * self.input_cost_per_1k + tokens_out / 1000 * self.output_cost_per_1k, 8)


@dataclass(frozen=True, slots=True)
class ProviderRequest:
    model: str
    messages: tuple[Mapping[str, Any], ...]
    max_tokens: int
    temperature: float = 0.0
    timeout_sec: float = 60.0
    json_schema: Mapping[str, Any] | None = None
    request_id: str = ""
    correlation_id: str = ""


@dataclass(frozen=True, slots=True)
class ProviderResult:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None
    model: str = ""
    finish_reason: str = ""


@runtime_checkable
class ModelProvider(Protocol):
    name: str

    async def generate(self, request: ProviderRequest) -> ProviderResult: ...

    async def health(self) -> bool: ...

    async def aclose(self) -> None: ...


def tuple_of_str(values: Sequence[str] | None) -> tuple[str, ...]:
    return tuple(values or ())
