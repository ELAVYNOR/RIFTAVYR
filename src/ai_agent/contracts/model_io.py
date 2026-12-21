"""Structured request and response contracts for every model call."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

TASKS = ("root_cause", "hypothesis", "plan_review", "summarize", "codegen")


@dataclass
class ModelRequest:
    task: str
    system: str
    prompt: str
    schema: dict[str, Any]
    prompt_version: str
    context_ids: list[str] = field(default_factory=list)
    max_tokens: int = 1200
    temperature: float = 0.0
    complexity: str = "high"

    def __post_init__(self) -> None:
        if self.task not in TASKS:
            raise ValueError(f"unknown task {self.task!r}")
        if not 0.0 <= self.temperature <= 1.0:
            raise ValueError("temperature must be within [0, 1]")
        if self.max_tokens < 1:
            raise ValueError("max_tokens must be positive")

    def digest(self) -> str:
        raw = json.dumps([self.task, self.system, self.prompt, self.prompt_version, self.max_tokens, self.temperature], sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class ModelResponse:
    ok: bool
    task: str
    provider: str = ""
    model: str = ""
    model_version: str = ""
    prompt_version: str = ""
    request_hash: str = ""
    text: str = ""
    parsed: dict[str, Any] | None = None
    tokens_in: int = 0
    tokens_out: int = 0
    latency_ms: float = 0.0
    cost_usd: float = 0.0
    attempts: int = 0
    error: str = ""
    schema_errors: list[str] = field(default_factory=list)

    def provenance(self) -> dict[str, Any]:
        return {"provider": self.provider, "model": self.model, "model_version": self.model_version,
                "prompt_version": self.prompt_version, "request_hash": self.request_hash,
                "tokens_in": self.tokens_in, "tokens_out": self.tokens_out, "latency_ms": round(self.latency_ms, 2)}

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
