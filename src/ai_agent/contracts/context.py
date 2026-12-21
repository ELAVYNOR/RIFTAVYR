"""Context and QITO integration contracts."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, runtime_checkable

from ai_agent.contracts.common import ProjectIdentity, TaskType

__all__ = ["ContextRequest", "ContextBundle", "ModelExecution", "ModelOutcome", "QitoGateway"]


@dataclass(frozen=True, slots=True)
class ContextRequest:
    project: ProjectIdentity
    task_type: TaskType
    request_id: str
    messages: tuple[Mapping[str, Any], ...]
    model: str
    provider: str = ""
    context_window: int | None = None
    output_budget: int | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ContextBundle:
    messages: tuple[Mapping[str, Any], ...]
    status: str = "passthrough"
    original_tokens: int = 0
    optimized_tokens: int = 0
    evidence_refs: Mapping[str, str] = field(default_factory=dict)
    receipt_token: str = ""
    integrity_ok: bool = True
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ModelExecution:
    """One model call as AI Agent proposes it; QITO authorizes, dispatches and accounts for it."""
    project: ProjectIdentity
    task_type: TaskType
    request_id: str
    messages: tuple[Mapping[str, Any], ...]
    provider: str
    model: str
    correlation_id: str = ""
    conversation_id: str = ""
    context_window: int | None = None
    output_budget: int | None = None
    input_cost_per_1k: float | None = None
    output_cost_per_1k: float | None = None
    max_tokens: int | None = None
    temperature: float | None = None
    timeout_sec: float | None = None
    json_schema: Mapping[str, Any] | None = None
    max_retries: int = 0
    backoff_sec: float = 0.0
    receipt: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ModelOutcome:
    text: str
    provider: str
    model: str
    input_tokens: int | None
    output_tokens: int | None
    cost_usd: float | None
    cost_known: bool
    attempts: int = 1
    context_status: str = "unchanged"
    receipt_token: str = ""
    original_tokens: int = 0
    optimized_tokens: int = 0
    evidence_refs: Mapping[str, str] = field(default_factory=dict)
    notes: tuple[str, ...] = ()
    integrity_ok: bool = True
    usage_reconciled: bool = True
    response_sha256: str = ""
    conversation_id: str = ""
    correlation_id: str = ""
    normalized_response: Any = None
    finish_reason: str = ""
    usage_details: Mapping[str, Any] = field(default_factory=dict)


@runtime_checkable
class QitoGateway(Protocol):
    async def execute(self, request: ModelExecution) -> ModelOutcome: ...

    async def aclose(self) -> None: ...
