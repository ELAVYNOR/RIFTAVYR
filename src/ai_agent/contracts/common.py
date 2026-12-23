"""Core request/response contracts. Provider SDK objects never appear here."""
from __future__ import annotations

import dataclasses
import enum
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping

from ai_agent.core.errors import ContractValidationError, ErrorInfo

__all__ = [
    "TaskType", "ExecutionState", "ProjectIdentity", "ModelPreference", "Budget", "ContextRef", "Usage",
    "ExecutionMetadata", "AIRequest", "AIResponse", "StatusRecord", "new_id", "to_plain", "ErrorInfo",
]

_ID = re.compile(r"^[A-Za-z0-9_.:@/-]{1,128}$")


def new_id() -> str:
    return uuid.uuid4().hex


def _need(cond: bool, message: str) -> None:
    if not cond:
        raise ContractValidationError(message)


class TaskType(enum.StrEnum):
    GENERATE = "generate"
    STRUCTURED = "structured"
    REASONING = "reasoning"
    PLANNING = "planning"
    TRIAGE = "triage"
    FINAL_REVIEW = "final_review"
    REMEDIATION = "remediation"
    THREAT_REASONING = "threat_reasoning"
    PREFLIGHT = "preflight"
    SUMMARIZE = "summarize"
    CODEGEN = "codegen"
    ROOT_CAUSE = "root_cause"
    HYPOTHESIS = "hypothesis"
    PLAN_REVIEW = "plan_review"
    AGENT = "agent"
    SPECIALIST = "specialist"


class ExecutionState(enum.StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class ProjectIdentity:
    project: str
    tenant: str = ""
    run_id: str = ""

    def validate(self) -> None:
        _need(isinstance(self.project, str) and bool(_ID.match(self.project)), "project identity is required")
        for name in ("tenant", "run_id"):
            value = getattr(self, name)
            _need(isinstance(value, str) and (not value or bool(_ID.match(value))), f"invalid {name}")


@dataclass(frozen=True, slots=True)
class ModelPreference:
    model: str = ""
    provider: str = ""
    strict: bool = False


@dataclass(frozen=True, slots=True)
class Budget:
    budget_id: str = ""
    max_cost_usd: float | None = None
    max_input_tokens: int | None = None
    max_output_tokens: int | None = None
    max_total_tokens: int | None = None

    def validate(self) -> None:
        for name in ("max_cost_usd", "max_input_tokens", "max_output_tokens", "max_total_tokens"):
            value = getattr(self, name)
            _need(value is None or (not isinstance(value, bool) and isinstance(value, (int, float)) and value >= 0),
                  f"budget {name} must be a non-negative number")
        _need(not self.budget_id or bool(_ID.match(self.budget_id)), "invalid budget_id")


@dataclass(frozen=True, slots=True)
class ContextRef:
    ref_id: str
    kind: str = "evidence"
    source: str = ""

    def validate(self) -> None:
        _need(isinstance(self.ref_id, str) and 0 < len(self.ref_id) <= 512, "context ref_id is required")


@dataclass(frozen=True, slots=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    cost_known: bool = True

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def __add__(self, other: Usage) -> Usage:
        return Usage(self.input_tokens + other.input_tokens, self.output_tokens + other.output_tokens,
                     self.cost_usd + other.cost_usd, self.cost_known and other.cost_known)


@dataclass(frozen=True, slots=True)
class ExecutionMetadata:
    provider: str = ""
    model: str = ""
    attempts: int = 0
    latency_ms: float = 0.0
    agent_id: str = ""
    context_status: str = "none"
    context_receipt: str = ""
    evidence_refs: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    prompt_id: str = ""
    retries: int = 0
    original_tokens: int = 0
    optimized_tokens: int = 0
    conversation_id: str = ""
    response_sha256: str = ""
    cached_input_tokens: int | None = None
    provider_token_source: str = "unknown"  # noqa: S105
    cost_source: str = "unknown"


@dataclass(frozen=True, slots=True)
class AIRequest:
    project: ProjectIdentity
    task_type: TaskType
    prompt: str = ""
    system: str = ""
    input: Mapping[str, Any] = field(default_factory=dict)
    output_schema: Mapping[str, Any] | None = None
    agent_id: str | None = None
    model_preference: ModelPreference | None = None
    context_refs: tuple[ContextRef, ...] = ()
    budget: Budget | None = None
    timeout_sec: float | None = None
    max_output_tokens: int | None = None
    temperature: float = 0.0
    optimize_context: bool = True
    request_id: str = field(default_factory=new_id)
    conversation_id: str = ""
    correlation_id: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def effective_correlation_id(self) -> str:
        return self.correlation_id or self.request_id

    def validate(self) -> None:
        _need(isinstance(self.project, ProjectIdentity), "project must be a ProjectIdentity")
        self.project.validate()
        _need(isinstance(self.task_type, TaskType), "task_type must be a TaskType")
        _need(isinstance(self.request_id, str) and bool(_ID.match(self.request_id)), "invalid request_id")
        _need(not self.conversation_id or bool(_ID.match(self.conversation_id)), "invalid conversation_id")
        _need(not self.correlation_id or bool(_ID.match(self.correlation_id)), "invalid correlation_id")
        _need(isinstance(self.prompt, str) and isinstance(self.system, str), "prompt/system must be strings")
        _need(isinstance(self.input, Mapping), "input must be a mapping")
        _need(self.output_schema is None or isinstance(self.output_schema, Mapping), "output_schema must be a mapping")
        if self.task_type in (TaskType.AGENT, TaskType.SPECIALIST):
            _need(bool(self.agent_id), f"{self.task_type.value} tasks require agent_id")
        else:
            _need(bool(self.prompt.strip() or self.input), "request needs a prompt or structured input")
        if self.task_type is TaskType.STRUCTURED:
            _need(self.output_schema is not None, "structured tasks require output_schema")
        _need(isinstance(self.temperature, (int, float)) and 0.0 <= self.temperature <= 2.0, "temperature must be within [0, 2]")
        _need(self.timeout_sec is None or self.timeout_sec > 0, "timeout_sec must be positive")
        _need(self.max_output_tokens is None or self.max_output_tokens > 0, "max_output_tokens must be positive")
        _need(isinstance(self.metadata, Mapping), "metadata must be a mapping")
        if self.model_preference is not None:
            _need(isinstance(self.model_preference, ModelPreference), "invalid model_preference")
        if self.budget is not None:
            self.budget.validate()
        for ref in self.context_refs:
            ref.validate()


@dataclass(frozen=True, slots=True)
class AIResponse:
    request_id: str
    correlation_id: str
    project: ProjectIdentity
    task_type: TaskType
    ok: bool = True
    output: Mapping[str, Any] | None = None
    text: str = ""
    usage: Usage = field(default_factory=Usage)
    execution: ExecutionMetadata = field(default_factory=ExecutionMetadata)
    error: ErrorInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        return to_plain(self)


@dataclass(frozen=True, slots=True)
class StatusRecord:
    request_id: str
    state: ExecutionState
    task_type: TaskType
    project: str
    updated_at: float
    error_code: str = ""


def to_plain(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: to_plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(k): to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_plain(v) for v in value]
    return value
