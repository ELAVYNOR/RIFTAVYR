"""QITO shared contracts."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Mapping


class QitoMode(StrEnum):
    BALANCED = "balanced"
    AGGRESSIVE = "aggressive"
    PRECISION = "precision"


class TaskType(StrEnum):
    GENERAL = "general"
    RECON = "recon"
    TRIAGE = "triage"
    VERIFICATION = "verification"
    BUSINESS_LOGIC = "business_logic"
    REPORT = "report"


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    provider: str
    prompt_caching: bool = False
    token_counting: bool = False
    streaming: bool = True
    local: bool = False


@dataclass(slots=True)
class OptimizeRequest:
    messages: list[dict[str, Any]]
    model: str
    provider: str = ""
    task_type: TaskType = TaskType.GENERAL
    context: Mapping[str, str] = field(default_factory=dict)
    evidence: Mapping[str, str] = field(default_factory=dict)
    instructions: str = ""
    tools_text: str = ""
    focus: str = ""  # xss | sqli | ssrf | idor | auth | "" (auto-detected)
    retrieval_available: bool = False  # True only if the model can open qito:// references
    accounting_overhead: int = 0  # tokens for request fields outside optimizer sections

    def __post_init__(self) -> None:
        if type(self.accounting_overhead) is not int or self.accounting_overhead < 0:
            raise ValueError("accounting_overhead must be a non-negative integer")


@dataclass(slots=True)
class OptimizedRequest:
    messages: list[dict[str, Any]]
    model: str
    provider: str
    task_type: TaskType
    mode: QitoMode
    input_tokens: int
    input_limit: int
    output_reserve: int
    context_window: int
    needs_compaction: bool
    context: dict[str, str] = field(default_factory=dict)
    evidence: dict[str, str] = field(default_factory=dict)
    # Step 2
    focus: str = ""
    original_tokens: int = 0
    saved_tokens: int = 0
    compression_ratio: float = 1.0
    context_budget: int = 0
    integrity_ok: bool = True
    fallbacks: int = 0
    evidence_refs: dict[str, str] = field(default_factory=dict)
    stats: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    token_count_source: str = "local_request_estimate"  # noqa: S105
    cost_target_tokens: int = 0
    cost_target_exceeded: bool = False

    def reconcile_counts(self, original: int, final: int, *, trigger_ratio: float) -> None:
        if any(type(n) is not int or n < 0 for n in (original, final)):
            raise ValueError("token counts must be non-negative integers")
        self.original_tokens = original
        self.input_tokens = final
        self.saved_tokens = max(0, original - final)
        self.compression_ratio = final / original if original else 1.0
        self.needs_compaction = final > int(self.input_limit * trigger_ratio)
        self.cost_target_exceeded = bool(self.cost_target_tokens and final > self.cost_target_tokens)
        self.notes = [note for note in self.notes if not note.startswith("[token-budget] ")]
        if final > self.input_limit:
            self.notes.append(f"[token-budget] input estimate {final} exceeds input limit {self.input_limit}")
        if self.cost_target_exceeded:
            self.notes.append(
                f"[token-budget] input estimate {final} exceeds advisory cost target {self.cost_target_tokens}"
            )


@dataclass(slots=True)
class QitoRequest:
    """Unified request contract shared by every application."""
    application: str
    messages: list[dict[str, Any]]
    model: str
    task_type: Any = TaskType.GENERAL
    provider: str = ""
    request_id: str = ""
    conversation_id: str = ""
    context_window: int | None = None
    output_budget: int | None = None
    optimization_policy: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    receipt: str | None = None  # signed token from an earlier QITO hop

    def validate(self) -> None:
        if not isinstance(self.application, str) or not self.application.strip():
            raise ValueError("application is required")
        if not isinstance(self.messages, list):
            raise ValueError("messages must be a list")
        if not isinstance(self.model, str) or not self.model.strip():
            raise ValueError("model is required")
        if not isinstance(self.provider, str):
            raise ValueError("provider must be a string")
        if self.conversation_id and (not isinstance(self.conversation_id, str) or len(self.conversation_id) > 200 or not self.conversation_id.strip()):
            raise ValueError("conversation_id must be a non-empty string of at most 200 characters")
        if not isinstance(self.metadata, Mapping):
            raise ValueError("metadata must be a mapping")
        if self.receipt is not None and not isinstance(self.receipt, str):
            raise ValueError("receipt must be a signed token string")
        if isinstance(self.receipt, str) and len(self.receipt) > 8192:
            raise ValueError("receipt token is too large")
        for name in ("context_window", "output_budget"):
            v = getattr(self, name)
            if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v <= 0):
                raise ValueError(f"{name} must be a positive integer")
        if self.context_window and self.output_budget and self.output_budget >= self.context_window:
            raise ValueError("output_budget must be smaller than context_window")


@dataclass(slots=True)
class QitoResult:
    request_id: str
    lifecycle_id: str
    application: str
    status: str  # optimized | unchanged | already_optimized
    messages: list[dict[str, Any]]
    original_tokens: int
    optimized_tokens: int
    saved_tokens: int
    compression_ratio: float
    compression_metrics: dict[str, Any]
    evidence_refs: dict[str, str]
    integrity_ok: bool
    duration_ms: float
    receipt: Any
    receipt_token: str
    context_window: int
    notes: list[str] = field(default_factory=list)
    token_count_source: str = "local_request_estimate"  # noqa: S105
    input_limit: int = 0
    output_reserve: int = 0
    needs_compaction: bool = False
    cost_target_tokens: int = 0
    cost_target_exceeded: bool = False
