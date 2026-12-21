"""Typed models for RIFTAVYR's agent orchestration layer."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Mapping

from ai_agent.engine.agent_runtime.contracts import AgentRole, TaskStatus

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_MAX_PAYLOAD_BYTES = 64 * 1024


def _check_id(name: str, value: str) -> None:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValueError(f"{name} must be a canonical identifier")


def _safe_mapping(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("payload must be a mapping")
    result = dict(value)
    try:
        encoded = json.dumps(result, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ValueError("payload must contain JSON-compatible values") from exc
    if len(encoded.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        raise ValueError("payload exceeds 64 KiB")
    return result


@dataclass(frozen=True, slots=True)
class AgentDefinition:
    agent_id: str
    role: AgentRole
    name: str
    description: str
    capabilities: tuple[str, ...] = ()
    enabled: bool = True
    max_concurrency: int = 1
    timeout_sec: float = 300.0

    def __post_init__(self) -> None:
        _check_id("agent_id", self.agent_id)
        if not isinstance(self.role, AgentRole):
            raise ValueError("role must be an AgentRole")
        for name, value in (("name", self.name), ("description", self.description)):
            if not isinstance(value, str) or not value.strip() or len(value) > 2_000:
                raise ValueError(f"{name} must be non-empty and at most 2000 characters")
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be boolean")
        if not isinstance(self.capabilities, tuple):
            raise ValueError("capabilities must be a tuple")
        if type(self.max_concurrency) is not int or not 1 <= self.max_concurrency <= 32:
            raise ValueError("max_concurrency must be an integer from 1 to 32")
        if isinstance(self.timeout_sec, bool) or not isinstance(self.timeout_sec, (int, float)) or not 1 <= float(self.timeout_sec) <= 86400:
            raise ValueError("timeout_sec must be between 1 and 86400")
        for capability in self.capabilities:
            _check_id("capability", capability)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["role"] = self.role.value
        return result


@dataclass(frozen=True, slots=True)
class AgentOutcome:
    task_id: str
    agent_id: str
    status: TaskStatus
    summary: str
    finding_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    data: Mapping[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    completed_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def __post_init__(self) -> None:
        _check_id("task_id", self.task_id)
        _check_id("agent_id", self.agent_id)
        if self.status not in {
            TaskStatus.SUCCEEDED, TaskStatus.PARTIAL, TaskStatus.FAILED,
            TaskStatus.CANCELLED, TaskStatus.WAITING_APPROVAL,
        }:
            raise ValueError("outcome status is not supported")
        if not isinstance(self.summary, str) or not self.summary.strip() or len(self.summary) > 8_000:
            raise ValueError("summary must be non-empty and at most 8000 characters")
        for value in (*self.finding_ids, *self.evidence_ids):
            _check_id("finding/evidence id", value)
        if self.error_code is not None:
            _check_id("error_code", self.error_code)
        object.__setattr__(self, "data", _safe_mapping(self.data))

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["status"] = self.status.value
        return result


@dataclass(frozen=True, slots=True)
class AgentMessage:
    message_id: str
    scan_id: str
    sender_id: str
    recipient_id: str
    message_type: str
    content: str
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def __post_init__(self) -> None:
        for name in ("message_id", "scan_id", "sender_id", "recipient_id", "message_type"):
            _check_id(name, getattr(self, name))
        if not isinstance(self.content, str) or not self.content.strip() or len(self.content) > 8_000:
            raise ValueError("content must be non-empty and at most 8000 characters")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AgentEvent:
    event_type: str
    scan_id: str
    task_id: str
    agent_id: str
    status: str
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in ("event_type", "scan_id", "task_id", "agent_id", "status"):
            _check_id(name, getattr(self, name))
        object.__setattr__(self, "details", _safe_mapping(self.details))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
