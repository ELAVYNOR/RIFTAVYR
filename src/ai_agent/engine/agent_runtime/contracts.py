"""Stable data contracts for the future RIFTAVYR agent runtime.

This module deliberately contains data models only. It does not execute tools,
grant permissions, bypass scope checks, or alter the existing 17-stage pipeline.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Mapping

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_MAX_TEXT_LENGTH = 8_000
_MAX_ARGUMENT_BYTES = 64 * 1024


class AgentRole(StrEnum):
    COORDINATOR = "coordinator"
    RECON = "recon"
    API_SECURITY = "api_security"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    BUSINESS_LOGIC = "business_logic"
    SAST = "sast"
    VERIFICATION = "verification"
    REPORTING = "reporting"


class TaskStatus(StrEnum):
    PENDING = "pending"
    READY = "ready"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ToolRisk(StrEnum):
    READ_ONLY = "read_only"
    CONTROLLED_TEST = "controlled_test"
    ACTIVE_PROBE = "active_probe"
    STATE_CHANGING = "state_changing"
    DESTRUCTIVE = "destructive"


class ToolResultStatus(StrEnum):
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    DENIED = "denied"
    WAITING_APPROVAL = "waiting_approval"
    CANCELLED = "cancelled"


def _required_text(name: str, value: str, *, max_length: int = _MAX_TEXT_LENGTH) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    if len(value) > max_length:
        raise ValueError(f"{name} exceeds {max_length} characters")


def _identifier(name: str, value: str) -> None:
    _required_text(name, value, max_length=128)
    if not _IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"{name} contains unsupported characters")


def _json_mapping(name: str, value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a mapping")
    copied = dict(value)
    try:
        encoded = json.dumps(copied, sort_keys=True, separators=(",", ":"), default=None)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must contain JSON-compatible values") from exc
    if len(encoded.encode("utf-8")) > _MAX_ARGUMENT_BYTES:
        raise ValueError(f"{name} exceeds {_MAX_ARGUMENT_BYTES} bytes")
    return copied


@dataclass(frozen=True, slots=True)
class AgentTask:
    """A bounded unit of agent work; scheduling and authorization happen elsewhere."""

    task_id: str
    scan_id: str
    agent_id: str
    role: AgentRole
    objective: str
    target: str
    required_capabilities: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()
    status: TaskStatus = TaskStatus.PENDING
    attempt: int = 0
    max_attempts: int = 2
    stage_id: str | None = None
    created_at: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )

    def __post_init__(self) -> None:
        _identifier("task_id", self.task_id)
        _identifier("scan_id", self.scan_id)
        _identifier("agent_id", self.agent_id)
        _required_text("objective", self.objective)
        _required_text("target", self.target, max_length=2_048)
        if self.stage_id is not None:
            _identifier("stage_id", self.stage_id)
        if not isinstance(self.role, AgentRole):
            raise ValueError("role must be an AgentRole")
        if not isinstance(self.status, TaskStatus):
            raise ValueError("status must be a TaskStatus")
        if type(self.attempt) is not int or self.attempt < 0:
            raise ValueError("attempt must be a non-negative integer")
        if type(self.max_attempts) is not int or self.max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        if not isinstance(self.required_capabilities, tuple):
            raise ValueError("required_capabilities must be a tuple")
        if not isinstance(self.depends_on, tuple):
            raise ValueError("depends_on must be a tuple")
        if self.attempt > self.max_attempts:
            raise ValueError("attempt cannot exceed max_attempts")
        if len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("depends_on cannot contain duplicates")
        if self.task_id in self.depends_on:
            raise ValueError("a task cannot depend on itself")
        for capability in self.required_capabilities:
            _identifier("required capability", capability)
        for dependency in self.depends_on:
            _identifier("dependency task_id", dependency)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["role"] = self.role.value
        data["status"] = self.status.value
        return data


@dataclass(frozen=True, slots=True)
class AgentContext:
    """Minimal shared context. Scope remains authoritative in ScopeEngine."""

    scan_id: str
    target: str
    scope_fingerprint: str
    stage_id: str | None = None
    identity_id: str | None = None
    evidence_ids: tuple[str, ...] = ()
    constraints: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _identifier("scan_id", self.scan_id)
        _required_text("target", self.target, max_length=2_048)
        _required_text("scope_fingerprint", self.scope_fingerprint, max_length=256)
        if self.stage_id is not None:
            _identifier("stage_id", self.stage_id)
        if self.identity_id is not None:
            _identifier("identity_id", self.identity_id)
        if not isinstance(self.evidence_ids, tuple):
            raise ValueError("evidence_ids must be a tuple")
        if not isinstance(self.constraints, tuple):
            raise ValueError("constraints must be a tuple")
        for evidence_id in self.evidence_ids:
            _identifier("evidence_id", evidence_id)
        for constraint in self.constraints:
            _required_text("constraint", constraint, max_length=1_000)

    @property
    def target_fingerprint(self) -> str:
        return self.scope_fingerprint

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "scope_fingerprint": self.scope_fingerprint,
            "stage_id": self.stage_id,
            "identity_id": self.identity_id,
            "evidence_ids": list(self.evidence_ids),
            "constraints": list(self.constraints),
        }


@dataclass(frozen=True, slots=True)
class ToolInvocation:
    """A request to a registered tool; this object itself grants no execution rights."""

    invocation_id: str
    scan_id: str
    task_id: str
    tool_name: str
    target: str
    risk: ToolRisk
    arguments: Mapping[str, Any] = field(default_factory=dict)
    approval_id: str | None = None

    def __post_init__(self) -> None:
        _identifier("invocation_id", self.invocation_id)
        if self.approval_id is not None:
            _identifier("approval_id", self.approval_id)
        _identifier("scan_id", self.scan_id)
        _identifier("task_id", self.task_id)
        _identifier("tool_name", self.tool_name)
        _required_text("target", self.target, max_length=2_048)
        if not isinstance(self.risk, ToolRisk):
            raise ValueError("risk must be a ToolRisk")
        object.__setattr__(self, "arguments", _json_mapping("arguments", self.arguments))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["risk"] = self.risk.value
        return data


@dataclass(frozen=True, slots=True)
class ToolResult:
    """A compact tool outcome; large/raw response bodies belong in evidence storage."""

    invocation_id: str
    status: ToolResultStatus
    summary: str
    artifact_paths: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = ()
    error_code: str | None = None
    approval_id: str | None = None

    def __post_init__(self) -> None:
        _identifier("invocation_id", self.invocation_id)
        if self.approval_id is not None:
            _identifier("approval_id", self.approval_id)
        if not isinstance(self.status, ToolResultStatus):
            raise ValueError("status must be a ToolResultStatus")
        _required_text("summary", self.summary)
        if self.error_code is not None:
            _identifier("error_code", self.error_code)
        if not isinstance(self.artifact_paths, tuple):
            raise ValueError("artifact_paths must be a tuple")
        if not isinstance(self.finding_ids, tuple):
            raise ValueError("finding_ids must be a tuple")
        for path in self.artifact_paths:
            _required_text("artifact_path", path, max_length=2_048)
        for finding_id in self.finding_ids:
            _identifier("finding_id", finding_id)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data
