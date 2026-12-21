"""Capabilities a project may offer AI Agent. Every capability is optional."""
from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from ai_agent.contracts.common import Budget, ProjectIdentity, TaskType
from ai_agent.contracts.memory import MemoryStore
from ai_agent.contracts.tools import ToolSpec

__all__ = [
    "ProjectContextProvider", "EvidenceProvider", "ToolProvider", "ScopeProvider", "WorkspaceProvider",
    "BudgetProvider", "ArtifactProvider", "ApprovalProvider", "TelemetryProvider", "ProjectCapabilities",
    "ProjectRegistration",
]


@runtime_checkable
class ProjectContextProvider(Protocol):
    async def get_context(self, project: ProjectIdentity, task_type: TaskType) -> Mapping[str, Any]: ...


@runtime_checkable
class EvidenceProvider(Protocol):
    async def get_evidence(self, project: ProjectIdentity, ref_ids: Sequence[str]) -> Mapping[str, str]: ...


@runtime_checkable
class ToolProvider(Protocol):
    def list_tools(self) -> Sequence[ToolSpec]: ...

    async def invoke(self, project: ProjectIdentity, name: str, arguments: Mapping[str, Any]) -> Any: ...


@runtime_checkable
class ScopeProvider(Protocol):
    def is_in_scope(self, project: ProjectIdentity, target: str) -> bool: ...


@runtime_checkable
class WorkspaceProvider(Protocol):
    def read_text(self, project: ProjectIdentity, relative_path: str) -> str: ...


@runtime_checkable
class BudgetProvider(Protocol):
    def allocation(self, project: ProjectIdentity, task_type: TaskType) -> Budget | None: ...


@runtime_checkable
class ArtifactProvider(Protocol):
    async def put_artifact(self, project: ProjectIdentity, name: str, content: bytes) -> str: ...

    async def get_artifact(self, project: ProjectIdentity, ref: str) -> bytes: ...


@runtime_checkable
class ApprovalProvider(Protocol):
    async def request_approval(self, project: ProjectIdentity, action: str, details: Mapping[str, Any]) -> bool: ...


@runtime_checkable
class TelemetryProvider(Protocol):
    def emit(self, event: str, fields: Mapping[str, Any]) -> None: ...


@dataclass(frozen=True, slots=True)
class ProjectCapabilities:
    context: ProjectContextProvider | None = None
    evidence: EvidenceProvider | None = None
    tools: ToolProvider | None = None
    scope: ScopeProvider | None = None
    workspace: WorkspaceProvider | None = None
    memory: MemoryStore | None = None
    budget: BudgetProvider | None = None
    artifacts: ArtifactProvider | None = None
    approval: ApprovalProvider | None = None
    telemetry: TelemetryProvider | None = None
    qito_adapter: Any | None = None

    def provided(self) -> frozenset[str]:
        return frozenset(f.name for f in fields(self) if getattr(self, f.name) is not None)


@dataclass(frozen=True, slots=True)
class ProjectRegistration:
    project: str
    capabilities: ProjectCapabilities = ProjectCapabilities()
