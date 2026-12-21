"""Agent and specialist contracts."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Mapping, Protocol, runtime_checkable

from ai_agent.contracts.common import AIRequest, AIResponse, TaskType, Usage
from ai_agent.contracts.memory import MemoryStore
from ai_agent.contracts.project import ProjectCapabilities
from ai_agent.contracts.tools import ToolRisk
from ai_agent.prompts.registry import PromptRegistry

if TYPE_CHECKING:  # runtime import would be circular: skills.registry -> contracts.tools -> contracts package
    from ai_agent.skills.registry import SkillRegistry

__all__ = ["AgentSpec", "SpecialistSpec", "AgentServices", "AgentResult", "AgentRuntime"]


@dataclass(frozen=True, slots=True)
class AgentSpec:
    agent_id: str
    role: str = "root"
    description: str = ""
    task_types: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    skills: tuple[str, ...] = ()
    prompt_id: str = ""
    runtime: str = "default"
    required_capabilities: tuple[str, ...] = ()
    max_tool_risk: ToolRisk = ToolRisk.READ_ONLY
    max_turns: int = 24

    def handles(self, task: TaskType) -> bool:
        return not self.task_types or task.value in self.task_types


@dataclass(frozen=True, slots=True)
class SpecialistSpec(AgentSpec):
    domain: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "role", "specialist")


@dataclass(frozen=True, slots=True)
class AgentServices:
    generate: Callable[[AIRequest], Awaitable[AIResponse]]
    invoke_tool: Callable[[str, Mapping[str, Any]], Awaitable[Any]]
    memory: MemoryStore
    project: ProjectCapabilities | None = None
    prompts: PromptRegistry | None = None
    skills: SkillRegistry | None = None


@dataclass(frozen=True, slots=True)
class AgentResult:
    output: Mapping[str, Any] | None = None
    text: str = ""
    usage: Usage = field(default_factory=Usage)
    notes: tuple[str, ...] = ()


@runtime_checkable
class AgentRuntime(Protocol):
    async def run(self, request: AIRequest, spec: AgentSpec, services: AgentServices) -> AgentResult: ...
