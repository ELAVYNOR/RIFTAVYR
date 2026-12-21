"""Root and specialist agent registry plus runtime factory."""
from __future__ import annotations

from typing import Callable

from ai_agent.contracts.agents import AgentRuntime, AgentSpec
from ai_agent.contracts.common import TaskType
from ai_agent.core.errors import AgentNotFoundError, ContractValidationError
from ai_agent.core.registry import Registry

__all__ = ["AgentRegistry", "AgentFactory", "RuntimeConstructor"]

RuntimeConstructor = Callable[[AgentSpec], AgentRuntime]


class AgentRegistry(Registry[AgentSpec]):
    def __init__(self) -> None:
        super().__init__("agent")

    def add(self, spec: AgentSpec, *, replace: bool = False) -> AgentSpec:
        if not spec.agent_id or spec.role not in ("root", "specialist") or spec.max_turns < 1:
            raise ContractValidationError(f"invalid agent spec {spec.agent_id!r}")
        return self.register(spec.agent_id, spec, replace=replace)

    def roots(self) -> list[AgentSpec]:
        return [a for a in self.values() if a.role == "root"]

    def specialists(self) -> list[AgentSpec]:
        return [a for a in self.values() if a.role == "specialist"]

    def for_task(self, task: TaskType) -> list[AgentSpec]:
        return [a for a in self.values() if a.handles(task)]


class AgentFactory:
    def __init__(self) -> None:
        self._constructors: dict[str, RuntimeConstructor] = {}

    def register_runtime(self, name: str, constructor: RuntimeConstructor, *, replace: bool = False) -> None:
        if name in self._constructors and not replace:
            raise ContractValidationError(f"agent runtime {name!r} already registered")
        self._constructors[name] = constructor

    def create(self, spec: AgentSpec) -> AgentRuntime:
        constructor = self._constructors.get(spec.runtime)
        if constructor is None:
            raise AgentNotFoundError(f"no agent runtime {spec.runtime!r} registered for agent {spec.agent_id!r}")
        return constructor(spec)
