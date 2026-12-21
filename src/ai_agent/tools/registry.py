"""Generic tool registry. Project tools are supplied by ToolProvider and are never executed above the allowed risk."""
from __future__ import annotations

import inspect
from typing import Any, Mapping

from ai_agent.contracts.common import ProjectIdentity
from ai_agent.contracts.project import ToolProvider
from ai_agent.contracts.tools import ToolHandler, ToolRisk, ToolSpec
from ai_agent.core.errors import ProjectCapabilityError, RegistryError

__all__ = ["ToolRegistry"]


class ToolRegistry:
    def __init__(self) -> None:
        self._local: dict[str, tuple[ToolSpec, ToolHandler]] = {}
        self._providers: dict[str, ToolProvider] = {}

    def register(self, spec: ToolSpec, handler: ToolHandler, *, replace: bool = False) -> None:
        if spec.name in self._local and not replace:
            raise RegistryError(f"tool {spec.name!r} is already registered")
        self._local[spec.name] = (spec, handler)

    def attach_provider(self, project: str, provider: ToolProvider) -> None:
        self._providers[project] = provider

    def detach_provider(self, project: str) -> None:
        self._providers.pop(project, None)

    def specs(self, project: str | None = None) -> list[ToolSpec]:
        specs = [s for s, _ in self._local.values()]
        if project and project in self._providers:
            specs.extend(self._providers[project].list_tools())
        return specs

    def spec(self, name: str, project: str | None = None) -> ToolSpec | None:
        return next((s for s in self.specs(project) if s.name == name), None)

    async def invoke(self, identity: ProjectIdentity, name: str, arguments: Mapping[str, Any], *,
                     max_risk: ToolRisk = ToolRisk.READ_ONLY) -> Any:
        spec = self.spec(name, identity.project)
        if spec is None:
            raise ProjectCapabilityError(f"tool {name!r} is not available to project {identity.project!r}")
        if spec.risk > max_risk:
            raise ProjectCapabilityError(f"tool {name!r} risk {spec.risk.name} exceeds allowed {max_risk.name}")
        if name in self._local:
            result = self._local[name][1](arguments)
            return await result if inspect.isawaitable(result) else result
        return await self._providers[identity.project].invoke(identity, name, arguments)
