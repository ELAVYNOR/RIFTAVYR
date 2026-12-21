"""Project capability registry. AI Agent never imports a project; projects register here."""
from __future__ import annotations

from typing import Iterable

from ai_agent.contracts.common import ProjectIdentity
from ai_agent.contracts.project import ProjectCapabilities, ProjectRegistration
from ai_agent.core.errors import ProjectCapabilityError, RegistryError

__all__ = ["ProjectRegistry"]


class ProjectRegistry:
    def __init__(self) -> None:
        self._items: dict[str, ProjectRegistration] = {}

    def register(self, registration: ProjectRegistration, *, replace: bool = False) -> None:
        ProjectIdentity(registration.project).validate()
        if registration.project in self._items and not replace:
            raise RegistryError(f"project {registration.project!r} already registered")
        self._items[registration.project] = registration

    def get(self, project: str) -> ProjectCapabilities | None:
        item = self._items.get(project)
        return item.capabilities if item else None

    def require(self, project: str, names: Iterable[str]) -> ProjectCapabilities:
        caps = self.get(project) or ProjectCapabilities()
        missing = sorted(set(names) - caps.provided())
        if missing:
            raise ProjectCapabilityError(f"project {project!r} does not provide: {', '.join(missing)}")
        return caps
