"""Thin project client: the approved way for any application to use AI Agent."""
from __future__ import annotations

from typing import Any, Mapping

from ai_agent import api
from ai_agent.contracts.common import AIRequest, AIResponse, ProjectIdentity, TaskType
from ai_agent.contracts.project import ProjectCapabilities, ProjectRegistration
from ai_agent.integrations.sync_bridge import run_sync

__all__ = ["ProjectAIClient"]


class ProjectAIClient:
    """Binds one project identity to the central API; holds no provider, router or prompt logic."""

    def __init__(self, project: str, capabilities: ProjectCapabilities | None = None, *, run_id: str = "") -> None:
        self.identity = ProjectIdentity(project, run_id=run_id)
        self.identity.validate()
        self._capabilities = capabilities or ProjectCapabilities()

    def register(self) -> None:
        api.register_project(ProjectRegistration(self.identity.project, self._capabilities))

    async def ensure_ready(self) -> None:
        self.register()
        await api.initialize()

    def request(self, task: TaskType, prompt: str = "", **fields: Any) -> AIRequest:
        return AIRequest(project=self.identity, task_type=task, prompt=prompt, **fields)

    async def execute(self, task: TaskType, prompt: str = "", **fields: Any) -> AIResponse:
        await self.ensure_ready()
        return await api.execute_task(self.request(task, prompt, **fields))

    async def structured(self, prompt: str, schema: Mapping[str, Any], **fields: Any) -> AIResponse:
        await self.ensure_ready()
        return await api.generate_structured(self.identity, prompt, schema, **fields)

    def execute_sync(self, task: TaskType, prompt: str = "", *, timeout: float | None = None, **fields: Any) -> AIResponse:
        return run_sync(self.execute(task, prompt, **fields), timeout)

    def structured_sync(self, prompt: str, schema: Mapping[str, Any], *, timeout: float | None = None, **fields: Any) -> AIResponse:
        return run_sync(self.structured(prompt, schema, **fields), timeout)
