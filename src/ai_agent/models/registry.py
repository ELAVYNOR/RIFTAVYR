"""Model registry."""
from __future__ import annotations

from ai_agent.contracts.common import TaskType
from ai_agent.contracts.providers import ModelSpec
from ai_agent.core.registry import Registry

__all__ = ["ModelRegistry"]


class ModelRegistry(Registry[ModelSpec]):
    def __init__(self) -> None:
        super().__init__("model")

    def add(self, spec: ModelSpec, *, replace: bool = False) -> ModelSpec:
        spec.validate()
        return self.register(spec.key, spec, replace=replace)

    def for_provider(self, provider: str) -> list[ModelSpec]:
        return sorted((m for m in self.values() if m.provider == provider), key=lambda m: -m.quality)

    def for_task(self, task: TaskType) -> list[ModelSpec]:
        return sorted((m for m in self.values() if m.supports(task.value)), key=lambda m: -m.quality)
