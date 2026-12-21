"""Central model router: preference, configured routes, then quality order."""
from __future__ import annotations

from dataclasses import dataclass

from ai_agent.config.schema import RoutingConfig
from ai_agent.contracts.common import AIRequest
from ai_agent.contracts.providers import ModelProvider, ModelSpec
from ai_agent.core.errors import ModelNotFoundError, ProviderUnavailableError
from ai_agent.models.registry import ModelRegistry
from ai_agent.models.routing import rank
from ai_agent.providers.registry import ProviderRegistry

__all__ = ["Route", "ModelRouter"]


@dataclass(frozen=True, slots=True)
class Route:
    provider: ModelProvider
    model: ModelSpec


class ModelRouter:
    def __init__(self, providers: ProviderRegistry, models: ModelRegistry, routing: RoutingConfig) -> None:
        self._providers = providers
        self._models = models
        self._routing = routing

    def _expand(self, entry: str, task_value: str) -> list[ModelSpec]:
        provider, _, model_id = entry.partition("/")
        if model_id:
            spec = self._models.get(entry)
            return [spec] if spec else []
        return [m for m in self._models.for_provider(provider) if m.supports(task_value)]

    def candidates(self, request: AIRequest) -> list[Route]:
        task = request.task_type
        specs: list[ModelSpec] = []
        pref = request.model_preference
        if pref and (pref.model or pref.provider):
            specs.extend(self._preferred(pref.provider, pref.model))
            if pref.strict and not specs:
                raise ModelNotFoundError(f"preferred model {pref.provider}/{pref.model} is not available")
        if not (pref and pref.strict):
            entries = self._routing.routes.get(task.value) or self._routing.default
            if entries:
                for entry in entries:
                    specs.extend(self._expand(entry, task.value))
                complexity = str(request.metadata.get("complexity") or "")
                if complexity:
                    specs = self._ranked(specs, complexity)
            else:
                available = self._models.for_task(task)
                complexity = str(request.metadata.get("complexity") or "")
                specs.extend(self._ranked(available, complexity) if complexity else available)
        pinned_order = {
            provider: index
            for index, provider in enumerate(self._routing.pinned)
        }
        if pinned_order:
            specs = sorted(
                specs,
                key=lambda model: (
                    (0, pinned_order[model.provider])
                    if model.provider in pinned_order
                    else (1, 0)
                ),
            )

        routes: list[Route] = []
        seen: set[str] = set()
        for spec in specs:
            provider = self._providers.get(spec.provider)
            if provider is None or spec.key in seen or not spec.supports(task.value):
                continue
            if request.output_schema is not None and not spec.supports_structured_output:
                continue
            seen.add(spec.key)
            routes.append(Route(provider, spec))
        if not routes:
            raise ProviderUnavailableError(
                f"no available provider/model for task {task.value!r}", details={"unavailable": dict(self._providers.unavailable)})
        return routes

    def _ranked(self, specs: list[ModelSpec], complexity: str) -> list[ModelSpec]:
        def cost(model: ModelSpec) -> float:
            value = model.cost(1000, 1000)
            return float("inf") if value is None else value

        def local(model: ModelSpec) -> bool:
            provider = self._providers.spec(model.provider)
            return bool(provider and provider.local)

        def offline(model: ModelSpec) -> bool:
            provider = self._providers.spec(model.provider)
            return bool(provider and provider.options.get("offline"))

        return rank(specs, complexity=complexity, quality=lambda m: m.quality, cost=cost, local=local, offline=offline)

    def _preferred(self, provider: str, model: str) -> list[ModelSpec]:
        if provider and model:
            known = self._models.get(f"{provider}/{model}")
            if known:
                return [known]
            if self._providers.get(provider):
                return [ModelSpec(model_id=model, provider=provider)]
            return []
        if provider:
            return self._models.for_provider(provider)
        return [m for m in self._models.values() if m.model_id == model]
