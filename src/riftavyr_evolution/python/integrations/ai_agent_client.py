"""RIFTAVYR Evolution's single adapter to the public AI Agent API."""

from __future__ import annotations

from typing import Any, Mapping

import ai  # noqa: F401 - makes the Evolution python source root importable
from integrations import sync_router as router_module
from integrations.registration import ensure_registered

ensure_registered()

ModelRouter = router_module.EvolutionModelRouter


class EvolutionAIClient(ModelRouter):
    """Evolution task API backed by the central AI Agent execution lifecycle."""

    def _request(
        self,
        task: str,
        prompt: str,
        *,
        system: str = "",
        schema: Mapping[str, Any] | None = None,
        context_ids: tuple[str, ...] | list[str] = (),
        max_tokens: int = 1200,
        temperature: float = 0.0,
        complexity: str = "high",
        prompt_version: str = "evolution-adhoc-v1",
        provider: str = "",
        model: str = "",
        strict: bool = False,
        request_id: str = "",
    ):
        from ai_agent.contracts.common import ModelPreference
        from ai_agent.contracts.model_io import ModelRequest

        if strict and model and all(
            configured.model != model
            for configured in self.providers.values()
        ):
            raise ValueError(f"model {model!r} is not configured")

        request = ModelRequest(
            task=task,
            system=system,
            prompt=prompt,
            schema=dict(schema or {}),
            prompt_version=prompt_version,
            context_ids=list(context_ids),
            max_tokens=max_tokens,
            temperature=temperature,
            complexity=complexity,
        )
        preference = (
            ModelPreference(
                model=model,
                provider=provider,
                strict=strict,
            )
            if provider or model
            else None
        )
        return request, {
            "preference": preference,
            "request_id": request_id,
        }

    def execute_task(self, task: str, prompt: str, **options: Any):
        request, extra = self._request(task, prompt, **options)
        return self.call(request, **extra)

    async def aexecute_task(self, task: str, prompt: str, **options: Any):
        request, extra = self._request(task, prompt, **options)
        return await self.acall(request, **extra)

    def complete_text(self, prompt: str, **options: Any):
        return self.execute_task("summarize", prompt, **options)

    async def acomplete_text(self, prompt: str, **options: Any):
        return await self.aexecute_task("summarize", prompt, **options)

    def generate_structured(
        self,
        prompt: str,
        schema: Mapping[str, Any],
        *,
        task: str = "summarize",
        **options: Any,
    ):
        return self.execute_task(
            task,
            prompt,
            schema=schema,
            **options,
        )

    async def agenerate_structured(
        self,
        prompt: str,
        schema: Mapping[str, Any],
        *,
        task: str = "summarize",
        **options: Any,
    ):
        return await self.aexecute_task(
            task,
            prompt,
            schema=schema,
            **options,
        )

    def reason(self, prompt: str, **options: Any):
        return self.execute_task("root_cause", prompt, **options)

    async def areason(self, prompt: str, **options: Any):
        return await self.aexecute_task("root_cause", prompt, **options)

    def plan(self, prompt: str, **options: Any):
        return self.execute_task("hypothesis", prompt, **options)

    async def aplan(self, prompt: str, **options: Any):
        return await self.aexecute_task("hypothesis", prompt, **options)

    def review_plan(self, prompt: str, **options: Any):
        return self.execute_task("plan_review", prompt, **options)

    async def areview_plan(self, prompt: str, **options: Any):
        return await self.aexecute_task("plan_review", prompt, **options)

    def generate_code(self, prompt: str, **options: Any):
        return self.execute_task("codegen", prompt, **options)

    async def agenerate_code(self, prompt: str, **options: Any):
        return await self.aexecute_task("codegen", prompt, **options)


__all__ = ["EvolutionAIClient", "ModelRouter", "router_module"]
