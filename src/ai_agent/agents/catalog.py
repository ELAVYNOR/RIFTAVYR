"""Built-in specialist registrations and the default prompt runtime."""
from __future__ import annotations

import json

from ai_agent.contracts.agents import AgentResult, AgentServices, AgentSpec, SpecialistSpec
from ai_agent.contracts.common import AIRequest, TaskType
from ai_agent.planning.specialist_profiles import PROFILE_BY_ID
from ai_agent.prompts.texts import SPECIALIST_SYSTEM

__all__ = ["builtin_specialists", "PromptRuntime"]


def builtin_specialists() -> list[SpecialistSpec]:
    return [SpecialistSpec(agent_id=p.profile_id, description=p.description, skills=p.skills,
                           max_turns=p.max_turns, domain=p.categories[0] if p.categories else p.profile_id)
            for p in PROFILE_BY_ID.values()]


class PromptRuntime:
    """Single-turn runtime using central prompt and skill registries."""

    def __init__(self, spec: AgentSpec) -> None:
        self._spec = spec

    async def run(self, request: AIRequest, spec: AgentSpec, services: AgentServices) -> AgentResult:
        system = request.system
        if not system:
            if spec.prompt_id:
                if services.prompts is None:
                    raise RuntimeError("agent prompt registry is unavailable")
                prompt = services.prompts.require(spec.prompt_id)
                values = {
                    "agent_id": spec.agent_id,
                    "description": spec.description,
                    "prompt": request.prompt,
                    "input": json.dumps(request.input, sort_keys=True, default=str),
                    "project": request.project.project,
                    "task_type": request.task_type.value,
                }
                system = prompt.render(**{
                    key: value for key, value in values.items()
                    if key in prompt.variables()
                })
            else:
                system = SPECIALIST_SYSTEM.format(agent_id=spec.agent_id, description=spec.description)
        if spec.skills:
            if services.skills is None:
                raise RuntimeError("agent skill registry is unavailable")
            for skill_id in spec.skills:
                body = services.skills.render(skill_id)
                if body:
                    system += f"\n\n## Skill: {skill_id}\n{body}"
        response = await services.generate(AIRequest(
            project=request.project, task_type=TaskType.REASONING,
            prompt=request.prompt or f"Run the {spec.agent_id} analysis on the supplied input.",
            system=system, input=request.input, context_refs=request.context_refs,
            output_schema=request.output_schema, model_preference=request.model_preference,
            max_output_tokens=request.max_output_tokens, timeout_sec=request.timeout_sec))
        # Usage is accounted by the orchestrator through services.generate; do not report it twice.
        return AgentResult(output=response.output, text=response.text)
