"""Registers the migrated security specialists (injection, xss, ssrf, ...) as AgentRegistry specialists."""
from __future__ import annotations

from ai_agent.agents.registry import AgentRegistry
from ai_agent.contracts.agents import SpecialistSpec
from ai_agent.contracts.tools import ToolRisk

__all__ = ["register_engine_specialists"]


def register_engine_specialists(agents: AgentRegistry) -> list[str]:
    from ai_agent.engine.agent_engine.specialists.registry import default_registry

    added: list[str] = []
    for specialist in default_registry().all():
        s = specialist.spec
        if agents.get(s.agent_id) is not None:
            continue
        agents.add(SpecialistSpec(agent_id=s.agent_id, description=s.role, tools=tuple(sorted(s.allowed_tools)),
                                  domain=",".join(sorted(s.categories)), max_turns=max(1, s.max_tool_calls),
                                  max_tool_risk=ToolRisk.CONTROLLED_TEST))
        added.append(s.agent_id)
    return added
