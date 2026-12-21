"""Registers the generic engine tools (migrated from the Security Analyzer agent engine) in ToolRegistry."""
from __future__ import annotations

import importlib

from ai_agent.contracts.tools import ToolRisk, ToolSpec
from ai_agent.core.errors import ProjectCapabilityError
from ai_agent.tools.registry import ToolRegistry

__all__ = ["ENGINE_TOOLS", "register_engine_tools", "verify_engine_tools"]

_E = "ai_agent.engine.agent_engine.tools."
R, C = ToolRisk.READ_ONLY, ToolRisk.CONTROLLED_TEST
ENGINE_TOOLS: tuple[tuple[str, str, ToolRisk], ...] = (
    ("view_agent_graph", _E + "agents_graph.tools", R), ("wait_for_agents", _E + "agents_graph.tools", R),
    ("create_agent", _E + "agents_graph.tools", C), ("send_message_to_agent", _E + "agents_graph.tools", C),
    ("stop_agent", _E + "agents_graph.tools", C), ("agent_finish", _E + "agents_graph.tools", C),
    ("load_skill", _E + "load_skill.tool", R),
    ("remember_investigation", _E + "memory.tools", C), ("checkpoint_investigation", _E + "memory.tools", C),
    ("recall_investigation_memory", _E + "memory.tools", R),
    ("record_investigation_discovery", _E + "investigation.planning", C),
    ("dispatch_pending_investigation_tasks", _E + "investigation.planning", C),
    ("list_adaptive_tasks", _E + "investigation.planning", R),
    ("web_search", _E + "web_search.tool", R), ("web_get_contents", _E + "web_search.tool", R),
    ("wait_for_user", _E + "wait_for_user.tool", R),
    ("list_mcps", _E + "mcp.agent_tools", R), ("describe_mcp", _E + "mcp.agent_tools", R),
    ("search_mcp_tools", _E + "mcp.agent_tools", R), ("get_mcp_tool_schema", _E + "mcp.agent_tools", R),
    ("call_mcp", _E + "mcp.agent_tools", C),
)


def _engine_only(name: str):
    async def handler(_arguments):
        raise ProjectCapabilityError(f"tool {name!r} runs inside the agent engine runtime, not via direct invoke")
    return handler


def register_engine_tools(registry: ToolRegistry) -> int:
    n = 0
    for name, module, risk in ENGINE_TOOLS:
        if registry.spec(name) is None:
            registry.register(ToolSpec(name=name, description=f"engine tool ({module.rsplit('.', 1)[-1]})", risk=risk,
                                       provided_by="ai_agent.engine"), _engine_only(name))
            n += 1
    return n


def verify_engine_tools() -> list[str]:
    """Names declared above that their module does not export (needs the host bound)."""
    return [n for n, m, _ in ENGINE_TOOLS if not hasattr(importlib.import_module(m), n)]
