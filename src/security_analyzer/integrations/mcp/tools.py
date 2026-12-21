"""Generic MCP discovery and controlled dispatch tools."""
from __future__ import annotations

from security_analyzer.agent_runtime.contracts import AgentRole, ToolResult, ToolResultStatus, ToolRisk
from security_analyzer.tools.base import ToolScopeError
from security_analyzer.tools.models import ToolDefinition

_ROLES = (AgentRole.RECON, AgentRole.API_SECURITY, AgentRole.AUTHENTICATION,
          AgentRole.AUTHORIZATION, AgentRole.BUSINESS_LOGIC, AgentRole.SAST,
          AgentRole.VERIFICATION)

def build_mcp_tools(manager):
    async def list_connections(context, args):
        rows = manager.list_connections()
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED,
                          f"Found {len(rows)} configured MCP connections")
    async def list_tools(context, args):
        try:
            rows = await manager.list_tools(
                args["connection"], scan_target=context.scan.target,
                scope_engine=context.scope_engine,
                scope_fingerprint=context.scan.scope_fingerprint,
            )
        except PermissionError as exc:
            raise ToolScopeError("MCP connection was rejected by scope policy") from exc
        rel = f"integrations/mcp/{args['connection']}_tools_{context.invocation_id}.json"
        context.workspace.write_json_atomic(rel, {"tools": rows})
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED,
                          f"Discovered {len(rows)} allowlisted MCP tools",
                          artifact_paths=(rel,))
    async def call_tool(context, args):
        try:
            result = await manager.call_tool(
                args["connection"], args["tool_name"], args.get("arguments", {}),
                scan_target=context.scan.target, scope_engine=context.scope_engine,
                scope_fingerprint=context.scan.scope_fingerprint,
                # ToolRisk.CONTROLLED_TEST requires the ToolExecutor's exact human approval.
                approved=True,
            )
        except PermissionError as exc:
            raise ToolScopeError("MCP call was rejected by scope policy") from exc
        # MCP response content is persisted only as a bounded, scan-scoped artifact.
        rel = f"integrations/mcp/{context.invocation_id}.json"
        context.workspace.write_json_atomic(rel, {"connection": args["connection"],
            "tool_name": args["tool_name"], "result": result})
        is_error = isinstance(result, dict) and bool(result.get("isError"))
        return ToolResult(context.invocation_id,
                          ToolResultStatus.PARTIAL if is_error else ToolResultStatus.SUCCEEDED,
                          "MCP server reported a tool error" if is_error
                          else "MCP tool completed; output saved as a bounded artifact",
                          artifact_paths=(rel,),
                          error_code="mcp_tool_error" if is_error else None)
    return (
        ToolDefinition("mcp.list_connections", "List configured MCP connections without exposing credentials",
            ToolRisk.READ_ONLY, list_connections, _ROLES, "mcp_discovery",
            (), (), timeout_sec=10, max_concurrency=2, requires_scope=True),
        ToolDefinition("mcp.list_tools", "Discover allowlisted tools on a target-bound MCP connection",
            ToolRisk.READ_ONLY, list_tools, _ROLES, "mcp_discovery",
            ("connection",), ("connection",), timeout_sec=90, max_concurrency=1),
        ToolDefinition("mcp.call", "Call an allowlisted MCP tool after scope validation and human approval",
            ToolRisk.CONTROLLED_TEST, call_tool, _ROLES[:-1], "mcp_call",
            ("connection", "tool_name"), ("connection", "tool_name", "arguments"),
            timeout_sec=150, max_concurrency=1),
    )
