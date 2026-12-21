"""Agent-facing Burp tools. Replay is always approval-gated by ToolExecutor."""
from __future__ import annotations

from security_analyzer.agent_runtime.contracts import AgentRole, ToolResult, ToolResultStatus, ToolRisk
from security_analyzer.tools.base import ToolScopeError
from security_analyzer.tools.models import ToolDefinition

_ROLES = (AgentRole.RECON, AgentRole.API_SECURITY, AgentRole.AUTHENTICATION,
          AgentRole.AUTHORIZATION, AgentRole.BUSINESS_LOGIC, AgentRole.VERIFICATION)

def build_proxy_tools(service):
    async def list_requests(context, args):
        try:
            page_result = await service.list_requests_paginated(
                page_size=min(int(args.get("limit", 25)), 100),
                max_results=min(max(int(args.get("limit", 25)), 1), 5000),
                filter_query=args.get("filter"),
                scope_engine=context.scope_engine,
                scope_fingerprint=context.scan.scope_fingerprint,
            )
            rows = page_result["requests"]
        except PermissionError as exc:
            raise ToolScopeError("Proxy inspection was rejected by scope policy") from exc
        rel = f"integrations/proxy/requests_{context.invocation_id}.json"
        context.workspace.write_json_atomic(rel, {
            "requests": rows,
            "pagination": {key: value for key, value in page_result.items() if key != "requests"},
        })
        completeness = "complete" if page_result.get("complete") else "partial"
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED,
                          f"Retrieved {len(rows)} captured proxy requests ({completeness} history)",
                          artifact_paths=(rel,))
    async def get_request(context, args):
        try:
            data = await service.get_request(
                args["request_id"], scope_engine=context.scope_engine,
                scope_fingerprint=context.scan.scope_fingerprint,
            )
        except PermissionError as exc:
            raise ToolScopeError("Proxy request is outside the active scope") from exc
        rel = f"integrations/proxy/request_{context.invocation_id}.json"
        context.workspace.write_json_atomic(rel, data)
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED,
                          "Retrieved captured request metadata",
                          artifact_paths=(rel,))
    async def replay(context, args):
        try:
            result = await service.replay_request(
                args["request_id"], scope_engine=context.scope_engine,
                scope_fingerprint=context.scan.scope_fingerprint,
                modifications=args.get("modifications"),
                # ToolRisk.CONTROLLED_TEST is approval-gated by ToolExecutor before
                # this handler can run; this is the post-approval execution signal.
                approved_state_change=True,
            )
        except PermissionError as exc:
            raise ToolScopeError("Proxy replay was rejected by scope policy") from exc
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED,
                          f"Proxy replay completed with HTTP {result.get('status_code')}",
                          artifact_paths=("logs/proxy_history.jsonl",))
    return (
        ToolDefinition("proxy.list_requests", "List bounded captured requests from the configured Burp project",
            ToolRisk.READ_ONLY, list_requests, _ROLES, "proxy_read",
            (), ("limit", "filter"), timeout_sec=45, max_concurrency=1),
        ToolDefinition("proxy.get_request", "Inspect metadata for one captured request without returning credentials or raw bodies",
            ToolRisk.READ_ONLY, get_request, _ROLES, "proxy_read",
            ("request_id",), ("request_id",), timeout_sec=45, max_concurrency=1),
        ToolDefinition("proxy.replay_request", "Replay a captured request after scope validation and human approval",
            ToolRisk.CONTROLLED_TEST, replay, _ROLES[:-1], "proxy_replay",
            ("request_id",), ("request_id", "modifications"), timeout_sec=60, max_concurrency=1),
    )
