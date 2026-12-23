"""Read-only endpoint inventory adapter for specialist agents."""

from __future__ import annotations

from security_analyzer.agent_runtime.contracts import AgentRole, ToolResult, ToolResultStatus, ToolRisk
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.tools.models import ToolDefinition


async def _inventory_summary(context, arguments):
    invocation_id = context.invocation_id
    if context.workspace is None or context.workspace.scan_id != context.scan.scan_id:
        return ToolResult(
            invocation_id=invocation_id,
            status=ToolResultStatus.DENIED,
            summary="A matching scan workspace is required",
            error_code="workspace_mismatch",
        )
    try:
        inventory = UnifiedEndpointInventory(context.workspace)
        assets = inventory.all_assets()
        endpoints = inventory.all_endpoints()
    except Exception:  # noqa: BLE001
        return ToolResult(
            invocation_id=invocation_id,
            status=ToolResultStatus.FAILED,
            summary="Endpoint inventory could not be loaded",
            error_code="inventory_load_failed",
        )
    return ToolResult(
        invocation_id=invocation_id,
        status=ToolResultStatus.SUCCEEDED,
        summary=f"Validated scan inventory contains {len(assets)} assets and {len(endpoints)} endpoints",
        artifact_paths=(UnifiedEndpointInventory.RELATIVE_PATH,),
    )


def build_inventory_tool() -> ToolDefinition:
    return ToolDefinition(
        name="read_endpoint_inventory_summary",
        description="Read counts from the current scan's validated endpoint inventory",
        risk=ToolRisk.READ_ONLY,
        handler=_inventory_summary,
        allowed_roles=(
            AgentRole.RECON, AgentRole.API_SECURITY, AgentRole.AUTHORIZATION,
            AgentRole.VERIFICATION, AgentRole.REPORTING,
        ),
        capability="endpoint_inventory_read",
        allowed_arguments=(),
        timeout_sec=10,
        max_concurrency=3,
        requires_scope=True,
    )
