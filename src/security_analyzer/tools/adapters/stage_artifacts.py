"""Read-only adapters exposing completed RIFTAVYR stage outputs to agents.

These adapters never execute scanners. PipelineOrchestrator remains the only
owner of the stage-count-independent default execution lifecycle.
"""

from __future__ import annotations

from security_analyzer.agent_runtime.contracts import AgentRole, ToolResult, ToolResultStatus, ToolRisk
from security_analyzer.core.stage_registry import DEFAULT_STAGE_DEFINITIONS, StageStatus, validate_stage_artifacts
from security_analyzer.tools.models import ToolDefinition

_STAGE_ROLE = {
    "assessment_preflight": AgentRole.COORDINATOR,
    "domain_enumeration": AgentRole.RECON,
    "dns_intelligence_validation": AgentRole.RECON,
    "network_service_mapping": AgentRole.RECON,
    "network_packet_analysis": AgentRole.RECON,
    "credential_security_audit": AgentRole.VERIFICATION,
    "auth_session_lifecycle": AgentRole.AUTHENTICATION,
    "browser_capture": AgentRole.RECON,
    "directory_discovery": AgentRole.RECON,
    "http_probing": AgentRole.RECON,
    "redirect_analysis": AgentRole.RECON,
    "security_review": AgentRole.API_SECURITY,
    "online_security_checks": AgentRole.API_SECURITY,
    "api_js_intelligence": AgentRole.API_SECURITY,
    "threat_model_planning": AgentRole.COORDINATOR,
    "nuclei_assessment": AgentRole.API_SECURITY,
    "sqlmap_assessment": AgentRole.API_SECURITY,
    "zap_assessment": AgentRole.API_SECURITY,
    "metasploit_validation": AgentRole.VERIFICATION,
    "authorization_idor": AgentRole.AUTHORIZATION,
    "business_logic_checks": AgentRole.BUSINESS_LOGIC,
    "evidence_verification": AgentRole.VERIFICATION,
    "source_intake_analysis": AgentRole.COORDINATOR,
    "source_runtime_correlation": AgentRole.VERIFICATION,
    "ai_agent_investigation": AgentRole.COORDINATOR,
    "ai_triage": AgentRole.VERIFICATION,
    "remediation": AgentRole.COORDINATOR,
    "ai_final_review": AgentRole.VERIFICATION,
    "consolidated_reporting": AgentRole.REPORTING,
    "report_export_history": AgentRole.REPORTING,
}


def _collection_counts(payload: dict) -> dict[str, int]:
    counts = {}
    for key, value in payload.items():
        if isinstance(value, list):
            counts[key] = len(value)
    return counts


def _make_stage_handler(stage_definition):
    async def handler(context, arguments):
        workspace = context.workspace
        if workspace is None or workspace.scan_id != context.scan.scan_id:
            return ToolResult(
                invocation_id=context.invocation_id,
                status=ToolResultStatus.DENIED,
                summary="A matching scan workspace is required",
                error_code="workspace_mismatch",
            )
        state = workspace.read_json("scan_state.json") if workspace.state_file.is_file() else {}
        stage_state = (state.get("stages") or {}).get(stage_definition.stage_id, {})
        if stage_state.get("status") not in {StageStatus.SUCCESS.value, StageStatus.PARTIAL.value}:
            return ToolResult(
                invocation_id=context.invocation_id,
                status=ToolResultStatus.PARTIAL,
                summary=f"Stage {stage_definition.stage_id} has no completed output yet",
                error_code="stage_not_complete",
            )
        try:
            artifacts = validate_stage_artifacts(
                workspace, stage_definition, require_producer_state=True
            )
        except Exception:  # noqa: BLE001
            return ToolResult(
                invocation_id=context.invocation_id,
                status=ToolResultStatus.FAILED,
                summary=f"Stage {stage_definition.stage_id} artifacts failed provenance validation",
                error_code="artifact_validation_failed",
            )
        paths = tuple(spec.relative_path for spec in stage_definition.artifacts)
        summaries = []
        for path, payload in artifacts.items():
            summaries.append(
                f"{path}: keys={','.join(sorted(payload.keys()))}; counts={_collection_counts(payload)}"
            )
        return ToolResult(
            invocation_id=context.invocation_id,
            status=ToolResultStatus.SUCCEEDED,
            summary=f"Validated {len(artifacts)} artifact(s) for stage {stage_definition.stage_id}. "
                    + " | ".join(summaries)[:5_000],
            artifact_paths=paths,
        )
    return handler


def build_stage_artifact_tools() -> tuple[ToolDefinition, ...]:
    """Create one read-only, provenance-checked tool per existing pipeline stage."""
    tools = []
    for stage in DEFAULT_STAGE_DEFINITIONS:
        role = _STAGE_ROLE.get(stage.stage_id, AgentRole.COORDINATOR)
        tools.append(
            ToolDefinition(
                name=f"read_stage_{stage.stage_id}",
                description=f"Read bounded metadata from validated {stage.stage_id} stage artifacts",
                risk=ToolRisk.READ_ONLY,
                handler=_make_stage_handler(stage),
                allowed_roles=(role,),
                capability=stage.stage_id,
                required_arguments=(),
                allowed_arguments=(),
                timeout_sec=15,
                max_concurrency=2,
                requires_scope=True,
            )
        )
    return tuple(tools)
