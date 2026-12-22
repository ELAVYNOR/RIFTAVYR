"""Pipeline-owned scanner execution adapter (disabled until Step 5 governance)."""
from __future__ import annotations

import asyncio

from security_analyzer.agent_runtime.contracts import AgentRole, ToolResult, ToolResultStatus, ToolRisk
from security_analyzer.core.stage_registry import DEFAULT_STAGE_DEFINITIONS, StageStatus
from security_analyzer.tools.models import ToolDefinition

_STAGE_ROLES = {
    "assessment_preflight": (AgentRole.COORDINATOR,),
    "domain_enumeration": (AgentRole.RECON,),
    "dns_intelligence_validation": (AgentRole.RECON,),
    "network_service_mapping": (AgentRole.RECON,),
    "network_packet_analysis": (AgentRole.RECON,),
    "credential_security_audit": (AgentRole.COORDINATOR, AgentRole.VERIFICATION),
    "source_intake_analysis": (AgentRole.COORDINATOR,),
    "source_runtime_correlation": (AgentRole.VERIFICATION,),
    "auth_session_lifecycle": (AgentRole.AUTHENTICATION,),
    "browser_capture": (AgentRole.RECON,),
    "directory_discovery": (AgentRole.RECON,),
    "http_probing": (AgentRole.RECON,),
    "redirect_analysis": (AgentRole.RECON,),
    "security_review": (AgentRole.API_SECURITY,),
    "online_security_checks": (AgentRole.API_SECURITY,),
    "api_js_intelligence": (AgentRole.API_SECURITY,),
    "threat_model_planning": (AgentRole.COORDINATOR,),
    "nuclei_assessment": (AgentRole.API_SECURITY,),
    "sqlmap_assessment": (AgentRole.API_SECURITY,),
    "zap_assessment": (AgentRole.API_SECURITY,),
    "metasploit_validation": (AgentRole.VERIFICATION,),
    "authorization_idor": (AgentRole.AUTHORIZATION,),
    "business_logic_checks": (AgentRole.BUSINESS_LOGIC,),
    "evidence_verification": (AgentRole.VERIFICATION,),
    "ai_agent_investigation": (AgentRole.COORDINATOR,),
    "ai_triage": (AgentRole.VERIFICATION,),
    "remediation": (AgentRole.COORDINATOR,),
    "ai_final_review": (AgentRole.VERIFICATION,),
    "consolidated_reporting": (AgentRole.REPORTING,),
    "report_export_history": (AgentRole.REPORTING,),
}


def build_pipeline_stage_tools(orchestrator, *, enabled: bool = False) -> tuple[ToolDefinition, ...]:
    """Expose each existing scanner stage through PipelineOrchestrator only.

    These operations can issue network requests or perform controlled checks.
    They are therefore registered disabled and classified CONTROLLED_TEST;
    Step 5 approval governance must explicitly enable them.
    """
    if orchestrator is None or not callable(getattr(orchestrator, "run", None)):
        raise ValueError("a configured PipelineOrchestrator is required")
    if not hasattr(orchestrator, "workspace") or not hasattr(orchestrator, "scope_engine"):
        raise ValueError("orchestrator must expose its workspace and scope engine")
    if orchestrator.workspace.scan_id is None:
        raise ValueError("orchestrator workspace must have an active scan")
    if not getattr(orchestrator, "target", None):
        raise ValueError("orchestrator target is required")

    definitions = []
    pipeline_lock = asyncio.Lock()
    for stage in DEFAULT_STAGE_DEFINITIONS:
        stage_id = stage.stage_id

        async def handler(context, arguments, *, _stage_id=stage_id):
            if arguments:
                return ToolResult(
                    invocation_id=context.invocation_id, status=ToolResultStatus.DENIED,
                    summary="Pipeline stage tool does not accept arguments",
                    error_code="invalid_arguments",
                )
            if context.workspace.scan_id != orchestrator.workspace.scan_id:
                return ToolResult(
                    invocation_id=context.invocation_id, status=ToolResultStatus.DENIED,
                    summary="Pipeline workspace does not match the active scan",
                    error_code="workspace_mismatch",
                )
            if context.scan.target != orchestrator.target:
                return ToolResult(
                    invocation_id=context.invocation_id, status=ToolResultStatus.DENIED,
                    summary="Pipeline target does not match the active scan",
                    error_code="target_mismatch",
                )
            try:
                # PipelineOrchestrator remains the sole scanner lifecycle owner.
                async with pipeline_lock:
                    status = await asyncio.to_thread(
                        orchestrator.run, resume=True, only_stages={_stage_id}
                    )
            except asyncio.CancelledError:
                orchestrator.cancel()
                raise
            except Exception as exc:  # noqa: BLE001
                return ToolResult(
                    invocation_id=context.invocation_id, status=ToolResultStatus.FAILED,
                    summary="Pipeline stage execution failed",
                    error_code=type(exc).__name__,
                )
            stage_state = orchestrator.state.get("stages", {}).get(_stage_id, {})
            raw_status = str(stage_state.get("status", ""))
            if raw_status == StageStatus.SUCCESS.value:
                result_status = ToolResultStatus.SUCCEEDED
            elif raw_status == StageStatus.PARTIAL.value:
                result_status = ToolResultStatus.PARTIAL
            elif raw_status in {StageStatus.FAILED.value, StageStatus.SKIPPED.value}:
                result_status = ToolResultStatus.FAILED
            else:
                result_status = ToolResultStatus.FAILED
            artifacts = tuple(
                str(item) for item in stage_state.get("artifacts", [])
                if isinstance(item, str)
            )
            return ToolResult(
                invocation_id=context.invocation_id,
                status=result_status,
                summary=f"RIFTAVYR pipeline stage {_stage_id}: {raw_status or status.value}",
                artifact_paths=artifacts,
                error_code=None if result_status in {
                    ToolResultStatus.SUCCEEDED, ToolResultStatus.PARTIAL
                } else "stage_not_successful",
            )

        definitions.append(ToolDefinition(
            name=f"execute_stage_{stage_id}",
            description=f"Execute the existing RIFTAVYR {stage.title} stage through PipelineOrchestrator",
            risk=ToolRisk.CONTROLLED_TEST,
            handler=handler,
            allowed_roles=_STAGE_ROLES[stage_id],
            capability=stage_id,
            timeout_sec=max(60.0, float(getattr(stage, "timeout_sec", 600.0))),
            max_concurrency=1,
            max_retries=0,
            enabled=enabled,
            requires_scope=True,
        ))
    return tuple(definitions)
