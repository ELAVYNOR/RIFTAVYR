"""Agent-facing source/runtime correlation over trusted workspace artifacts."""
from __future__ import annotations

from security_analyzer.agent_runtime.contracts import AgentRole, ToolResult, ToolResultStatus, ToolRisk
from security_analyzer.correlation.source_runtime import correlate_source_runtime
from security_analyzer.tools.models import ToolDefinition

_ALLOWED_PREFIXES = ("analysis/source/", "evidence/", "verification/")

def _read_artifact(workspace, relative_path: str):
    if (not isinstance(relative_path, str) or len(relative_path) > 512
            or relative_path.startswith("/") or "\\" in relative_path
            or any(part in {"", ".", ".."} for part in relative_path.split("/"))
            or not relative_path.endswith(".json")
            or not relative_path.startswith(_ALLOWED_PREFIXES)):
        raise ValueError("Artifact path is not an allowed RIFTAVYR JSON artifact")
    return workspace.read_json(relative_path)

def build_source_runtime_correlation_tool():
    async def handler(context, args):
        source_payload = _read_artifact(context.workspace, args["source_artifact"])
        runtime_payload = _read_artifact(context.workspace, args["runtime_artifact"])
        source_findings = source_payload.get("findings", [])
        runtime_observations = runtime_payload.get("observations", runtime_payload.get("findings", []))
        if not isinstance(source_findings, list) or not isinstance(runtime_observations, list):
            raise ValueError("Source and runtime artifacts must contain JSON record lists")
        result = correlate_source_runtime(
            source_findings, runtime_observations, workspace=context.workspace,
        )
        return ToolResult(
            context.invocation_id, ToolResultStatus.SUCCEEDED,
            f"Created {result['count']} hypothesis-only source/runtime correlations",
            artifact_paths=("analysis/source_runtime_correlation.json",),
        )
    return ToolDefinition(
        name="source_runtime.correlate",
        description="Correlate source-analysis observations with runtime evidence as unverified triage hypotheses",
        risk=ToolRisk.READ_ONLY,
        handler=handler,
        allowed_roles=(AgentRole.SAST, AgentRole.API_SECURITY, AgentRole.VERIFICATION),
        capability="source_correlation",
        required_arguments=("source_artifact", "runtime_artifact"),
        allowed_arguments=("source_artifact", "runtime_artifact"),
        timeout_sec=30,
        max_concurrency=1,
    )
