"""Agent-facing source-analysis tools with separate approval-gated dependency audit."""
from __future__ import annotations

import asyncio

from security_analyzer.agent_runtime.contracts import AgentRole, ToolResult, ToolResultStatus, ToolRisk
from security_analyzer.tools.models import ToolDefinition

_ROLES = (AgentRole.RECON, AgentRole.API_SECURITY, AgentRole.AUTHENTICATION,
          AgentRole.AUTHORIZATION, AgentRole.BUSINESS_LOGIC, AgentRole.SAST,
          AgentRole.VERIFICATION)

def build_sast_tools(engine):
    async def scan(context, args):
        requested = args.get("scans", ["sast", "secrets", "iac"])
        if not isinstance(requested, list) or not requested or len(requested) > 3:
            raise ValueError("scans must contain one to three scan types")
        allowed = {"sast", "secrets", "iac"}
        if set(requested) - allowed:
            raise ValueError("Unsupported source scan type")
        results = []
        for kind in requested:
            if kind == "sast": result = await asyncio.to_thread(engine.run_sast)  # noqa: E701
            elif kind == "secrets": result = await asyncio.to_thread(engine.run_secret_scan)  # noqa: E701
            else: result = await asyncio.to_thread(engine.run_iac_scan)  # noqa: E701
            results.append(result.to_dict())
        artifact_paths = tuple(r["artifact_path"] for r in results if r.get("artifact_path"))
        total = sum(len(r["findings"]) for r in results)
        incomplete = any(r["status"] in {"unavailable", "failed"} for r in results)
        status = ToolResultStatus.PARTIAL if incomplete else ToolResultStatus.SUCCEEDED
        return ToolResult(context.invocation_id, status,
                          f"Source analysis status: {'partial' if incomplete else 'complete'}; "
                          f"{total} unverified source observations",
                          artifact_paths=artifact_paths,
                          error_code="one_or_more_scanners_unavailable" if incomplete else None)
    async def dependency_audit(context, args):
        result = await asyncio.to_thread(
            engine.run_dependency_audit,
            requirements_file=args.get("requirements_file", "requirements.txt"),
        )
        return ToolResult(context.invocation_id,
                          ToolResultStatus.SUCCEEDED if result.status in {"succeeded", "findings"} else ToolResultStatus.PARTIAL,
                          f"Dependency audit status: {result.status}; findings remain unverified",
                          artifact_paths=(result.artifact_path,) if result.artifact_path else (),
                          error_code=result.error_code)
    return (
        ToolDefinition("sast.scan", "Run installed local SAST, secret-detection and IaC scanners against the configured source tree",
            ToolRisk.READ_ONLY, scan, _ROLES, "sast_scan",
            (), ("scans",), timeout_sec=1200, max_concurrency=1),
        ToolDefinition("sast.dependency_audit", "Run Trivy dependency scanning using its preloaded local vulnerability database; requires human approval",
            ToolRisk.CONTROLLED_TEST, dependency_audit, _ROLES[:-1], "dependency_audit",
            (), ("requirements_file",), timeout_sec=900, max_concurrency=1),
    )
