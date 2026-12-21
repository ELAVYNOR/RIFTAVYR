"""SAST specialist task helpers wired to the centralized ToolExecutor."""
from __future__ import annotations

import hashlib

from security_analyzer.agent_runtime.contracts import (
    AgentRole,
    AgentTask,
    TaskStatus,
    ToolInvocation,
    ToolResultStatus,
    ToolRisk,
)
from security_analyzer.agents.models import AgentOutcome


def build_source_analysis_task(scan_id: str, target: str, *,
                               include_dependency_audit: bool = False) -> AgentTask:
    capabilities = ("sast_scan", "dependency_audit") if include_dependency_audit else ("sast_scan",)
    return AgentTask(
        task_id=f"source-analysis:{scan_id}",
        scan_id=scan_id,
        agent_id="sast-agent",
        role=AgentRole.SAST,
        objective="Run RIFTAVYR local SAST, secret-detection and IaC analysis",
        target=target,
        required_capabilities=capabilities,
    )


def build_sast_agent_handler(engine):
    async def handler(task, execution_context):
        if execution_context.execute_tool is None:
            return AgentOutcome(
                task_id=task.task_id, agent_id=task.agent_id, status=TaskStatus.FAILED,
                summary="SAST tool executor is unavailable", error_code="tool_executor_unavailable",
            )
        def invocation_id(tool_name):
            return hashlib.sha256(
                f"{task.scan_id}:{task.task_id}:{tool_name}".encode()
            ).hexdigest()[:32]

        scan_invocation = ToolInvocation(
            invocation_id=invocation_id("sast.scan"), scan_id=task.scan_id,
            task_id=task.task_id, tool_name="sast.scan", target=task.target,
            risk=ToolRisk.READ_ONLY, arguments={"scans": ["sast", "secrets", "iac"]},
        )
        scan_result = await execution_context.execute_tool(scan_invocation)
        if scan_result.status not in {ToolResultStatus.SUCCEEDED, ToolResultStatus.PARTIAL}:
            return AgentOutcome(
                task_id=task.task_id, agent_id=task.agent_id, status=TaskStatus.FAILED,
                summary=scan_result.summary, error_code=scan_result.error_code,
                data={"artifact_paths": list(scan_result.artifact_paths)},
            )
        paths = list(scan_result.artifact_paths)
        if "dependency_audit" not in task.required_capabilities:
            return AgentOutcome(
                task_id=task.task_id, agent_id=task.agent_id, status=TaskStatus.SUCCEEDED,
                summary=scan_result.summary, data={"artifact_paths": paths},
            )
        dependency_invocation = ToolInvocation(
            invocation_id=invocation_id("sast.dependency_audit"), scan_id=task.scan_id,
            task_id=task.task_id, tool_name="sast.dependency_audit", target=task.target,
            risk=ToolRisk.CONTROLLED_TEST,
            arguments={"requirements_file": (
                "pyproject.toml" if (engine.source_root / "pyproject.toml").is_file()
                else "requirements.txt"
            )},
        )
        dependency_result = await execution_context.execute_tool(dependency_invocation)
        paths.extend(dependency_result.artifact_paths)
        if dependency_result.status == ToolResultStatus.WAITING_APPROVAL:
            status = TaskStatus.WAITING_APPROVAL
        elif (dependency_result.status == ToolResultStatus.SUCCEEDED
              and scan_result.status == ToolResultStatus.SUCCEEDED):
            status = TaskStatus.SUCCEEDED
        else:
            status = TaskStatus.PARTIAL
        return AgentOutcome(
            task_id=task.task_id, agent_id=task.agent_id, status=status,
            summary=f"{scan_result.summary}; {dependency_result.summary}",
            data={"artifact_paths": paths, "approval_id": dependency_result.approval_id},
            error_code=dependency_result.error_code,
        )
    return handler
