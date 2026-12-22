"""Security Analyzer step 17: governance and install hints.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_33_governance_and_install_hints.py
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
for _entry in (str(_SRC), str(_SRC / "riftavyr_evolution" / "python")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from security_analyzer.core import env_loader  # noqa: E402

_SCRUB_PREFIXES = ("RIFTAVYR_", "ACTION_APPROVAL_", "DEDUPE_LLM_", "SECURITY_ANALYZER_")
_SCRUB_SUFFIXES = ("_API_KEY", "_API_BASE")


@pytest.fixture(autouse=True)
def _hermetic_environment() -> Iterator[None]:
    """Scrub RIFTAVYR/provider variables and block fallback .env discovery for every test."""
    saved = dict(os.environ)
    original_fallback_env_files = env_loader._fallback_env_files
    env_loader._fallback_env_files = lambda: []
    for key in list(os.environ):
        if key.startswith(_SCRUB_PREFIXES) or key.endswith(_SCRUB_SUFFIXES):
            del os.environ[key]
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)
        env_loader._fallback_env_files = original_fallback_env_files





# ============================================================================
# Merged from legacy tests/test_33_governance_and_install_hints.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_governance__install_hints.py
# ==========================================================================
# ============================================================================
# merged from test_governance.py
# ============================================================================
"""Combined tests from: test_governance.py, test_permissions_active_probe.py, test_risk_classifier_active_probe.py."""

import asyncio  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402
import yaml  # noqa: E402
from security_analyzer.governance.action_policy import ActionPolicy, AgentPermission  # noqa: E402
from security_analyzer.governance.approval_manager import ApprovalError, ApprovalManager  # noqa: E402
from security_analyzer.governance.permission_engine import PermissionEngine  # noqa: E402
from security_analyzer.governance.risk_classifier import RiskClassifier  # noqa: E402
from security_analyzer.runtime.tool_adapter import build_sandbox_tool  # noqa: E402
from security_analyzer.tools.execution import ToolExecutor  # noqa: E402
from security_analyzer.tools.permissions import ToolPermissionPolicy  # noqa: E402
from security_analyzer.tools.registry import ToolRegistry  # noqa: E402

from security_analyzer.agent_runtime.contracts import (  # noqa: E402
    AgentContext,
    AgentRole,
    AgentTask,
    TaskStatus,
    ToolInvocation,
    ToolResult,
    ToolResultStatus,
    ToolRisk,
)
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.integrations.mcp.config import McpConnectionConfig, load_mcp_configs  # noqa: E402
from security_analyzer.runtime.docker_runtime import DockerRuntimeBackend  # noqa: E402
from security_analyzer.runtime.sandbox import SandboxRuntime  # noqa: E402
from security_analyzer.tools.base import RetryableToolError, ToolPermissionError  # noqa: E402
from security_analyzer.tools.history import ToolExecutionHistory  # noqa: E402
from security_analyzer.tools.limits import ToolBudget  # noqa: E402
from security_analyzer.tools.models import ToolDefinition  # noqa: E402

# ----------------------------------------------------------------------------
# Merged from test_governance.py
# Tests for RIFTAVYR governance and runtime behavior.
# ----------------------------------------------------------------------------


ROOT = Path(__file__).resolve().parents[1]

@pytest.fixture
def workspace(tmp_path):
    manager = WorkspaceManager(tmp_path)
    manager.init_scan("https://authorized.example")
    return manager

def _ctx(scan_id: str = "scan_step2") -> AgentContext:
    return AgentContext(
        scan_id=scan_id,
        target="https://authorized.example",
        scope_fingerprint="scope-fingerprint-001",
    )
class ScopeAllow:
    def __init__(self):
        self.calls = []

    def enforce_url(self, url, *, check_dns=True):
        self.calls.append((url, check_dns))
        if not url.startswith("https://allowed.example"):
            raise ValueError("out of scope")
        return url
class ScopeDeny:
    def enforce_url(self, url, *, check_dns=True):
        raise ValueError("out of scope")
class Workspace:
    scan_id = "scan-001"
    state_file = None

    def __init__(self):
        self.events = []
        self.state = {}

    def append_jsonl(self, path, event):
        self.events.append((path, event))

    def write_json_atomic(self, path, payload):
        self.state[path] = payload
def _context():
    return AgentContext(
        scan_id="scan-001",
        target="https://allowed.example",
        scope_fingerprint="scope-fingerprint-1",
    )
def _definition(handler, **overrides):
    values = dict(
        name="read_metadata",
        description="Read-only test tool",
        risk=ToolRisk.READ_ONLY,
        handler=handler,
        allowed_roles=(AgentRole.RECON,),
        capability="domain_enumeration",
        required_arguments=(),
        allowed_arguments=("limit",),
        timeout_sec=1,
        max_concurrency=1,
        requires_scope=True,
    )
    values.update(overrides)
    return ToolDefinition(**values)
def _invocation(**overrides):
    values = dict(
        invocation_id="call-001",
        scan_id="scan-001",
        task_id="task-001",
        tool_name="read_metadata",
        target="https://allowed.example",
        risk=ToolRisk.READ_ONLY,
        arguments={"limit": 5},
    )
    values.update(overrides)
    return ToolInvocation(**values)
class ScopeAllow_14:
    class Policy:
        @staticmethod
        def fingerprint():
            return "scope-v1"
    policy = Policy()

    def enforce_url(self, url, *, check_dns=True):
        if not url.startswith("https://allowed.example"):
            raise ValueError("out of scope")
        return url
def _workspace(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://allowed.example", scan_id="scan-gov-001")
    return workspace
def _invocation_14(**overrides):
    values = dict(
        invocation_id="call-governed-001", scan_id="scan-gov-001",
        task_id="task-governed-001", tool_name="controlled_probe",
        target="https://allowed.example/api", risk=ToolRisk.CONTROLLED_TEST,
        arguments={"method": "GET", "path": "/api"},
    )
    values.update(overrides)
    return ToolInvocation(**values)
def _context_14():
    return AgentContext("scan-gov-001", "https://allowed.example/api", "scope-v1")
def _executor(workspace, manager, calls):
    async def handler(context, arguments):
        calls.append(dict(arguments))
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED, "controlled action completed")

    definition = ToolDefinition(
        name="controlled_probe", description="Controlled in-scope test",
        risk=ToolRisk.CONTROLLED_TEST, handler=handler,
        allowed_roles=(AgentRole.RECON,), capability="http_probing",
        allowed_arguments=("method", "path"), enabled=True, requires_scope=True,
    )
    policy = ActionPolicy(agents={
        "recon-agent": AgentPermission(
            max_risk=ToolRisk.CONTROLLED_TEST,
            allowed_capabilities=frozenset({"http_probing"}),
        )
    })
    return ToolExecutor(
        ToolRegistry([definition]), permission_policy=PermissionEngine(policy),
        approval_manager=manager,
    )
def _execute(executor, invocation, workspace):
    return asyncio.run(executor.execute(
        invocation, agent_id="recon-agent", role=AgentRole.RECON,
        task_capabilities=("http_probing",), scan_context=_context_14(),
        workspace=workspace, scope_engine=ScopeAllow_14(),
    ))
class FakeBackend:
    def __init__(self, *, exit_code=0):
        self.exit_code = exit_code
        self.created = []
        self.started = []
        self.removed = []
        self.killed = []
        self.state = {}
        self.script_text = None

    def health(self):
        return {"ready": True, "docker_cli": True, "daemon": True, "image": True}

    def create(self, **kwargs):
        self.created.append(kwargs)
        self.script_text = open(kwargs["script_path"], encoding="utf-8").read()  # noqa: SIM115
        cid = "container-" + kwargs["session_id"]
        self.state[cid] = {"status": "created", "running": False, "exit_code": None}
        return cid

    def start(self, container_id):
        self.started.append(container_id)
        self.state[container_id] = {"status": "running", "running": True, "exit_code": None}

    def wait(self, container_id, timeout_sec):
        self.state[container_id] = {
            "status": "exited", "running": False, "exit_code": self.exit_code,
        }
        return self.exit_code

    def logs(self, container_id, max_bytes):
        return "sandbox output"

    def kill(self, container_id):
        self.killed.append(container_id)
        self.state[container_id] = {"status": "exited", "running": False, "exit_code": 137}

    def inspect(self, container_id):
        return self.state.get(container_id)

    def remove(self, container_id):
        self.removed.append(container_id)
        self.state.pop(container_id, None)

    def cleanup_session(self, session_id):
        pass
class ScopeAllow_15:
    class Policy:
        excluded_paths = ()
        @staticmethod
        def fingerprint():
            return "scope-fingerprint"
    policy = Policy()

    def __init__(self):
        self.checked = []

    def enforce_url(self, url, *, check_dns=True):
        self.checked.append((url, check_dns))
        if not url.startswith("https://authorized.example"):
            raise ValueError("out of scope")
        return url
def _workspace_15(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example", scan_id="runtime-scan-001")
    return workspace
class Scope:
    def __init__(self):
        self.checked = []

    def enforce_url(self, url, *, check_dns=True):
        self.checked.append((url, check_dns))
        if "outside.example" in url:
            raise ValueError("out of scope")

def test_agent_task_serializes_enums_and_keeps_pipeline_independent() -> None:
    task = AgentTask(
        task_id="task-001",
        scan_id="scan-001",
        agent_id="recon-agent",
        role=AgentRole.RECON,
        objective="Review discovered in-scope assets",
        target="https://authorized.example",
        required_capabilities=("domain_enumeration",),
        status=TaskStatus.PENDING,
    )

    data = task.to_dict()

    assert data["role"] == "recon"
    assert data["status"] == "pending"
    assert data["scan_id"] == "scan-001"

def test_agent_task_rejects_self_dependency() -> None:
    with pytest.raises(ValueError, match="cannot depend on itself"):
        AgentTask(
            task_id="task-001",
            scan_id="scan-001",
            agent_id="coordinator",
            role=AgentRole.COORDINATOR,
            objective="Coordinate work",
            target="https://authorized.example",
            depends_on=("task-001",),
        )

def test_agent_context_requires_scope_fingerprint() -> None:
    with pytest.raises(ValueError, match="scope_fingerprint"):
        AgentContext(
            scan_id="scan-001",
            target="https://authorized.example",
            scope_fingerprint="",
        )

def test_tool_invocation_rejects_non_json_arguments() -> None:
    with pytest.raises(ValueError, match="JSON-compatible"):
        ToolInvocation(
            invocation_id="call-001",
            scan_id="scan-001",
            task_id="task-001",
            tool_name="http_inspect",
            target="https://authorized.example",
            risk=ToolRisk.READ_ONLY,
            arguments={"bad": object()},
        )

def test_tool_invocation_is_not_an_authorization_grant() -> None:
    call = ToolInvocation(
        invocation_id="call-001",
        scan_id="scan-001",
        task_id="task-001",
        tool_name="http_inspect",
        target="https://authorized.example",
        risk=ToolRisk.READ_ONLY,
    )

    assert call.to_dict()["risk"] == "read_only"
    assert not hasattr(call, "execute")
    assert not hasattr(call, "authorized")

def test_tool_result_references_evidence_artifacts_without_raw_bodies() -> None:
    result = ToolResult(
        invocation_id="call-001",
        status=ToolResultStatus.SUCCEEDED,
        summary="Three in-scope endpoints were inspected",
        artifact_paths=("discovery/endpoints.json",),
        finding_ids=("find_12345678",),
    )

    data = result.to_dict()

    assert data["status"] == "succeeded"
    assert data["artifact_paths"] == ("discovery/endpoints.json",)
    assert "response_body" not in data

def test_tool_executor_runs_authorized_async_tool_and_records_metadata():
    async def handler(context, arguments):
        return ToolResult(
            invocation_id=context.invocation_id,
            status=ToolResultStatus.SUCCEEDED,
            summary=f"Read {arguments['limit']} records",
        )

    registry = ToolRegistry([_definition(handler)])
    workspace = Workspace()
    scope = ScopeAllow()
    executor = ToolExecutor(registry, history=__import__(
        "security_analyzer.tools.history", fromlist=["ToolExecutionHistory"]
    ).ToolExecutionHistory(workspace))

    result = asyncio.run(executor.execute(
        _invocation(),
        agent_id="recon-agent",
        role=AgentRole.RECON,
        task_capabilities=("domain_enumeration",),
        scan_context=_context(),
        workspace=workspace,
        scope_engine=scope,
    ))

    assert result.status == ToolResultStatus.SUCCEEDED
    assert result.summary == "Read 5 records"
    assert scope.calls == [("https://allowed.example", True)]
    history_events = [event for path, event in workspace.events
                      if path == "agent_runtime/tool_history.jsonl"]
    assert len(history_events) == 1
    assert "limit" in history_events[0]["argument_names"]
    monitoring_events = [
        event for path, event in workspace.events
        if path == "agent_runtime/events.jsonl"
    ]
    assert [event["event_type"] for event in monitoring_events] == [
        "tool_started", "tool_finished"
    ]
    assert monitoring_events[0]["details"]["invocation_id"] == "call-001"

def test_tool_executor_denies_out_of_scope_target():
    async def handler(context, arguments):
        raise AssertionError("must not execute")

    executor = ToolExecutor(ToolRegistry([_definition(handler)]))
    result = asyncio.run(executor.execute(
        _invocation(),
        agent_id="recon-agent",
        role=AgentRole.RECON,
        task_capabilities=("domain_enumeration",),
        scan_context=_context(),
        workspace=Workspace(),
        scope_engine=ScopeDeny(),
    ))
    assert result.status == ToolResultStatus.DENIED
    assert result.error_code == "ToolScopeError"

def test_tool_executor_denies_role_and_missing_capability():
    async def handler(context, arguments):
        raise AssertionError("must not execute")

    executor = ToolExecutor(ToolRegistry([_definition(handler)]))
    kwargs = dict(
        agent_id="api-agent",
        role=AgentRole.API_SECURITY,
        task_capabilities=("domain_enumeration",),
        scan_context=_context(),
        workspace=Workspace(),
        scope_engine=ScopeAllow(),
    )
    result = asyncio.run(executor.execute(_invocation(), **kwargs))
    assert result.status == ToolResultStatus.DENIED
    assert result.error_code == "ToolPermissionError"

    kwargs["role"] = AgentRole.RECON
    kwargs["task_capabilities"] = ("other_capability",)
    result = asyncio.run(executor.execute(_invocation(), **kwargs))
    assert result.status == ToolResultStatus.DENIED

def test_tool_executor_rejects_risk_downgrade_and_unknown_arguments():
    async def handler(context, arguments):
        raise AssertionError("must not execute")

    executor = ToolExecutor(ToolRegistry([_definition(handler)]))
    kwargs = dict(
        agent_id="recon-agent",
        role=AgentRole.RECON,
        task_capabilities=("domain_enumeration",),
        scan_context=_context(),
        workspace=Workspace(),
        scope_engine=ScopeAllow(),
    )
    result = asyncio.run(executor.execute(_invocation(risk=ToolRisk.DESTRUCTIVE), **kwargs))
    assert result.status == ToolResultStatus.DENIED

    result = asyncio.run(executor.execute(_invocation(arguments={"unexpected": True}), **kwargs))
    assert result.status == ToolResultStatus.DENIED
    assert result.error_code == "ToolInputError"

def test_tool_executor_enforces_timeout():
    async def handler(context, arguments):
        await asyncio.sleep(0.2)
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED, "done")

    definition = _definition(handler, timeout_sec=0.1)
    executor = ToolExecutor(ToolRegistry([definition]))
    result = asyncio.run(executor.execute(
        _invocation(),
        agent_id="recon-agent",
        role=AgentRole.RECON,
        task_capabilities=("domain_enumeration",),
        scan_context=_context(),
        workspace=Workspace(),
        scope_engine=ScopeAllow(),
    ))
    assert result.status == ToolResultStatus.PARTIAL
    assert result.error_code == "tool_timeout"

def test_tool_budget_is_per_scan_agent_and_tool():
    budget = ToolBudget(max_calls_per_scan=2, max_calls_per_agent=1, max_calls_per_tool=2)
    budget.reserve("scan-1", "agent-1", "tool-1")
    with pytest.raises(Exception, match="Per-agent"):
        budget.reserve("scan-1", "agent-1", "tool-2")
    budget.reserve("scan-1", "agent-2", "tool-2")
    with pytest.raises(Exception, match="Per-scan"):
        budget.reserve("scan-1", "agent-3", "tool-3")

def test_tool_registry_rejects_duplicate_names():
    async def handler(context, arguments):
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED, "ok")

    registry = ToolRegistry([_definition(handler)])
    with pytest.raises(ValueError, match="Duplicate"):
        registry.register(_definition(handler))

def test_non_read_only_tools_are_blocked_until_step5_governance():
    async def handler(context, arguments):
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED, "ok")

    definition = _definition(handler, risk=ToolRisk.CONTROLLED_TEST)
    policy = ToolPermissionPolicy()
    with pytest.raises(ToolPermissionError, match="Step 5"):
        policy.authorize(
            definition,
            role=AgentRole.RECON,
            task_capabilities=("domain_enumeration",),
            requested_risk=ToolRisk.CONTROLLED_TEST,
        )

def test_tool_executor_cancels_running_async_handler():
    async def handler(context, arguments):
        await asyncio.sleep(1)
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED, "late")

    executor = ToolExecutor(ToolRegistry([_definition(handler)]))
    cancel_event = asyncio.Event()

    async def run():
        async def cancel_soon():
            await asyncio.sleep(0.02)
            cancel_event.set()

        cancel_task = asyncio.create_task(cancel_soon())
        result = await executor.execute(
            _invocation(),
            agent_id="recon-agent",
            role=AgentRole.RECON,
            task_capabilities=("domain_enumeration",),
            scan_context=_context(),
            workspace=Workspace(),
            scope_engine=ScopeAllow(),
            cancellation_event=cancel_event,
        )
        await cancel_task
        return result

    result = asyncio.run(run())
    assert result.status == ToolResultStatus.CANCELLED
    assert result.error_code == "cancelled"

def test_tool_executor_rejects_stale_scope_fingerprint_before_handler():

    async def handler(context, arguments):
        raise AssertionError("stale scope must block tool execution")

    scope_engine = ScopeEngine(ScopePolicy(allowed_domains=["allowed.example"]))
    executor = ToolExecutor(ToolRegistry([_definition(handler)]))
    result = asyncio.run(executor.execute(
        _invocation(),
        agent_id="recon-agent",
        role=AgentRole.RECON,
        task_capabilities=("domain_enumeration",),
        scan_context=_context(),  # Deliberately not the active policy fingerprint.
        workspace=Workspace(),
        scope_engine=scope_engine,
    ))
    assert result.status == ToolResultStatus.DENIED
    assert result.error_code == "ToolScopeError"

def test_stage_artifact_adapter_reports_partial_until_pipeline_stage_completes(tmp_path):
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.tools.adapters.stage_artifacts import build_stage_artifact_tools
    from security_analyzer.tools.models import ToolInvocationContext

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://allowed.example", scan_id="scan-001")
    tool = next(
        item for item in build_stage_artifact_tools()
        if item.name == "read_stage_domain_enumeration"
    )
    context = ToolInvocationContext(
        scan=_context(),
        workspace=workspace,
        agent_id="recon-agent",
        role=AgentRole.RECON,
        task_id="task-001",
        invocation_id="call-stage-1",
        task_capabilities=("domain_enumeration",),
        scope_engine=ScopeAllow(),
    )
    result = asyncio.run(tool.handler(context, {}))
    assert result.status == ToolResultStatus.PARTIAL
    assert result.error_code == "stage_not_complete"

def test_tool_executor_retries_only_explicit_retryable_failures():
    calls = {"count": 0}

    async def handler(context, arguments):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RetryableToolError("temporary local adapter failure")
        return ToolResult(
            context.invocation_id, ToolResultStatus.SUCCEEDED, "recovered"
        )

    definition = _definition(handler, max_retries=1)
    workspace = Workspace()
    from security_analyzer.tools.history import ToolExecutionHistory

    executor = ToolExecutor(
        ToolRegistry([definition]),
        history=ToolExecutionHistory(workspace),
    )
    result = asyncio.run(executor.execute(
        _invocation(),
        agent_id="recon-agent",
        role=AgentRole.RECON,
        task_capabilities=("domain_enumeration",),
        scan_context=_context(),
        workspace=workspace,
        scope_engine=ScopeAllow(),
    ))
    assert calls["count"] == 2
    assert result.status == ToolResultStatus.SUCCEEDED
    assert workspace.events[-1][1]["attempts"] == 2

def test_controlled_action_waits_for_human_approval_then_executes_once(tmp_path):
    workspace = _workspace(tmp_path)
    manager = ApprovalManager(workspace)
    calls = []
    executor = _executor(workspace, manager, calls)

    first = _execute(executor, _invocation_14(), workspace)
    assert first.status == ToolResultStatus.WAITING_APPROVAL
    assert first.error_code == "approval_required"
    assert first.approval_id
    assert calls == []

    approved = manager.approve(first.approval_id, actor_id="security-reviewer",
                               reason="Authorized controlled validation")
    assert approved["status"] == "approved"

    second = _execute(executor, _invocation_14(approval_id=first.approval_id), workspace)
    assert second.status == ToolResultStatus.SUCCEEDED
    assert calls == [{"method": "GET", "path": "/api"}]

    replay = _execute(executor, _invocation_14(approval_id=first.approval_id), workspace)
    assert replay.status == ToolResultStatus.DENIED
    assert replay.error_code == "approval_invalid"
    assert len(calls) == 1

def test_approval_is_bound_to_exact_arguments_and_target(tmp_path):
    workspace = _workspace(tmp_path)
    manager = ApprovalManager(workspace)
    calls = []
    executor = _executor(workspace, manager, calls)
    pending = _execute(executor, _invocation_14(), workspace)
    manager.approve(pending.approval_id, actor_id="reviewer", reason="Approved exact request")

    tampered = _execute(executor, _invocation_14(
        arguments={"method": "POST", "path": "/api"}, approval_id=pending.approval_id
    ), workspace)
    assert tampered.status == ToolResultStatus.DENIED
    assert tampered.error_code == "approval_invalid"
    assert calls == []

def test_rejected_approval_never_executes(tmp_path):
    workspace = _workspace(tmp_path)
    manager = ApprovalManager(workspace)
    calls = []
    executor = _executor(workspace, manager, calls)
    pending = _execute(executor, _invocation_14(), workspace)
    manager.reject(pending.approval_id, actor_id="reviewer", reason="Not authorized")
    result = _execute(executor, _invocation_14(approval_id=pending.approval_id), workspace)
    assert result.status == ToolResultStatus.DENIED
    assert result.error_code == "approval_invalid"
    assert calls == []

def test_agent_cannot_approve_its_own_request(tmp_path):
    workspace = _workspace(tmp_path)
    manager = ApprovalManager(workspace)
    calls = []
    executor = _executor(workspace, manager, calls)
    pending = _execute(executor, _invocation_14(), workspace)
    with pytest.raises(ApprovalError, match="cannot approve"):
        manager.approve(pending.approval_id, actor_id="recon-agent", reason="Self approval")

def test_permission_engine_enforces_agent_allowlist_and_risk_ceiling():
    policy = ActionPolicy(agents={
        "recon-agent": AgentPermission(
            max_risk=ToolRisk.READ_ONLY,
            allowed_capabilities=frozenset({"domain_enumeration"}),
        )
    })
    engine = PermissionEngine(policy)
    async def handler(context, arguments):
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED, "ok")
    definition = ToolDefinition(
        name="controlled_probe", description="controlled", risk=ToolRisk.CONTROLLED_TEST,
        handler=handler, allowed_roles=(AgentRole.RECON,), capability="http_probing",
    )
    with pytest.raises(Exception, match="allowlist|maximum"):
        engine.authorize(definition, agent_id="recon-agent", role=AgentRole.RECON,
                         task_capabilities=("http_probing",), requested_risk=ToolRisk.CONTROLLED_TEST)

def test_destructive_risk_is_denied_even_if_agent_max_risk_is_destructive():
    assessment = RiskClassifier().classify(ToolRisk.DESTRUCTIVE)
    assert assessment.permanently_denied is True
    policy = ActionPolicy(agents={
        "recon-agent": AgentPermission(max_risk=ToolRisk.DESTRUCTIVE)
    })
    engine = PermissionEngine(policy)
    async def handler(context, arguments):
        return ToolResult(context.invocation_id, ToolResultStatus.SUCCEEDED, "bad")
    definition = ToolDefinition(
        name="dangerous_action", description="destructive", risk=ToolRisk.DESTRUCTIVE,
        handler=handler, allowed_roles=(AgentRole.RECON,), capability="dangerous",
    )
    with pytest.raises(Exception, match="Destructive"):
        engine.authorize(definition, agent_id="recon-agent", role=AgentRole.RECON,
                         task_capabilities=("dangerous",), requested_risk=ToolRisk.DESTRUCTIVE)

def test_approval_and_audit_records_do_not_store_raw_arguments(tmp_path):
    workspace = _workspace(tmp_path)
    manager = ApprovalManager(workspace)
    calls = []
    executor = _executor(workspace, manager, calls)
    pending = _execute(executor, _invocation_14(), workspace)
    approval_data = workspace.read_json("agent_runtime/approvals.json")
    serialized = json.dumps(approval_data)
    assert "Authorization: Bearer" not in serialized
    assert '"arguments"' not in serialized
    audit_path = workspace.resolve_path("agent_runtime/governance_audit.jsonl")
    audit_text = audit_path.read_text()
    assert '"path":' not in audit_text
    assert pending.approval_id in audit_text

def test_approval_expiry_is_enforced(tmp_path):
    workspace = _workspace(tmp_path)
    manager = ApprovalManager(workspace, ttl_seconds=30)
    calls = []
    executor = _executor(workspace, manager, calls)
    pending = _execute(executor, _invocation_14(), workspace)
    request = manager.store.get(pending.approval_id)
    request["expires_at"] = "2000-01-01T00:00:00+00:00"
    manager.store.put(request)
    with pytest.raises(ApprovalError, match="expired"):
        manager.approve(pending.approval_id, actor_id="reviewer", reason="Late approval")

def test_terminal_approval_cannot_be_reissued_for_same_invocation(tmp_path):
    workspace = _workspace(tmp_path)
    manager = ApprovalManager(workspace)
    calls = []
    executor = _executor(workspace, manager, calls)
    pending = _execute(executor, _invocation_14(), workspace)
    manager.reject(pending.approval_id, actor_id="reviewer", reason="Denied")
    retry = _execute(executor, _invocation_14(), workspace)
    assert retry.status == ToolResultStatus.DENIED
    assert retry.error_code == "approval_invalid"
    assert calls == []

def test_default_riftavyr_permissions_load_from_package_location():
    policy = ActionPolicy.from_file()
    assert policy.deny_destructive is True
    assert policy.for_agent("recon-agent").max_risk == ToolRisk.CONTROLLED_TEST
    assert "http_probing" in policy.for_agent("recon-agent").allowed_capabilities
    assert policy.for_agent("reporting-agent").max_risk == ToolRisk.READ_ONLY

def test_approval_request_contains_safe_human_review_preview(tmp_path):
    workspace = _workspace(tmp_path)
    manager = ApprovalManager(workspace)
    invocation = _invocation_14(arguments={
        "method": "POST",
        "url": "https://allowed.example/api?token=secret",
        "headers": {"Authorization": "Bearer secret-token", "Content-Type": "application/json"},
        "body": "sensitive-payload-value",
        "note": "Authorization: Bearer raw-token-value",
    })
    request = manager.request(
        invocation=invocation, agent_id="recon-agent",
        role=AgentRole.RECON, target_fingerprint="target-v1",
    )
    review = request["review"]
    serialized = json.dumps(review)
    assert "secret-token" not in serialized
    assert "sensitive-payload-value" not in serialized
    assert "raw-token-value" not in serialized
    assert "token=secret" not in serialized
    assert review["tool_name"] == "controlled_probe"
    assert review["argument_preview"]["headers"]["Authorization"] == "[REDACTED]"

def test_sandbox_executes_in_fake_backend_and_persists_session(tmp_path):
    async def run():
        workspace = _workspace_15(tmp_path)
        backend = FakeBackend()
        runtime = SandboxRuntime(workspace, backend)
        result = await runtime.execute(
            script="print('hello')", target="https://authorized.example",
        )
        assert result["status"] == "succeeded"
        assert result["exit_code"] == 0
        assert backend.script_text == "print('hello')"
        assert backend.created[0]["network_mode"] == "none"
        assert backend.removed
        assert workspace.resolve_path(
            f"runtime/sessions/{result['session_id']}/stdout.txt"
        ).read_text() == "sandbox output"
        record = runtime.sessions.get(result["session_id"])
        assert record["status"] == "succeeded"
        assert record["container_id"] is None
    asyncio.run(run())

def test_nonzero_exit_is_recorded_as_failure(tmp_path):
    async def run():
        workspace = _workspace_15(tmp_path)
        runtime = SandboxRuntime(workspace, FakeBackend(exit_code=3))
        result = await runtime.execute(
            script="raise SystemExit(3)", target="https://authorized.example",
        )
        assert result["status"] == "failed"
        assert result["exit_code"] == 3
    asyncio.run(run())

def test_scoped_proxy_requires_scope_engine_and_checks_target(tmp_path):
    async def run():
        workspace = _workspace_15(tmp_path)
        runtime = SandboxRuntime(workspace, FakeBackend())
        with pytest.raises(PermissionError):
            await runtime.execute(
                script="print(1)", target="https://authorized.example",
                network_mode="scoped_proxy",
            )
        scope = ScopeAllow_15()
        result = await runtime.execute(
            script="print(1)", target="https://authorized.example/api",
            scope_engine=scope, scope_fingerprint="scope-fingerprint",
            network_mode="scoped_proxy",
        )
        assert result["status"] == "succeeded"
        assert scope.checked == [("https://authorized.example/api", True)]
        assert runtime.sessions.get(result["session_id"])["network_mode"] == "scoped_proxy"
    asyncio.run(run())

def test_scoped_proxy_rejects_stale_scope_fingerprint(tmp_path):
    async def run():
        workspace = _workspace_15(tmp_path)
        runtime = SandboxRuntime(workspace, FakeBackend())
        with pytest.raises(PermissionError):
            await runtime.execute(
                script="print(1)", target="https://authorized.example",
                scope_engine=ScopeAllow_15(), scope_fingerprint="old-scope",
                network_mode="scoped_proxy",
            )
    asyncio.run(run())

def test_script_size_and_runtime_limits_are_validated(tmp_path):
    workspace = _workspace_15(tmp_path)
    with pytest.raises(ValueError):
        SandboxRuntime(workspace, FakeBackend(), memory_mb=32)
    async def run():
        runtime = SandboxRuntime(workspace, FakeBackend())
        with pytest.raises(ValueError):
            await runtime.execute(
                script="x" * (64 * 1024 + 1), target="https://authorized.example",
            )
    asyncio.run(run())

def test_docker_backend_uses_hardened_flags_and_per_session_network():
    class RecordingBackend(DockerRuntimeBackend):
        def __init__(self):
            super().__init__()
            self.calls = []
        def _run(self, args, **kwargs):
            self.calls.append(args)
            return subprocess.CompletedProcess(args, 0, "container-123\n", "")

    backend = RecordingBackend()
    cid = backend.create(
        session_id="a" * 32, script_path="/tmp/riftavyr/input.py",
        network_mode="none", timeout_sec=30, memory_mb=256,
        cpu_count=1.0, pids_limit=64,
    )
    assert cid == "container-123"
    args = backend.calls[-1]
    assert "--network" in args and args[args.index("--network") + 1] == "none"
    assert "--read-only" in args
    assert "--cap-drop" in args and args[args.index("--cap-drop") + 1] == "ALL"
    assert "no-new-privileges:true" in args
    assert "--pids-limit" in args
    assert "--memory-swap" in args
    assert "--ulimit" in args
    assert "--init" in args
    assert "--mount" in args
    assert not any("DOCKER_HOST" in item for item in args)

def test_recovery_marks_missing_container_interrupted(tmp_path):
    async def run():
        workspace = _workspace_15(tmp_path)
        backend = FakeBackend()
        runtime = SandboxRuntime(workspace, backend)
        record = runtime.sessions.create(
            script="print(1)", network_mode="none", timeout_sec=20,
            memory_mb=256, cpu_count=1.0, pids_limit=64,
        )
        # Simulate a host restart after the record was persisted but before Docker
        # returned a surviving container.
        backend.state.pop(record["container_id"])
        recovered = await runtime.recover()
        found = next(item for item in recovered if item["session_id"] == record["session_id"])
        assert found["status"] == "interrupted"
    asyncio.run(run())

def test_sandbox_agent_tool_is_controlled_and_requires_step5_approval(tmp_path):
    async def run():
        workspace = _workspace_15(tmp_path)
        backend = FakeBackend()
        runtime = SandboxRuntime(workspace, backend)
        registry = ToolRegistry()
        definition = build_sandbox_tool(runtime)
        registry.register(definition)
        manager = ApprovalManager(workspace)
        policy = ActionPolicy(agents={
            "recon-agent": AgentPermission(
                max_risk=ToolRisk.CONTROLLED_TEST,
                allowed_capabilities=frozenset({"sandbox_execution"}),
            )
        })
        executor = ToolExecutor(
            registry,
            permission_policy=ToolPermissionPolicy(policy),
            budget=ToolBudget(),
            history=ToolExecutionHistory(workspace),
            approval_manager=manager,
        )
        scan = AgentContext(
            "runtime-scan-001", "https://authorized.example", "scope-fingerprint",
        )
        scope = ScopeAllow_15()
        invocation = ToolInvocation(
            invocation_id="sandbox-call-001",
            scan_id="runtime-scan-001",
            task_id="sandbox-task-001",
            tool_name="sandbox.execute",
            target="https://authorized.example",
            risk=ToolRisk.CONTROLLED_TEST,
            arguments={"script": "print('approved')"},
        )
        pending = await executor.execute(
            invocation, agent_id="recon-agent", role=AgentRole.RECON,
            task_capabilities=("sandbox_execution",), scan_context=scan,
            workspace=workspace, scope_engine=scope,
        )
        assert pending.status == ToolResultStatus.WAITING_APPROVAL
        assert pending.approval_id
        manager.approve(
            pending.approval_id, actor_id="human-reviewer",
            reason="Approved isolated validation",
        )
        approved_invocation = ToolInvocation(
            invocation_id=invocation.invocation_id,
            scan_id=invocation.scan_id,
            task_id=invocation.task_id,
            tool_name=invocation.tool_name,
            target=invocation.target,
            risk=invocation.risk,
            arguments=invocation.arguments,
            approval_id=pending.approval_id,
        )
        result = await executor.execute(
            approved_invocation, agent_id="recon-agent", role=AgentRole.RECON,
            task_capabilities=("sandbox_execution",), scan_context=scan,
            workspace=workspace, scope_engine=scope,
        )
        assert result.status == ToolResultStatus.SUCCEEDED
        assert backend.started
        approval = manager.store.get(pending.approval_id)
        assert approval["status"] == "consumed"
    asyncio.run(run())

def test_running_session_can_be_recovered_and_resumed(tmp_path):
    async def run():
        workspace = _workspace_15(tmp_path)
        backend = FakeBackend()
        runtime = SandboxRuntime(workspace, backend)
        record = runtime.sessions.create(
            script="print('recover')", network_mode="none", timeout_sec=30,
            memory_mb=256, cpu_count=1.0, pids_limit=64,
        )
        backend.start(record["container_id"])
        runtime.sessions.mark_started(record["session_id"])
        recovered = await runtime.recover()
        assert next(x for x in recovered if x["session_id"] == record["session_id"])["status"] == "running"
        result = await runtime.resume(record["session_id"])
        assert result["status"] == "succeeded"
        assert runtime.sessions.get(record["session_id"])["container_id"] is None
    asyncio.run(run())

def test_scoped_proxy_backend_creates_unique_internal_network_and_connects_only_proxy():
    class RecordingBackend(DockerRuntimeBackend):
        def __init__(self):
            super().__init__()
            self.calls = []
        def _run(self, args, **kwargs):
            self.calls.append(args)
            return subprocess.CompletedProcess(args, 0, "container-456\n", "")

    backend = RecordingBackend()
    backend.create(
        session_id="b" * 32, script_path="/tmp/riftavyr/input.py",
        network_mode="scoped_proxy", timeout_sec=30, memory_mb=256,
        cpu_count=1.0, pids_limit=64,
    )
    network_create = backend.calls[0]
    network_connect = backend.calls[1]
    container_create = backend.calls[2]
    assert network_create[:3] == ["network", "create", "--driver"]
    assert "--internal" in network_create
    assert network_connect[:3] == ["network", "connect", "riftavyr-sbx-net-" + "b" * 32]
    assert network_connect[3] == "security-analyzer-egress-proxy"
    assert "--network" in container_create
    assert container_create[container_create.index("--network") + 1] == "riftavyr-sbx-net-" + "b" * 32
    assert "HTTPS_PROXY=http://security-analyzer-egress-proxy:3128" in container_create

def test_scoped_proxy_session_network_is_removed_with_container():
    class RecordingBackend(DockerRuntimeBackend):
        def __init__(self):
            super().__init__()
            self.calls = []
        def _run(self, args, **kwargs):
            self.calls.append(args)
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "c" * 32 + "\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")

    backend = RecordingBackend()
    backend.remove("container-789")
    assert backend.calls[1] == ["rm", "-f", "container-789"]
    assert backend.calls[2][:4] == ["network", "disconnect", "-f", "riftavyr-sbx-net-" + "c" * 32]
    assert backend.calls[3] == ["network", "rm", "riftavyr-sbx-net-" + "c" * 32]

def test_scoped_proxy_fails_closed_when_path_exclusions_exist(tmp_path):
    class ScopeWithExcludedPaths(ScopeAllow_15):
        class Policy:
            excluded_paths = ("/admin",)
            @staticmethod
            def fingerprint():
                return "scope-fingerprint"
        policy = Policy()

    async def run():
        workspace = _workspace_15(tmp_path)
        backend = FakeBackend()
        runtime = SandboxRuntime(workspace, backend)
        with pytest.raises(PermissionError, match="path exclusions"):
            await runtime.execute(
                script="print(1)", target="https://authorized.example",
                scope_engine=ScopeWithExcludedPaths(),
                scope_fingerprint="scope-fingerprint",
                network_mode="scoped_proxy",
            )
        assert backend.created == []
    asyncio.run(run())

def test_recovery_cleans_terminal_container_left_by_host_crash(tmp_path):
    async def run():
        workspace = _workspace_15(tmp_path)
        backend = FakeBackend()
        runtime = SandboxRuntime(workspace, backend)
        record = runtime.sessions.create(
            script="print('done')", network_mode="none", timeout_sec=20,
            memory_mb=256, cpu_count=1.0, pids_limit=64,
        )
        runtime.sessions.finish(
            record["session_id"], status="succeeded", exit_code=0,
        )
        recovered = await runtime.recover()
        found = next(x for x in recovered if x["session_id"] == record["session_id"])
        assert found["container_id"] is None
        assert backend.removed == [record["container_id"]]
    asyncio.run(run())

def test_mcp_config_requires_https_for_remote_and_explicit_allowlist(tmp_path):
    with pytest.raises(ValueError, match="HTTPS"):
        McpConnectionConfig(
            name="remote", url="http://mcp.example/rpc",
            target="https://authorized.example", allowed_tools=("read",),
        )
    with pytest.raises(ValueError, match="allowlist"):
        McpConnectionConfig(
            name="remote", url="https://mcp.example/rpc",
            target="https://authorized.example", allowed_tools=(),
        )
    local = McpConnectionConfig(
        name="local", url="http://127.0.0.1:8080/mcp",
        target="https://authorized.example", allowed_tools=("read",),
    )
    assert local.name == "local"

def test_mcp_config_loader_rejects_unknown_keys_and_duplicate_names(tmp_path):
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps([{
        "name": "lab", "url": "https://mcp.example/mcp",
        "target": "https://authorized.example", "allowed_tools": ["read"],
        "unexpected": True,
    }]), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid"):
        load_mcp_configs(config)

def test_real_docker_sandbox_is_non_root_read_only_and_network_isolated(tmp_path):
    workspace = WorkspaceManager(tmp_path)
    workspace.init_scan("https://sandbox-lab.invalid", scan_id="docker_acceptance")
    backend = DockerRuntimeBackend()
    health = backend.health()
    if not health.get("ready"):
        pytest.skip("Docker daemon or riftavyr-sandbox:py312 image is unavailable")
    runtime = SandboxRuntime(workspace, backend, default_timeout_sec=15, max_timeout_sec=30)
    script = """import os
import socket
from pathlib import Path
assert os.geteuid() == 10001
try:
    Path('/riftavyr-rootfs-write-test').write_text('x')
except OSError:
    print('rootfs-read-only')
else:
    raise SystemExit(11)
try:
    socket.create_connection(('1.1.1.1', 443), timeout=1)
except OSError:
    print('network-isolated')
else:
    raise SystemExit(12)
Path('/tmp/riftavyr-tmpfs-test').write_text('ok')
print('non-root-ok')
"""
    result = asyncio.run(runtime.execute(
        script=script, target="https://sandbox-lab.invalid",
        network_mode="none", timeout_sec=15,
    ))
    assert result["status"] == "succeeded"
    assert "rootfs-read-only" in result["stdout"]
    assert "network-isolated" in result["stdout"]
    assert "non-root-ok" in result["stdout"]

def test_resource_monitor_includes_process_usage_without_psutil():
    from security_analyzer.ui.resource_monitor import resource_snapshot

    snapshot = resource_snapshot(None)
    assert snapshot["available"] is False
    assert "process_cpu_sec" in snapshot
    assert "peak_rss_mb" in snapshot

def test_build_orchestrator_enables_agent_stage_only_on_request(monkeypatch, tmp_path: Path):
    from security_analyzer.main import build_orchestrator

    monkeypatch.setattr("security_analyzer.core.scope_engine.ScopeEngine.enforce_url",
                        lambda self, url, **kwargs: url)
    default = build_orchestrator(target="https://example.test", project_root=tmp_path)
    enabled = build_orchestrator(target="https://example.test",
                                 project_root=tmp_path, agents="on")
    base = len(default.definitions)
    assert base >= 21
    assert len(enabled.definitions) == base + 1
    assert "ai_agent_investigation" in enabled._runners


# ----------------------------------------------------------------------------
# Merged from test_permissions_active_probe.py
# ----------------------------------------------------------------------------


def test_agents_do_not_receive_active_probe_risk_by_default() -> None:
    policy = yaml.safe_load((ROOT / "config/permissions.yaml").read_text(encoding="utf-8"))
    assert policy["tools"]["active_probe_*"] == {"risk": "active_probe", "always_approve": True}
    assert all(row["max_risk"] != "active_probe" for row in policy["agents"].values())


def test_global_lab_mode_switch_is_removed() -> None:
    settings = yaml.safe_load((ROOT / "config/settings.yaml").read_text(encoding="utf-8"))
    assert "lab_mode" not in settings


# ----------------------------------------------------------------------------
# Merged from test_risk_classifier_active_probe.py
# ----------------------------------------------------------------------------


def test_active_probe_requires_approval_by_default() -> None:
    assert RiskClassifier().classify(ToolRisk.ACTIVE_PROBE).approval_required


def test_active_probe_always_requires_approval_without_lab_bypass() -> None:
    result = RiskClassifier().classify(ToolRisk.ACTIVE_PROBE)
    assert result.approval_required


def test_ai_active_probe_on_production_target_requires_approval() -> None:
    result = RiskClassifier().classify(
        ToolRisk.ACTIVE_PROBE, initiated_by="ai", production_target=True
    )
    assert result.approval_required
    assert not result.permanently_denied


def test_destructive_actions_remain_denied() -> None:
    assert RiskClassifier().classify(ToolRisk.DESTRUCTIVE).permanently_denied


# ============================================================================
# merged from test_install_hints.py
# ============================================================================
from security_analyzer.core.dependency_manager import DependencyManager  # noqa: E402
from security_analyzer.core.install_hints import DOCKER_HINT, hint_for  # noqa: E402


def test_every_profile_tool_has_install_guidance() -> None:
    for profile in DependencyManager.PROFILES.values():
        for tool in profile["cli"] | profile["modules"]:
            assert hint_for(tool)


def test_unknown_tool_falls_back_to_docker_guidance() -> None:
    assert hint_for("not-a-riftavyr-tool") == DOCKER_HINT


def test_known_tools_have_specific_guidance() -> None:
    assert hint_for("chromium") != DOCKER_HINT
    assert hint_for("nuclei") != DOCKER_HINT
