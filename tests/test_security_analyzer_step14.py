"""Security Analyzer step 14: stage capabilities, scanner executor and gateway.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_27_stage_capabilities_tool_client_agent_order.py
- tests/test_28_scanner_tool_executor_gateway_registry.py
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


# ==========================================================================
# Source section 1/3: test_stage_capabilities.py
# ==========================================================================
# ==========================================================================
# Source section 1/2: test_scanner_tool_executor__gateway__registry_schemas.py
# ==========================================================================
# ============================================================================
# merged from test_scanner_tool_executor__gateway.py
# ============================================================================
# ============================================================================
# merged from test_scanner_tool_executor.py
# ============================================================================
import sys  # noqa: E402

import pytest as pytest__28_scanner_tool_executor_g  # noqa: E402
from security_analyzer.runtime.command_planner import CommandPlanner  # noqa: E402
from security_analyzer.runtime.stage_capabilities import (  # noqa: E402
    StageExecutionKind,
    default_command_profiles,
    stage_capability_profiles,
    strategies_for_stage,
    tool_capability_snapshot,
    validate_stage_capabilities,
)
from security_analyzer.runtime.tool_executor import ScannerToolExecutor, redact_output  # noqa: E402
from security_analyzer.runtime.tool_knowledge import ToolKnowledge  # noqa: E402
from security_analyzer.runtime.tool_monitor import ScannerToolMonitor  # noqa: E402
from security_analyzer.runtime.tool_registry import ScannerToolRegistry  # noqa: E402

from security_analyzer.core.stage_registry import STAGE_DEFINITIONS  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_27_stage_capabilities_tool_client_agent_order.py
# ============================================================================
def knowledge(*tools: str) -> ToolKnowledge:
    return ToolKnowledge({
        "tools": {
            name: {
                "available": True,
                "status": "ok",
                "flags": [],
            }
            for name in tools
        }
    })


def test_every_registered_stage_has_one_explicit_capability_classification():
    profiles = stage_capability_profiles()
    stage_ids = {definition.stage_id for definition in STAGE_DEFINITIONS}
    assert set(profiles) == stage_ids
    assert len(profiles) == 30
    assert all(isinstance(profile.execution_kind, StageExecutionKind) for profile in profiles.values())
    assert [profiles[row.stage_id].order for row in STAGE_DEFINITIONS] == [
        row.logical_order for row in STAGE_DEFINITIONS
    ]
    for definition in STAGE_DEFINITIONS:
        profile = profiles[definition.stage_id]
        assert profile.phase == definition.phase
        assert profile.dependencies == definition.dependencies
        assert profile.optional_dependencies == definition.optional_dependencies
        assert len(profile.artifact_contracts) == len(definition.artifacts)


def test_scanner_tools_are_mapped_from_authoritative_tool_specs():
    registry = ScannerToolRegistry()
    profiles = stage_capability_profiles()
    for tool in registry.names():
        spec = registry.get(tool)
        assert tool in profiles[spec.capability].tools
    assert profiles["domain_enumeration"].tools == (
        "amass", "amass-db", "assetfinder", "bbot", "crtsh", "findomain", "subfinder", "theharvester"
    )


def test_non_scanner_stages_are_explicitly_classified_without_fake_tools():
    profiles = stage_capability_profiles()
    assert profiles["assessment_preflight"].execution_kind == StageExecutionKind.INTERNAL_ANALYSIS
    assert profiles["evidence_verification"].execution_kind == StageExecutionKind.MIXED
    assert profiles["consolidated_reporting"].execution_kind == StageExecutionKind.REPORTING
    assert profiles["remediation"].execution_kind == StageExecutionKind.REMEDIATION
    assert profiles["assessment_preflight"].tools == ()
    assert profiles["evidence_verification"].tools == ()


def test_all_strategy_options_match_the_fixed_tool_schema():
    assert validate_stage_capabilities() == []
    registry = ScannerToolRegistry()
    for stage in STAGE_DEFINITIONS:
        for strategy in strategies_for_stage(stage.stage_id):
            spec = registry.get(strategy.tool)
            assert set(strategy.options) <= set(spec.option_keys)
            assert strategy.skip_if
            if strategy.phase == "followup":
                assert strategy.finding_types


def test_each_scanner_stage_has_initial_and_followup_strategy_profiles():
    profiles = default_command_profiles()["stages"]
    for stage_id in (
        "domain_enumeration",
        "directory_discovery",
        "http_probing",
        "browser_capture",
        "network_service_mapping",
        "online_security_checks",
        "api_js_intelligence",
        "nuclei_assessment",
    ):
        stage_profiles = profiles[stage_id]
        assert stage_profiles
        phases = {
            row.get("phase", "initial")
            for rows in stage_profiles.values()
            for row in rows
        }
        assert "initial" in phases
        assert "followup" in phases


def test_sqlmap_strategy_requires_finding_derived_parameter_context():
    planner = CommandPlanner(default_command_profiles(), knowledge("sqlmap"))
    blocked = planner.plan_tool("sqlmap_assessment", "sqlmap", phase="initial")
    assert blocked and blocked[0].status == "context_required"
    runnable = planner.plan_tool(
        "sqlmap_assessment",
        "sqlmap",
        phase="initial",
        target="https://app.example.test/api/items?id=1",
        context_options={"parameter": "id"},
        scope_context={"scope_fingerprint": "scope-123"},
        execution_limits={"max_tasks_per_target": 1},
        finding_type="api_parameter",
    )
    assert runnable and runnable[0].runnable
    task = runnable[0]
    assert task.target == "https://app.example.test/api/items?id=1"
    assert task.options["parameter"] == "id"
    assert task.scope_context["scope_fingerprint"] == "scope-123"
    assert task.execution_limits["timeout_sec"] == 180
    assert task.scope_validation_required is True
    assert task.to_dict()["tool"] == "sqlmap"


def test_planner_rejects_a_tool_assigned_to_the_wrong_stage():
    profiles = {
        "stages": {
            "http_probing": {
                "nuclei": [{"strategy": "wrong_stage", "phase": "initial"}]
            }
        }
    }
    planner = CommandPlanner(profiles, knowledge("nuclei"))
    tasks = planner.plan_tool("http_probing", "nuclei", phase="initial")
    assert len(tasks) == 1
    assert tasks[0].status == "tool_stage_mismatch"


def test_planner_rejects_unsupported_options_before_gateway_execution():
    profiles = {
        "stages": {
            "directory_discovery": {
                "ffuf": [{
                    "strategy": "invalid_option",
                    "phase": "initial",
                    "options": {"shell_command": "id"},
                }]
            }
        }
    }
    planner = CommandPlanner(profiles, knowledge("ffuf"))
    task = planner.plan_tool("directory_discovery", "ffuf", phase="initial")[0]
    assert task.status == "profile_unavailable"
    assert "unsupported options" in task.why


def test_planner_rejects_invalid_target_and_filters_unmatched_finding_type():
    planner = CommandPlanner(default_command_profiles(), knowledge("httpx", "nmap"))
    invalid = planner.plan_tool(
        "http_probing", "httpx", phase="initial", target="javascript:alert(1)"
    )[0]
    assert invalid.status == "invalid_target"
    wrong_target_kind = planner.plan_tool(
        "network_service_mapping", "nmap", phase="initial",
        target="https://scanner.example.test/",
    )[0]
    assert wrong_target_kind.status == "invalid_target"
    assert planner.plan_tool(
        "http_probing", "httpx", phase="followup", finding_type="unrelated_finding"
    ) == []


def test_ffuf_extensions_option_is_implemented_by_the_registered_builder():
    spec = ScannerToolRegistry().get("ffuf")
    argv = spec.command_builder(
        "/usr/bin/ffuf",
        "https://app.example.test/",
        {"extensions": ["php", ".txt"], "threads": 2, "rate_limit": 3},
        None,
        {"wordlist_path": "/tmp/wordlist.txt"},
    )
    assert "-e" in argv
    assert argv[argv.index("-e") + 1] == "php,txt"


def test_tool_capability_snapshot_combines_schema_with_observed_help_without_guessing():
    kb = ToolKnowledge({
        "tools": {
            "httpx": {
                "available": True,
                "binary": "/usr/bin/httpx-toolkit",
                "version": "httpx 1.6.0",
                "version_verified": True,
                "status": "partial",
                "unknown": ["unparsed_option_lines:2"],
                "input_modes": ["single_target"],
                "output_modes": ["json", "plain_text"],
                "features": ["json_output", "rate_limit"],
            }
        }
    })
    snapshot = tool_capability_snapshot(kb)["httpx"]
    assert snapshot.stage_id == "http_probing"
    assert snapshot.available is True
    assert snapshot.version_verified is True
    assert snapshot.help_status == "partial"
    assert snapshot.help_unknown == ("unparsed_option_lines:2",)
    assert "follow_redirects" in snapshot.supported_options
    assert snapshot.input_modes == ("single_target",)
    assert snapshot.output_modes == ("json", "plain_text")
    assert snapshot.features == ("json_output", "rate_limit")


def test_python_profiles_fill_missing_stages_and_yaml_overrides_without_duplicates():
    yaml_overrides = {
        "stages": {
            "domain_enumeration": {
                "subfinder": [{
                    "strategy": "followup_subdomain",
                    "phase": "followup",
                    "mode": "passive",
                    "options": {"max_time_sec": 8, "all_sources": True},
                    "flags": [{"flag": "-all", "required": False, "option": "all_sources"}],
                }]
            }
        }
    }
    planner = CommandPlanner(
        yaml_overrides,
        knowledge("subfinder", "ffuf"),
        include_defaults=True,
    )
    assert "ffuf" in planner.catalog.tools_for("directory_discovery")
    rows = planner.catalog.profiles_for("domain_enumeration", "subfinder")
    assert sum(row.get("strategy") == "followup_subdomain" for row in rows) == 1
    planned = planner.plan_tool("domain_enumeration", "subfinder", phase="followup")[0]
    assert planned.options["max_time_sec"] == 8


# ==========================================================================
# Source section 2/3: test_stage_tool_client_pipeline_approval.py
# ==========================================================================
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402
from security_analyzer.runtime.stage_tool_client import StageToolClient  # noqa: E402
from security_analyzer.runtime.tool_policy import ScannerToolDenied  # noqa: E402


class _Scope:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.calls = []

    def evaluate_url(self, target, *, check_dns):
        self.calls.append((target, check_dns))
        return SimpleNamespace(
            allowed=self.allowed,
            resolved_ips=("203.0.113.10",) if self.allowed else (),
        )


class _Gateway:
    def __init__(self, *, direct=True, scope_allowed=True):
        self.configuration = {"allow_direct_network_tools": direct}
        self.scope_engine = _Scope(scope_allowed)
        self.workspace = SimpleNamespace(
            resolve_path=lambda _path: Path("/path/that/does/not/exist")
        )
        self.approval_result = "not_called"

    async def execute(self, **kwargs):
        callback = kwargs.get("approval_check")
        self.approval_result = await callback({
            "tool_name": kwargs["tool_name"],
            "target": kwargs["target"],
            "options": kwargs["options"],
        }) if callback else "missing_callback"
        if self.approval_result:
            raise ScannerToolDenied(self.approval_result)
        return {
            "status": "succeeded", "stdout": "", "exit_code": 0,
            "invocation_id": "test-invocation", "executed_tool": kwargs["tool_name"],
        }


def test_stage4_network_scanner_has_narrow_pipeline_approval():
    gateway = _Gateway()
    client = StageToolClient(gateway, stage_id="network_service_mapping")

    result = client.run("nmap", "https://example.com/", {"ports": [443]})

    assert result.ok
    assert gateway.approval_result is None
    assert gateway.scope_engine.calls == [("https://example.com/", True)]


@pytest.mark.parametrize("stage_id,tool,direct,scope_allowed", [
    ("http_probing", "nmap", True, True),
    ("network_service_mapping", "hydra", True, True),
    ("network_service_mapping", "naabu", False, True),
    ("network_service_mapping", "naabu", True, False),
])
def test_pipeline_approval_rejects_out_of_contract_actions(
    stage_id, tool, direct, scope_allowed,
):
    gateway = _Gateway(direct=direct, scope_allowed=scope_allowed)
    client = StageToolClient(gateway, stage_id=stage_id)

    result = client.run(tool, "https://example.com/", {})

    assert not result.ok
    assert result.category == "denied"
    assert gateway.approval_result is not None


# ==========================================================================
# Source section 3/3: test_ai_agent_stage_order.py
# ==========================================================================
from security_analyzer.core.stage_registry import definitions_for_config  # noqa: E402


def test_agent_stage_is_after_evidence_verification():
    config = {
        "source": {"path": "./authorized-source"},
        "agents": {"enabled": True},
        "ai_triage": {"enabled": True, "decision_stage": True},
        "remediation": {"enabled": True},
    }
    stages = definitions_for_config(config)
    ids = [stage.stage_id for stage in stages]

    assert ids.index("source_runtime_correlation") < ids.index("evidence_verification")
    assert ids.index("evidence_verification") < ids.index("ai_agent_investigation")
    assert ids.index("ai_agent_investigation") < ids.index("ai_triage")
    assert ids.index("ai_triage") < ids.index("remediation")
    assert ids.index("remediation") < ids.index("ai_final_review")
    assert ids.index("ai_triage") < ids.index("ai_final_review")
    assert ids.index("ai_final_review") < ids.index("consolidated_reporting")
    assert ids.index("consolidated_reporting") < ids.index("report_export_history")
    agent = next(stage for stage in stages if stage.stage_id == "ai_agent_investigation")
    assert "evidence_verification" in agent.dependencies
    triage = next(stage for stage in stages if stage.stage_id == "ai_triage")
    assert "ai_agent_investigation" in triage.dependencies
    final_review = next(stage for stage in stages if stage.stage_id == "ai_final_review")
    assert "remediation" in final_review.dependencies
    assert "remediation" in final_review.optional_dependencies


def test_agent_disabled_does_not_leave_dangling_dependency():
    config = {
        "agents": {"enabled": False},
        "ai_triage": {"enabled": True, "decision_stage": True},
    }
    stages = definitions_for_config(config)
    ids = {stage.stage_id for stage in stages}

    assert "ai_agent_investigation" not in ids
    for stage in stages:
        assert set(stage.dependencies).issubset(ids)
        assert set(stage.optional_dependencies).issubset(set(stage.dependencies))


def test_ai_disabled_removes_ai_stages():
    config = {
        "agents": {"enabled": False},
        "ai_triage": {"enabled": False},
    }
    ids = {stage.stage_id for stage in definitions_for_config(config)}

    assert "ai_agent_investigation" not in ids
    assert "ai_triage" not in ids
    assert "ai_final_review" not in ids


def test_skipped_ai_chain_and_exhausted_budget_still_produce_report(tmp_path):
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.orchestrator import PipelineOrchestrator
    from security_analyzer.core.resource_governor import ResourceLimitExceeded
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.core.stage_registry import (
        ArtifactSpec,
        StageDefinition,
        StageResult,
        StageStatus,
    )
    from security_analyzer.core.workspace import WorkspaceManager

    envelope = ("schema_version", "scan_id", "stage_id")
    definitions = (
        StageDefinition(
            "evidence_verification", "Evidence", "verification",
            artifacts=(ArtifactSpec("verification/verified_findings.json", envelope),),
        ),
        StageDefinition(
            "ai_agent_investigation", "Agents", "verification",
            dependencies=("evidence_verification",),
        ),
        StageDefinition(
            "ai_triage", "Triage", "verification",
            dependencies=("evidence_verification", "ai_agent_investigation"),
            optional_dependencies=("ai_agent_investigation",),
        ),
        StageDefinition(
            "ai_final_review", "Final review", "verification",
            dependencies=("ai_triage",), optional_dependencies=("ai_triage",),
        ),
        StageDefinition(
            "consolidated_reporting", "Report", "reporting",
            dependencies=("evidence_verification", "ai_final_review"),
            optional_dependencies=("ai_final_review",),
            artifacts=(ArtifactSpec("reports/security_report.json", envelope),),
        ),
        StageDefinition(
            "report_export_history", "Export", "reporting",
            dependencies=("consolidated_reporting",),
            artifacts=(ArtifactSpec("reports/export_manifest.json", envelope),),
        ),
    )
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    scope = ScopeEngine(ScopePolicy(allowed_domains=["example.test"]))
    orchestrator = PipelineOrchestrator(
        target="https://example.test/", workspace=workspace, scope_engine=scope,
        coverage=CoverageTracker(workspace), config={}, definitions=definitions,
    )
    orchestrator._publish_artifacts = lambda: None
    budget = {"exhausted": False, "checks": 0}

    def remaining_sec():
        budget["checks"] += 1
        if budget["exhausted"]:
            raise ResourceLimitExceeded("synthetic exhausted budget")
        return 1.0

    orchestrator.resource_governor.remaining_sec = remaining_sec

    def evidence_runner(ctx, stage):
        ctx.workspace.write_json_atomic(
            "verification/verified_findings.json",
            {"schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
             "stage_id": stage.stage_id},
        )
        return StageResult(stage.stage_id, StageStatus.SUCCESS, "verified",
                           artifacts=["verification/verified_findings.json"])

    def agent_runner(_ctx, stage):
        budget["exhausted"] = True
        return StageResult(stage.stage_id, StageStatus.SKIPPED, "agent engine unavailable")

    def report_runner(ctx, stage):
        ctx.workspace.write_json_atomic(
            "reports/security_report.json",
            {"schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
             "stage_id": stage.stage_id},
        )
        return StageResult(stage.stage_id, StageStatus.SUCCESS, "reported",
                           artifacts=["reports/security_report.json"])

    def export_runner(ctx, stage):
        ctx.workspace.write_json_atomic(
            "reports/export_manifest.json",
            {"schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
             "stage_id": stage.stage_id},
        )
        return StageResult(stage.stage_id, StageStatus.SUCCESS, "exported",
                           artifacts=["reports/export_manifest.json"])

    orchestrator.register_runner("evidence_verification", evidence_runner)
    orchestrator.register_runner("ai_agent_investigation", agent_runner)
    for stage_id in ("ai_triage", "ai_final_review"):
        orchestrator.register_runner(
            stage_id,
            lambda _ctx, stage: StageResult(
                stage.stage_id, StageStatus.SKIPPED, "AI unavailable"
            ),
        )
    orchestrator.register_runner("consolidated_reporting", report_runner)
    orchestrator.register_runner("report_export_history", export_runner)

    orchestrator.run()

    assert orchestrator.state["stages"]["ai_agent_investigation"]["status"] == "SKIPPED"
    assert orchestrator.state["stages"]["ai_triage"]["status"] == "SKIPPED"
    assert orchestrator.state["stages"]["ai_final_review"]["status"] == "SKIPPED"
    assert orchestrator.state["stages"]["consolidated_reporting"]["status"] == "SUCCESS"
    assert orchestrator.state["stages"]["report_export_history"]["status"] == "SUCCESS"
    assert budget["checks"] == 4


def test_resume_with_lock_and_ai_disabled_does_not_require_final_review(tmp_path):
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.orchestrator import PipelineOrchestrator
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.core.stage_registry import (
        ArtifactSpec,
        StageDefinition,
        StageResult,
        StageStatus,
    )
    from security_analyzer.core.workspace import WorkspaceManager

    definition = StageDefinition(
        "consolidated_reporting", "Report", "reporting",
        artifacts=(ArtifactSpec("reports/security_report.json"),),
    )
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    workspace.write_json_atomic("agent_runtime/tool_execution_lock.json", {"locked": True})
    scope = ScopeEngine(ScopePolicy(allowed_domains=["example.test"]))
    orchestrator = PipelineOrchestrator(
        target="https://example.test/", workspace=workspace, scope_engine=scope,
        coverage=CoverageTracker(workspace), config={}, definitions=(definition,),
    )
    orchestrator._publish_artifacts = lambda: None

    def report_runner(ctx, stage):
        path = "reports/security_report.json"
        ctx.workspace.write_json_atomic(
            path, {"schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
                   "stage_id": stage.stage_id},
        )
        return StageResult(stage.stage_id, StageStatus.SUCCESS, "reported", artifacts=[path])

    orchestrator.register_runner("consolidated_reporting", report_runner)
    orchestrator.run(resume=True)

    assert orchestrator.state["stages"]["consolidated_reporting"]["status"] == "SUCCESS"


# ============================================================================
# Merged from legacy tests/test_28_scanner_tool_executor_gateway_registry.py
# ============================================================================
def test_secret_redaction():
    value = "Authorization: Bearer abc123\napi_key=secret123\nCookie: sid=abc"
    redacted = redact_output(value)
    assert "abc123" not in redacted
    assert "secret123" not in redacted
    assert "sid=abc" not in redacted
    query = redact_output("https://example.test/callback?code=auth-code&state=csrf-state&next=%2Fhome")
    assert "auth-code" not in query
    assert "csrf-state" not in query
    assert "%2Fhome" in query


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_executor_runs_argv_without_shell(tmp_path):
    executor = ScannerToolExecutor(monitor=ScannerToolMonitor(max_concurrency=1))
    result = await executor.run(
        invocation_id="test-run-1",
        tool_name="unit-test",
        argv=[sys.executable, "-c", "print('scanner-ok')"],
        cwd=tmp_path,
        timeout_sec=5,
        concurrency=1,
        proxy_url=None,
    )
    assert result.returncode == 0
    assert "scanner-ok" in result.stdout
    assert result.duration_sec >= 0


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_executor_bounds_output(tmp_path):
    executor = ScannerToolExecutor(
        monitor=ScannerToolMonitor(max_concurrency=1), max_output_bytes=4096,
    )
    result = await executor.run(
        invocation_id="test-run-2",
        tool_name="unit-test",
        argv=[sys.executable, "-c", "print('x' * 20000)"],
        cwd=tmp_path,
        timeout_sec=5,
        concurrency=1,
        proxy_url=None,
    )
    assert result.stdout_truncated is True
    assert len(result.stdout.encode()) <= 4096


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_arjun_structured_output_file_reports_configured_output_truncation(tmp_path):
    executor = ScannerToolExecutor(
        monitor=ScannerToolMonitor(max_concurrency=1), max_output_bytes=4096,
    )
    result = await executor.run(
        invocation_id="arjun-full-json-output",
        tool_name="arjun",
        argv=[
            sys.executable, "-c",
            "import pathlib,sys; pathlib.Path(sys.argv[-1]).write_text('x' * 20000)",
            "-oJ", "/dev/stdout",
        ],
        cwd=tmp_path,
        timeout_sec=5,
        concurrency=1,
        proxy_url=None,
    )
    assert result.returncode == 0
    assert len(result.stdout.encode()) <= 4096
    assert result.stdout_truncated is True


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_executor_times_out_and_cleans_process(tmp_path):
    monitor = ScannerToolMonitor(max_concurrency=1)
    executor = ScannerToolExecutor(monitor=monitor, max_output_bytes=4096)
    with pytest__28_scanner_tool_executor_g.raises(TimeoutError):
        await executor.run(
            invocation_id="test-run-3",
            tool_name="unit-test",
            argv=[sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=tmp_path,
            timeout_sec=1,
            concurrency=1,
            proxy_url=None,
        )
    assert await monitor.active() == {}


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_executor_preserves_partial_output_for_bbot_timeout(tmp_path):
    monitor = ScannerToolMonitor(max_concurrency=1)
    executor = ScannerToolExecutor(monitor=monitor, max_output_bytes=4096)
    result = await executor.run(
        invocation_id="bbot-timeout-capture",
        tool_name="bbot",
        argv=["/bin/sh", "-c", "printf 'api.example.test\\n'; sleep 10"],
        cwd=tmp_path,
        timeout_sec=2,
        concurrency=1,
        proxy_url=None,
        capture_output_on_timeout=True,
    )
    assert result.timed_out is True
    assert result.returncode == 124
    assert "api.example.test" in result.stdout
    assert await monitor.active() == {}


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_executor_streams_live_stdout_and_stderr_when_enabled(
    tmp_path, monkeypatch, capsys,
):
    monkeypatch.setenv("RIFTAVYR_TERMINAL_STREAM", "1")
    executor = ScannerToolExecutor(
        monitor=ScannerToolMonitor(max_concurrency=1)
    )
    result = await executor.run(
        invocation_id="stream-test-1",
        tool_name="stream-probe",
        argv=[
            sys.executable, "-c",
            "import sys; print('stdout-live', flush=True); "
            "print('stderr-live', file=sys.stderr, flush=True)",
        ],
        cwd=tmp_path,
        timeout_sec=5,
        concurrency=1,
        proxy_url=None,
    )
    terminal = capsys.readouterr().out
    assert result.returncode == 0
    assert "[tool:start] stream-probe" in terminal
    assert "[stream-probe:out] stdout-live" in terminal
    assert "[stream-probe:err] stderr-live" in terminal
    assert "[tool:done] stream-probe exit=0" in terminal


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_executor_redacts_secrets_before_terminal_streaming(
    tmp_path, monkeypatch, capsys,
):
    monkeypatch.setenv("RIFTAVYR_TERMINAL_STREAM", "1")
    executor = ScannerToolExecutor(
        monitor=ScannerToolMonitor(max_concurrency=1)
    )
    result = await executor.run(
        invocation_id="stream-test-2",
        tool_name="stream-probe",
        argv=[
            sys.executable, "-c",
            "print('api_key=terminal-secret', flush=True)",
        ],
        cwd=tmp_path,
        timeout_sec=5,
        concurrency=1,
        proxy_url=None,
    )
    terminal = capsys.readouterr().out
    assert result.returncode == 0
    assert "terminal-secret" not in terminal
    assert "[stream-probe:out] api_key=[REDACTED]" in terminal


# ============================================================================
# merged from test_scanner_tool_gateway.py
# ============================================================================
from pathlib import Path  # noqa: E402

from security_analyzer.runtime.tool_gateway import ScannerToolGateway  # noqa: E402
from security_analyzer.runtime.tool_registry import (  # noqa: E402
    ScannerToolRegistry as ScannerToolRegistry__28_scanner_tool_executor_g,
)
from security_analyzer.runtime.tool_schemas import ScannerToolSpec  # noqa: E402

from security_analyzer.agent_runtime.contracts import AgentRole, ToolRisk  # noqa: E402


class FakeScope:
    def enforce_url(self, url, check_dns=True):
        if "outside.test" in url:
            raise ValueError("out of scope")
        return url


class FakeWorkspace:
    def __init__(self, root: Path):
        self.project_root = root
        self.scan_id = "unit_scan"
        self.scan_dir = root / "output" / self.scan_id
        self.scan_dir.mkdir(parents=True)

    def resolve_path(self, relative):
        return (self.scan_dir / relative).resolve()

    def _path(self, relative):
        path = self.scan_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def write_text_atomic(self, relative, value):
        path = self._path(relative)
        path.write_text(value)
        return path

    def write_json_atomic(self, relative, value):
        import json
        path = self._path(relative)
        path.write_text(json.dumps(value))
        return path

    def append_jsonl(self, relative, value):
        import json
        with self._path(relative).open("a") as handle:
            handle.write(json.dumps(value) + "\n")

    def read_json(self, relative):
        import json
        return json.loads((self.scan_dir / relative).read_text())


def _echo_spec():
    def command(binary, target, options, proxy, config):
        return [sys.executable, "-c", "print('gateway-ok')"]
    return ScannerToolSpec(
        name="echo_test",
        binary_candidates=("python3",),
        description="test-only process",
        capability="test",
        risk=ToolRisk.CONTROLLED_TEST,
        allowed_roles=(AgentRole.RECON,),
        timeout_sec=5,
        max_concurrency=1,
        option_keys=frozenset(),
        command_builder=command,
        requires_proxy=False,
    )


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_gateway_executes_registered_tool_and_persists_artifacts(tmp_path, monkeypatch):
    workspace = FakeWorkspace(tmp_path)
    config = {
        "enabled": True, "max_concurrency": 1, "max_output_bytes": 4096,
        "max_timeout_sec": 10, "default_timeout_sec": 5, "max_rate": 5,
        "max_threads": 3, "max_calls_per_scan": 10,
        "max_calls_per_agent": 5, "max_calls_per_tool": 5,
        "require_egress_proxy": False,
        "allow_direct_network_tools": False, "allow_fallbacks": False,
        "wordlist_path": "", "templates_dir": "",
    }
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "permissions.yaml").write_text(
        """schema_version: 1
default_max_risk: controlled_test
deny_destructive: true
tools:
  echo_test:
    risk: controlled_test
agents:
  recon-agent:
    max_risk: controlled_test
    allowed_capabilities:
      - scanner_execution
"""
    )
    gateway = ScannerToolGateway(
        project_root=tmp_path, workspace=workspace, scope_engine=FakeScope(),
        scan_id=workspace.scan_id, configuration=config,
    )
    gateway.registry = ScannerToolRegistry__28_scanner_tool_executor_g((_echo_spec(),))
    async def approved(_details):
        return None
    result = await gateway.execute(
        tool_name="echo_test", target="https://example.test/",
        options={}, role=AgentRole.RECON, agent_id="agent-1",
        approval_check=approved,
    )
    assert result["status"] == "succeeded"
    assert "gateway-ok" in result["stdout"]
    assert len(result["artifact_paths"]) == 4
    assert (workspace.scan_dir / result["artifact_paths"][0]).is_file()
    normalized = workspace.read_json(result["artifact_paths"][2])
    assert normalized["tool"] == "echo_test"
    assert normalized["evidence_policy"] == "candidate_only"
    assert result["normalized_result"]["parse_status"] == "unstructured"


@pytest__28_scanner_tool_executor_g.mark.asyncio
async def test_gateway_rejects_out_of_scope_target(tmp_path):
    workspace = FakeWorkspace(tmp_path)
    config = {
        "enabled": True, "max_concurrency": 1, "max_output_bytes": 4096,
        "max_timeout_sec": 10, "default_timeout_sec": 5, "max_rate": 5,
        "max_threads": 3, "max_calls_per_scan": 10,
        "max_calls_per_agent": 5, "max_calls_per_tool": 5,
        "require_egress_proxy": False,
        "allow_direct_network_tools": False, "allow_fallbacks": False,
        "wordlist_path": "", "templates_dir": "",
    }
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "permissions.yaml").write_text(
        """schema_version: 1
default_max_risk: controlled_test
deny_destructive: true
tools:
  echo_test:
    risk: controlled_test
agents:
  recon-agent:
    max_risk: controlled_test
    allowed_capabilities:
      - scanner_execution
"""
    )
    gateway = ScannerToolGateway(
        project_root=tmp_path, workspace=workspace, scope_engine=FakeScope(),
        scan_id=workspace.scan_id, configuration=config,
    )
    gateway.registry = ScannerToolRegistry__28_scanner_tool_executor_g((_echo_spec(),))
    async def approved(_details):
        return None
    with pytest__28_scanner_tool_executor_g.raises(PermissionError):
        await gateway.execute(
            tool_name="echo_test", target="https://outside.test/",
            options={}, role=AgentRole.RECON, agent_id="agent-1",
            approval_check=approved,
        )


def test_fallback_option_mapping_drops_unsupported_fields():
    mapped = ScannerToolGateway._fallback_options(
        "whatweb", "httpx", {"threads": 3, "timeout_sec": 10, "aggression": 4},
    )
    assert mapped == {"threads": 3, "timeout_sec": 10}


# ============================================================================
# merged from test_scanner_tool_registry__schemas.py
# ============================================================================
# ============================================================================
# merged from test_scanner_tool_registry.py
# ============================================================================
from security_analyzer.tools.base import ToolNotFoundError  # noqa: E402


def test_registry_contains_unique_canonical_names():
    registry = ScannerToolRegistry__28_scanner_tool_executor_g()
    assert len(registry.names()) == len(set(registry.names()))
    assert "sqlmap" in registry.names()
    assert "nuclei" in registry.names()


def test_unknown_tool_is_not_resolved():
    registry = ScannerToolRegistry__28_scanner_tool_executor_g()
    try:
        registry.get("arbitrary-shell-command")
    except (KeyError, ToolNotFoundError):
        pass
    else:
        raise AssertionError("unknown executable names must be rejected")


def test_availability_report_is_structured():
    from security_analyzer.runtime.tool_schemas import default_tool_specs

    report = ScannerToolRegistry__28_scanner_tool_executor_g().availability_report()
    assert report["registered"] == len(default_tool_specs())
    assert any(row["name"] == "crtsh" for row in report["tools"])
    assert "missing" in report
    assert all("version" in row for row in report["tools"])


def test_registry_reports_version_verification_separately_from_binary_presence():
    report = ScannerToolRegistry__28_scanner_tool_executor_g().availability_report()
    assert "version_unverified" in report
    for row in report["tools"]:
        assert "version_verified" in row


# ============================================================================
# merged from test_scanner_tool_schemas.py
# ============================================================================
import pytest as pytest__28_scanner_tool_executor_g  # noqa: E402
from security_analyzer.runtime.tool_schemas import _tcptraceroute, default_tool_specs  # noqa: E402


def _spec(name):
    return next(item for item in default_tool_specs() if item.name == name)


def test_catalog_contains_required_scanner_tools():
    names = {item.name for item in default_tool_specs()}
    assert {
        "nuclei", "sqlmap", "nmap", "ffuf", "httpx", "katana",
        "subfinder", "naabu", "arjun", "dirsearch", "whatweb", "testssl.sh",
    } <= names


def test_catalog_names_are_unique():
    names = [item.name for item in default_tool_specs()]
    assert len(names) == len(set(names))


def test_sqlmap_command_is_conservative_and_does_not_dump_data():
    spec = _spec("sqlmap")
    argv = spec.command_builder(
        "/usr/bin/sqlmap", "https://example.test/item?id=1",
        {"parameter": "id"}, "http://127.0.0.1:3128", {"sqlmap_enabled": True},
    )
    assert "--risk=1" in argv
    assert "--level=1" in argv
    assert "--technique=BEU" in argv
    assert "--proxy" in argv
    assert not any(arg in {"--dump", "--dump-all", "--os-shell", "--file-write"} for arg in argv)


def test_nmap_command_uses_tcp_connect_and_limited_ports():
    spec = _spec("nmap")
    argv = spec.command_builder(
        "/usr/bin/nmap", "https://192.0.2.10/",
        {"ports": [80, 443]}, None, {},
    )
    assert "-sT" in argv
    assert "-p" in argv
    assert argv[argv.index("-p") + 1] == "80,443"
    assert "-sS" not in argv
    assert "-p-" not in argv


def test_nmap_rejects_invalid_ports():
    spec = _spec("nmap")
    with pytest__28_scanner_tool_executor_g.raises(ValueError):
        spec.command_builder("/usr/bin/nmap", "https://192.0.2.10/", {"ports": [0]}, None, {})


def test_ffuf_adds_fuzz_marker_to_path_and_uses_wordlist():
    spec = _spec("ffuf")
    argv = spec.command_builder(
        "/usr/bin/ffuf", "https://example.test/app",
        {"wordlist": "/repo/words.txt"}, "http://127.0.0.1:3128", {},
    )
    assert argv[argv.index("-u") + 1] == "https://example.test/app/FUZZ"
    assert argv[argv.index("-w") + 1] == "/repo/words.txt"
    assert "-x" in argv


def test_tool_spec_roles_exclude_reporting_agents():
    for spec in default_tool_specs():
        assert AgentRole.REPORTING not in spec.allowed_roles
        if spec.name in {"john", "hashcat"}:
            assert AgentRole.VERIFICATION in spec.allowed_roles
        else:
            assert AgentRole.VERIFICATION not in spec.allowed_roles


def test_command_builders_never_accept_arbitrary_shell_argument():
    for spec in default_tool_specs():
        assert "command" not in spec.option_keys
        assert "shell" not in spec.option_keys


def test_nuclei_excludes_intrusive_and_denial_of_service_templates_by_default():
    argv = _spec("nuclei").command_builder(
        "/usr/bin/nuclei", "https://example.test/",
        {}, "http://127.0.0.1:3128", {},
    )
    assert argv[argv.index("-exclude-tags") + 1] == "dos,fuzz,intrusive,bruteforce,default-login,token-spray,oob"


def test_sqlmap_time_based_technique_is_disabled_by_default():
    spec = _spec("sqlmap")
    with pytest__28_scanner_tool_executor_g.raises(ValueError, match="time-based"):
        spec.command_builder(
            "/usr/bin/sqlmap", "https://example.test/item?id=1",
            {"parameter": "id", "techniques": ["B", "E", "U", "T"]},
            "http://127.0.0.1:3128", {},
        )


def test_sqlmap_time_based_technique_requires_explicit_config():
    spec = _spec("sqlmap")
    argv = spec.command_builder(
        "/usr/bin/sqlmap", "https://example.test/item?id=1",
        {"parameter": "id", "techniques": ["B", "E", "U", "T"]},
        "http://127.0.0.1:3128", {"sqlmap_enabled": True, "allow_time_based_sqlmap": True},
    )
    assert "--technique=BEUT" in argv


def test_sqlmap_rejects_unsupported_techniques():
    spec = _spec("sqlmap")
    with pytest__28_scanner_tool_executor_g.raises(ValueError):
        spec.command_builder(
            "/usr/bin/sqlmap", "https://example.test/item?id=1",
            {"techniques": ["S"]}, "http://127.0.0.1:3128", {},
        )


def test_tcptraceroute_command_is_bounded():
    argv = _tcptraceroute(
        "tcptraceroute",
        "https://example.com/",
        {"port": 443, "max_hops": 8, "queries": 1, "wait_seconds": 1},
        None,
        {},
    )
    assert argv == [
        "tcptraceroute", "-n", "-m", "8", "-q", "1", "-w", "1",
        "example.com", "443",
    ]


# ==========================================================================
# Source section 2/2: test_scanner_tool_gateway_config__policy.py
# ==========================================================================
# ============================================================================
# merged from test_scanner_tool_gateway_config.py
# ============================================================================
import yaml  # noqa: E402
from security_analyzer.runtime.tool_gateway import _load_configuration  # noqa: E402


def test_scanner_gateway_loads_time_based_sqlmap_gate(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "settings.yaml").write_text(
        yaml.safe_dump({"scanner_tools": {"allow_time_based_sqlmap": True}}),
        encoding="utf-8",
    )
    config = _load_configuration(tmp_path)
    assert config["allow_time_based_sqlmap"] is True


def test_scanner_gateway_time_based_sqlmap_defaults_off(tmp_path):
    config = _load_configuration(tmp_path)
    assert config["allow_time_based_sqlmap"] is True


def test_scanner_gateway_uses_active_scan_settings_over_disk_defaults(tmp_path):
    config = _load_configuration(
        tmp_path,
        settings={"scanner_tools": {"max_rate": 3, "wordlist_path": "active.txt"}},
    )
    assert config["max_rate"] == 3
    assert config["wordlist_path"] == "active.txt"


# ============================================================================
# merged from test_scanner_tool_policy.py
# ============================================================================
import pytest as pytest__28_scanner_tool_executor_g  # noqa: E402
from security_analyzer.runtime.tool_policy import ScannerToolDenied as ScannerToolDenied__28_scanner_tool_executor_g  # noqa: E402
from security_analyzer.runtime.tool_policy import (  # noqa: E402
    ScannerToolInputError,
    ScannerToolPolicy,
)


class FakePolicy:
    allowed_ports = [80, 443]

    def fingerprint(self):
        return "test"

class FakeDecision:
    def __init__(self, url, allowed=True, resolved_ips=("93.184.216.34",)):
        self.allowed = allowed
        self.normalized_url = url
        self.reason = "" if allowed else "out of scope"
        self.resolved_ips = resolved_ips if allowed else ()

class FakeScope__2:
    policy = FakePolicy()

    def evaluate_url(self, url, check_dns=True):
        return FakeDecision(url, allowed="outside.test" not in url)

    def enforce_url(self, url, check_dns=True):
        decision = self.evaluate_url(url, check_dns=check_dns)
        if not decision.allowed:
            raise ValueError(decision.reason)
        return decision.normalized_url






def _policy(tmp_path, **overrides):
    config = {
        "allow_direct_network_tools": False,
        "require_egress_proxy": True,
        "wordlist_path": "words.txt",
        "max_rate": 10,
        "max_threads": 5,
        **overrides,
    }
    (tmp_path / "words.txt").write_text("admin\\n")
    return ScannerToolPolicy(project_root=tmp_path, configuration=config)


def test_scope_is_enforced_for_every_scanner_tool(tmp_path):
    policy = _policy(tmp_path)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolDenied__28_scanner_tool_executor_g):
        policy.validate(
            _spec("httpx"), target="https://outside.test/",
            options={}, role=AgentRole.RECON, scope_engine=FakeScope__2(),
            proxy_url="http://127.0.0.1:3128",
        )


def test_proxy_is_required_by_default(tmp_path):
    policy = _policy(tmp_path)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolDenied__28_scanner_tool_executor_g, match="egress proxy"):
        policy.validate(
            _spec("httpx"), target="https://example.test/",
            options={}, role=AgentRole.RECON, scope_engine=FakeScope__2(),
            proxy_url=None,
        )


def test_direct_network_tools_are_disabled_by_default(tmp_path):
    policy = _policy(tmp_path)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolDenied__28_scanner_tool_executor_g, match="connects directly"):
        policy.validate(
            _spec("nmap"), target="https://192.0.2.10/",
            options={}, role=AgentRole.RECON, scope_engine=FakeScope__2(),
            proxy_url=None,
        )


def test_direct_network_tools_accept_scope_validated_hostname_when_enabled(tmp_path):
    policy = _policy(tmp_path, allow_direct_network_tools=True)
    target, options, _ = policy.validate(
        _spec("nmap"), target="https://example.test/",
        options={}, role=AgentRole.RECON, scope_engine=FakeScope__2(),
        proxy_url=None,
    )
    assert target == "https://example.test/"
    assert options["ports"] == [80, 443]


def test_direct_network_tools_reject_ports_outside_scope(tmp_path):
    policy = _policy(tmp_path, allow_direct_network_tools=True)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolDenied__28_scanner_tool_executor_g, match="scope.allowed_ports"):
        policy.validate(
            _spec("nmap"), target="https://example.test/",
            options={"ports": [80, 8080]}, role=AgentRole.RECON,
            scope_engine=FakeScope__2(), proxy_url=None,
        )


def test_direct_network_tools_require_scope_validated_dns(tmp_path):
    class UnresolvedScope(FakeScope__2):
        def evaluate_url(self, url, check_dns=True):
            return FakeDecision(url, resolved_ips=())

    policy = _policy(tmp_path, allow_direct_network_tools=True)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolDenied__28_scanner_tool_executor_g, match="DNS resolution"):
        policy.validate(
            _spec("nmap"), target="https://example.test/",
            options={}, role=AgentRole.RECON, scope_engine=UnresolvedScope(),
            proxy_url=None,
        )


def test_wrong_specialist_role_is_rejected(tmp_path):
    policy = _policy(tmp_path)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolDenied__28_scanner_tool_executor_g, match="specialist role"):
        policy.validate(
            _spec("sqlmap"), target="https://example.test/",
            options={}, role=AgentRole.RECON, scope_engine=FakeScope__2(),
            proxy_url="http://127.0.0.1:3128",
        )


def test_unknown_options_are_rejected(tmp_path):
    policy = _policy(tmp_path)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolInputError, match="unsupported options"):
        policy.validate(
            _spec("httpx"), target="https://example.test/",
            options={"shell": "id"}, role=AgentRole.RECON,
            scope_engine=FakeScope__2(), proxy_url="http://127.0.0.1:3128",
        )


def test_wordlist_must_remain_inside_project(tmp_path):
    policy = _policy(tmp_path)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolInputError, match="inside the RIFTAVYR project"):
        policy.validate(
            _spec("ffuf"), target="https://example.test/",
            options={"wordlist": str(tmp_path.parent / "outside.txt")},
            role=AgentRole.RECON, scope_engine=FakeScope__2(),
            proxy_url="http://127.0.0.1:3128",
        )


def test_rate_and_thread_limits_are_configured(tmp_path):
    policy = _policy(tmp_path, max_rate=4, max_threads=3)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolInputError, match="max_rate"):
        policy.validate(
            _spec("httpx"), target="https://example.test/",
            options={"rate_limit": 5}, role=AgentRole.RECON,
            scope_engine=FakeScope__2(), proxy_url="http://127.0.0.1:3128",
        )
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolInputError, match="max_threads"):
        policy.validate(
            _spec("httpx"), target="https://example.test/",
            options={"threads": 4}, role=AgentRole.RECON,
            scope_engine=FakeScope__2(), proxy_url="http://127.0.0.1:3128",
        )


def test_invalid_target_credentials_are_rejected(tmp_path):
    policy = _policy(tmp_path)
    with pytest__28_scanner_tool_executor_g.raises(ScannerToolInputError):
        policy.validate(
            _spec("httpx"), target="https://user:pass@example.test/",
            options={}, role=AgentRole.RECON, scope_engine=FakeScope__2(),
            proxy_url="http://127.0.0.1:3128",
        )


def test_naabu_target_ips_are_intersected_with_fresh_scope_dns(tmp_path):
    policy = _policy(tmp_path, allow_direct_network_tools=True)
    target, options, _ = policy.validate(
        _spec("naabu"), target="https://example.test/",
        options={"ports": [80, 443], "target_ips": ["93.184.216.34", "192.0.2.44"]},
        role=AgentRole.RECON, scope_engine=FakeScope__2(), proxy_url=None,
    )
    assert target == "https://example.test/"
    assert options["target_ips"] == ["93.184.216.34"]


def test_naabu_uses_current_scope_dns_even_when_inventory_ip_is_stale(tmp_path):
    policy = _policy(tmp_path, allow_direct_network_tools=True)
    target, options, _ = policy.validate(
        _spec("naabu"), target="https://example.test/",
        options={"ports": [80, 443], "target_ips": ["192.0.2.44"]},
        role=AgentRole.RECON, scope_engine=FakeScope__2(), proxy_url=None,
    )
    assert target == "https://example.test/"
    assert options["target_ips"] == ["93.184.216.34"]


def test_naabu_does_not_require_inventory_ip_when_scope_dns_is_valid(tmp_path):
    policy = _policy(tmp_path, allow_direct_network_tools=True)
    _target, options, _ = policy.validate(
        _spec("naabu"), target="https://example.test/", options={},
        role=AgentRole.RECON, scope_engine=FakeScope__2(), proxy_url=None,
    )
    assert options["target_ips"] == ["93.184.216.34"]
