"""Security Analyzer step 19: AI triage, final review and live dashboard.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_37_ai_triage_token_compression.py
- tests/test_38_ai_final_review_browser_intelligence.py
- tests/test_ai_live_dashboard.py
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
# Source section 1/1: test_step3_token_compression__step4_ai_triage.py
# ==========================================================================
# ============================================================================
# merged from test_step3_token_compression.py
# ============================================================================
import asyncio  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

from security_analyzer.governance.approval_manager import ApprovalManager  # noqa: E402
from security_analyzer.runtime.tool_gateway import (  # noqa: E402
    ScannerToolDenied,
    ScannerToolGateway,
    _diff_normalized_results,
)
from security_analyzer.runtime.tool_registry import ScannerToolRegistry  # noqa: E402
from security_analyzer.runtime.tool_schemas import ScannerToolSpec  # noqa: E402

from security_analyzer.agent_runtime.contracts import AgentRole, ToolRisk  # noqa: E402
from security_analyzer.ai.triage import OptionalAiTriage  # noqa: E402

# ==========================================================================
# Source section 1/1: test_step4_browser_intelligence__step5_ai_final_review.py
# ==========================================================================
# ============================================================================
# merged from test_step4_browser_intelligence.py
# ============================================================================
from security_analyzer.browser.browser_manager import ScopedBrowserManager  # noqa: E402
from security_analyzer.browser.network_capture import _body_schema  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.intelligence.context_budget import estimate_tokens  # noqa: E402
from security_analyzer.intelligence.context_manager import build_scan_digest  # noqa: E402
from security_analyzer.intelligence.js_bundle_analyzer import JsBundleAnalyzer  # noqa: E402
from security_analyzer.reporting.usage_tracker import UsageTracker  # noqa: E402
from security_analyzer.runtime.artifact_bus import ArtifactBus  # noqa: E402
from security_analyzer.ui.ai_live import BUS, AiLive, render_frame, snapshot_line  # noqa: E402
from security_analyzer.ui.plain import PlainProgress  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_37_ai_triage_token_compression.py
# ============================================================================
@pytest.fixture
def ws(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", scan_id="s3")
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "settings.yaml").write_text(
        "assessment:\n  mode: inactive\n",
        encoding="utf-8",
    )
    return workspace


class Scope:
    def enforce_url(self, url, check_dns=True):
        return url


def _gateway(ws, monkeypatch):
    config_dir = ws.project_root / "config"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "permissions.yaml").write_text(
        "schema_version: 1\ndefault_max_risk: controlled_test\ndeny_destructive: true\n"
        "tools:\n  echo_test: {risk: controlled_test}\n"
        "agents:\n  recon-agent:\n    max_risk: controlled_test\n"
        "    allowed_capabilities: [scanner_execution]\n")
    spec = ScannerToolSpec(
        name="echo_test", binary_candidates=("python3",), description="t", capability="t",
        risk=ToolRisk.CONTROLLED_TEST, allowed_roles=(AgentRole.RECON,), timeout_sec=5,
        max_concurrency=1, option_keys=frozenset(), requires_proxy=False,
        command_builder=lambda b, t, o, p, c: [sys.executable, "-c", "print('ok')"])
    monkeypatch.setattr(ScannerToolRegistry, "resolve_binary",
                        lambda self, name: (spec, sys.executable))
    config = {"enabled": True, "max_concurrency": 1, "max_output_bytes": 4096,
              "max_timeout_sec": 10, "default_timeout_sec": 5, "max_rate": 5, "max_threads": 3,
              "max_calls_per_scan": 10, "max_calls_per_agent": 10, "max_calls_per_tool": 10,
              "require_egress_proxy": False, "allow_direct_network_tools": False,
              "allow_fallbacks": False, "wordlist_path": "", "templates_dir": ""}
    gateway = ScannerToolGateway(project_root=ws.project_root, workspace=ws,
                                 scope_engine=Scope(), scan_id=ws.scan_id, configuration=config)
    gateway.registry = ScannerToolRegistry((spec,))
    monkeypatch.setattr(gateway.policy, "validate",
                        lambda spec, **kw: (kw["target"], dict(kw["options"]), None))
    return gateway


def test_cache_force_rerun_and_human_approval(ws, monkeypatch):
    monkeypatch.delenv("RIFTAVYR_LAB_MODE", raising=False)
    gateway = _gateway(ws, monkeypatch)
    from security_analyzer.runtime import tool_gateway

    normalized_results = iter((
        {"parse_status": "parsed", "record_count": 1, "evidence_policy": "candidate_only",
         "verification_required": True, "records": [{"id": "old", "title": "old"}]},
        {"parse_status": "parsed", "record_count": 2, "evidence_policy": "candidate_only",
         "verification_required": True,
         "records": [{"id": "old", "title": "old"}, {"id": "new", "title": "new"}]},
    ))
    monkeypatch.setattr(
        tool_gateway, "normalize_scanner_output",
        lambda *_args, **_kwargs: next(normalized_results),
    )
    ws.write_json_atomic("analysis/nuclei_findings.json", {"findings": [
        {"finding_id": "f1", "metadata": {"url": "https://example.test/a"}}]})

    async def allow(_args):
        return None

    async def run(**extra):
        return await gateway.execute(
            tool_name="echo_test", target="https://example.test/a", options={},
            role=AgentRole.RECON, agent_id="a1", approval_check=allow, **extra)

    async def scenario():
        first, second = await run(), await run()
        assert first["cache_hit"] is False and second["cache_hit"] is True
        assert gateway.budget is not None
        with pytest.raises(ScannerToolDenied, match="rerun_reason"):
            await run(force_rerun=True)
        with pytest.raises(ScannerToolDenied, match="approval_required"):
            await run(force_rerun=True, rerun_reason="verify", finding_id="f1")
        manager = ApprovalManager(ws)
        request = manager.list_pending()[0]
        manager.approve(request["request_id"], actor_id="alice", reason="ok")
        third = await run(force_rerun=True, rerun_reason="verify", finding_id="f1")
        assert third["cache_hit"] is False and third["status"] == "succeeded"
        diff_path = next(path for path in third["artifact_paths"] if path.endswith("rerun_diff.json"))
        diff = ws.read_json(diff_path)
        assert diff["record_count_delta"] == 1
        assert diff["new_records"] == [{"id": "new", "title": "new"}]
        assert diff["resolved_records"] == []

    asyncio.run(scenario())
    assert len(ArtifactBus(ws).load("echo_test")["entries"]) == 2
    assert UsageTracker().summarize(ws)["savings"]["cache_hits"] == 1
    audit_path = ws.resolve_path("agent_runtime/governance_audit.jsonl")
    audit_rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    diff_event = next(row for row in audit_rows if row.get("status") == "diff_computed")
    assert diff_event["rerun_diff"]["record_count_delta"] == 1
    assert diff_event["rerun_diff"]["new_records_count"] == 1
    assert diff_event["rerun_diff"]["artifact_path"].endswith("rerun_diff.json")


def test_normalized_rerun_diff_reports_added_and_resolved_records():
    diff = _diff_normalized_results(
        {"record_count": 2, "records": [{"id": "keep"}, {"id": "resolved"}]},
        {"record_count": 2, "records": [{"id": "keep"}, {"id": "new"}]},
    )
    assert diff["record_count_delta"] == 0
    assert diff["new_records"] == [{"id": "new"}]
    assert diff["resolved_records"] == [{"id": "resolved"}]


def test_bus_sync_and_digest_fit_budget(ws):
    findings = [{"title": f"Issue {i}", "severity": "HIGH" if i == 7 else "LOW",
                 "target_url": f"https://example.test/p{i}?token=SECRETVALUE"} for i in range(400)]
    ws.write_json_atomic("analysis/x.json", {"findings": findings})
    ws.write_json_atomic("scan_state.json", {"stages": {
        "x_stage": {"status": "SUCCESS", "artifacts": ["analysis/x.json"]}}})
    digest = build_scan_digest(ws, budget_tokens=1500, label="t")
    text = json.dumps(digest, separators=(",", ":"), sort_keys=True)
    assert estimate_tokens(text) <= 1500
    assert "SECRETVALUE" not in text
    assert digest["top_findings"][0]["severity"] == "HIGH"
    assert digest["omitted"]["top_findings"] > 0
    assert ArtifactBus(ws).sync_from_scan_state() == []


def test_governed_subprocess_raw_output_reaches_bus(ws):
    from security_analyzer.core.resource_governor import ResourceGovernor
    governor = ResourceGovernor({})
    governor.raw_sink = ArtifactBus(ws).record_process
    governor.run_process([sys.executable, "-c", "print('raw-line')"], timeout_sec=10)
    tools = ArtifactBus(ws).tools()
    assert len(tools) == 1
    assert "raw-line" in ArtifactBus(ws).load(tools[0])["entries"][0]["data"]["stdout"]


# ============================================================================
# merged from test_step4_ai_triage.py
# ============================================================================
from types import SimpleNamespace  # noqa: E402

from security_analyzer.runtime.tool_gateway import rerun_target_error  # noqa: E402

from security_analyzer.ai.review import run_ai_triage_decision  # noqa: E402
from security_analyzer.ai.triage import parse_decision  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageStatus, active_stage_ids  # noqa: E402

STAGE = next(definition for definition in STAGE_DEFINITIONS if definition.stage_id == "ai_triage")
CONFIG = {"ai_triage": {"enabled": True, "provider": "local"}}


class Scope__m2:
    def enforce_url(self, url, check_dns=True):
        return url


def _request(**changes):
    row = {"finding_id": "f1", "tool": "httpx", "target": "https://example.test/a",
           "reason": "replay evidence is incomplete",
           "expected_signal": "status code and server header"}
    row.update(changes)
    return row


def _response(requests):
    return json.dumps({"findings_reviewed": 1, "verdicts": [
        {"finding_id": "f1", "verdict": "low_confidence", "rationale": "weak"}],
        "rerun_requests": requests})


def test_stage_only_present_when_enabled_and_runs_after_verification():
    assert "ai_triage" not in active_stage_ids({})
    enabled = {**CONFIG, "agents": {"enabled": True}}
    ids = active_stage_ids(enabled)
    assert ids.index("evidence_verification") < ids.index("ai_agent_investigation")
    assert ids.index("ai_agent_investigation") < ids.index("ai_triage")
    assert ids.index("ai_triage") < ids.index("consolidated_reporting")


def test_decision_schema_is_strict_and_capped():
    with pytest.raises(ValueError):
        parse_decision('{"verdicts": []}', finding_ids=["f1"], tools=["httpx"], max_reruns=5)
    bad = [_request(reason=""), _request(tool="rm"), _request(finding_id="nope")]
    good = [_request(target=f"https://example.test/{index}") for index in range(7)]
    result = parse_decision(_response(bad + good), finding_ids=["f1"],
                            tools=["httpx"], max_reruns=5)
    assert len(result["rerun_requests"]) == 5
    assert [row["cause"] for row in result["rejected_requests"]] == [
        "schema_violation", "tool_not_allowed", "finding_not_reviewed",
        "over_rerun_cap", "over_rerun_cap"]


def test_rerun_options_are_preserved_and_bounded():
    request = _request(tool="nuclei", options={"templates": "cves"})
    result = parse_decision(
        _response([request]), finding_ids=["f1"], tools=["nuclei"], max_reruns=5
    )
    assert result["rerun_requests"][0]["options"] == {"templates": "cves"}

    oversized = _request(tool="nuclei", options={"templates": "x" * 2100})
    rejected = parse_decision(
        _response([oversized]), finding_ids=["f1"], tools=["nuclei"], max_reruns=5
    )
    assert rejected["rerun_requests"] == []
    assert rejected["rejected_requests"][0]["cause"] == "schema_violation"


def test_local_triage_accepts_optional_riftavyr_api_key(monkeypatch):
    monkeypatch.setenv("RIFTAVYR_LLM_API_KEY", "local-bridge-key")
    triage = OptionalAiTriage(
        {"ai_triage": {"enabled": True, "provider": "local"}}
    )
    assert triage._resolve_api_key() == "local-bridge-key"


def test_rerun_request_execution_preserves_options_and_async_sync_bridge():
    from types import SimpleNamespace

    from security_analyzer.agent_runtime.contracts import AgentRole
    from security_analyzer.ai.review import (
        _run_requests,
        run_coro_sync,
    )

    calls = []

    class Gateway:
        registry = SimpleNamespace(
            get=lambda _tool: SimpleNamespace(allowed_roles={AgentRole.RECON})
        )

        async def execute(self, **kwargs):
            calls.append(kwargs)
            return {"status": "completed", "artifact_paths": []}

    request = {
        "finding_id": "f1", "tool": "nuclei", "target": "https://example.test/",
        "reason": "Need a template-specific confirmation.",
        "expected_signal": "A matching CVE template result.",
        "options": {"templates": "cves"},
    }
    asyncio.run(_run_requests(Gateway(), [request]))
    assert calls[0]["options"] == {"templates": "cves"}
    assert calls[0]["role"] == AgentRole.RECON

    async def nested():
        async def value():
            return "completed"

        return run_coro_sync(value())

    assert asyncio.run(nested()) == "completed"


@pytest.mark.parametrize("tool,target,allowed", [
    ("httpx", "https://example.test/api/users/1", True),
    ("httpx", "https://example.test/api/users/1?q=x", True),
    ("httpx", "https://example.test/", False),
    ("httpx", "https://example.test/api", False),
    ("httpx", "https://example.test/api/users/1?extra=1", False),
    ("httpx", "https://other.test/api/users/1", False),
    ("httpx", "https://example.test:8443/api/users/1", False),
    ("httpx", "http://example.test/api/users/1", False),
    ("katana", "https://example.test/api/users/1", False),
    ("subfinder", "https://example.test/api/users/1", False),
])
def test_endpoint_finding_target_narrowing(tool, target, allowed):
    finding = {"category": "xss", "metadata": {"url": "https://example.test/api/users/1?q=1"}}
    assert (rerun_target_error(tool, target, finding) is None) is allowed


def test_host_finding_allows_host_tools_on_that_host_only():
    finding = {"category": "tls_weak", "metadata": {"host": "example.test"}}
    assert rerun_target_error("katana", "https://example.test/", finding) is None
    assert rerun_target_error("katana", "https://sub.example.test/", finding) is not None


def _setup(tmp_path, monkeypatch, response, limit=5):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://example.test", scan_id="s4")
    ws.write_json_atomic("verification/verified_findings.json", {"findings": [{
        "finding_id": "f1", "title": "Issue", "category": "xss", "severity": "HIGH",
        "verdict": "NEEDS_HUMAN_REVIEW", "confidence": 0.5,
        "metadata": {"target_url": "https://example.test/a"}}]})
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "settings.yaml").write_text(
        "assessment:\n  mode: inactive\n",
        encoding="utf-8",
    )
    (tmp_path / "config/permissions.yaml").write_text(
        "schema_version: 1\ndefault_max_risk: controlled_test\ndeny_destructive: true\n"
        "tools:\n  httpx: {risk: controlled_test}\n"
        "agents:\n  recon-agent:\n    max_risk: controlled_test\n"
        "    allowed_capabilities: [scanner_execution]\n")
    spec = ScannerToolSpec(
        name="httpx", binary_candidates=("python3",), description="t", capability="t",
        risk=ToolRisk.CONTROLLED_TEST, allowed_roles=(AgentRole.RECON,), timeout_sec=5,
        max_concurrency=1, option_keys=frozenset(), requires_proxy=False,
        command_builder=lambda b, t, o, p, c: [sys.executable, "-c", "print('ok')"])
    monkeypatch.setattr(ScannerToolRegistry, "resolve_binary",
                        lambda self, name: (spec, sys.executable))
    config = {"enabled": True, "max_concurrency": 1, "max_output_bytes": 4096,
              "max_timeout_sec": 10, "default_timeout_sec": 5, "max_rate": 5, "max_threads": 3,
              "max_calls_per_scan": 10, "max_calls_per_agent": 10, "max_calls_per_tool": 10,
              "require_egress_proxy": False, "allow_direct_network_tools": False,
              "allow_fallbacks": False, "wordlist_path": "", "templates_dir": "",
              "max_ai_reruns": limit}

    def factory(context, scope):
        gateway = ScannerToolGateway(project_root=tmp_path, workspace=ws, scope_engine=scope,
                                     scan_id=ws.scan_id, configuration=dict(config))
        gateway.registry = ScannerToolRegistry((spec,))
        monkeypatch.setattr(gateway.policy, "validate",
                            lambda spec, **kw: (kw["target"], dict(kw["options"]), None))
        return gateway

    calls = []
    monkeypatch.setattr(OptionalAiTriage, "_complete",
                        lambda self, key, prompt, tokens: calls.append(prompt) or response)
    ctx = SimpleNamespace(workspace=ws, scope_engine=Scope__m2(), config=CONFIG)
    return ws, calls, lambda: run_ai_triage_decision(ctx, STAGE, gateway_factory=factory)


def _audit(ws):
    path = ws.resolve_path("agent_runtime/governance_audit.jsonl")
    return [row for row in map(json.loads, path.read_text().splitlines())
            if row["event"] == "ai_rerun_decision"]


def test_bad_model_response_runs_nothing(tmp_path, monkeypatch):
    ws, _, run = _setup(tmp_path, monkeypatch, "not json")
    assert run().status == StageStatus.PARTIAL
    assert ws.read_json("analysis/ai_triage_decision.json")["status"] == "model_error"


def test_runner_is_registered():
    from security_analyzer.main import register_available_stages
    registered = {}
    definitions = {definition.stage_id: definition for definition in STAGE_DEFINITIONS
                   if definition.stage_id in active_stage_ids(CONFIG)}
    register_available_stages(SimpleNamespace(
        definitions=definitions, register_runner=registered.__setitem__,
        validate_runner_registry=lambda: None))
    assert "ai_triage" in registered


# ============================================================================
# Merged from legacy tests/test_38_ai_final_review_browser_intelligence.py
# ============================================================================
def test_browser_engine_selection_is_explicit_and_validated():
    manager = ScopedBrowserManager(object(), browser_type="firefox")
    assert manager.browser_type == "firefox"
    with pytest.raises(ValueError, match="browser_type"):
        ScopedBrowserManager(object(), browser_type="safari")


def test_graphql_network_schema_keeps_operation_metadata_but_not_values():
    raw = json.dumps({
        "operationName": "GetAccount",
        "query": "query GetAccount($id: ID!) { account(id: $id) { id email } }",
        "variables": {"id": "private-account-123"},
    })
    schema = _body_schema(raw, "application/json")
    serialized = json.dumps(schema)
    assert schema["graphql"]["operations"][0]["operation_name"] == "GetAccount"
    assert schema["graphql"]["operations"][0]["operation_type"] == "query"
    assert schema["graphql"]["operations"][0]["variable_names"] == ["id"]
    assert "private-account-123" not in serialized
    assert "account(id" not in serialized


class _Response:
    def __init__(self, content: bytes, status_code: int = 200):
        self.content = content
        self.status_code = status_code
        self.headers = {"Content-Type": "application/javascript"}


class _Client:
    def __init__(self):
        self.calls = []

    def get(self, url, *, stage_id, **kwargs):
        self.calls.append((url, stage_id))
        if url.endswith("/app.js"):
            return _Response(b"""navigator.serviceWorker.register('/sw.js');
                fetch('/api/page-data');""")
        if url.endswith("/sw.js"):
            return _Response(b"""self.addEventListener('fetch', () => {});
                fetch('/api/background-sync');""")
        return _Response(b"", status_code=404)


def test_js_bundle_analyzer_discovers_scoped_service_worker_routes():
    client = _Client()
    analyzer = JsBundleAnalyzer(client)
    analyzer._allowed = lambda url: url.startswith("https://app.example.test/")
    records, routes, _findings = analyzer.analyze_bundles(
        ["https://app.example.test/app.js"]
    )

    worker_records = records[0]["service_worker_registrations"]
    assert worker_records[0]["status"] == "analyzed"
    assert worker_records[0]["script_url"] == "https://app.example.test/sw.js"
    assert "https://app.example.test/api/background-sync" in routes
    assert all("private" not in item for item in json.dumps(worker_records))
    assert ("https://app.example.test/sw.js", "api_js_intelligence") in client.calls


# ============================================================================
# merged from test_step5_ai_final_review.py
# ============================================================================


from security_analyzer.runtime.tool_gateway import ScannerToolGateway as ScannerToolGateway__38_ai_final_review_browser  # noqa: E402
from security_analyzer.runtime.tool_policy import ScannerToolDenied as ScannerToolDenied__38_ai_final_review_browser  # noqa: E402

from security_analyzer.ai.review import (  # noqa: E402
    _build_final_findings,
    run_ai_final_review,
)
from security_analyzer.core.coverage_tracker import CoverageTracker  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import (  # noqa: E402
    ArtifactSpec,
    StageDefinition,
    StageResult,
    definitions_for_config,
)
from security_analyzer.core.stage_registry import active_stage_ids as active_stage_ids__38_ai_final_review_browser  # noqa: E402
from security_analyzer.reporting.finding_correlator import correlate_findings  # noqa: E402

CONFIG__38_ai_final_review_browser = {"ai_triage": {"enabled": True, "provider": "local",
                         "decision_input_tokens": 4000, "max_findings": 100}}


def _setup__38_ai_final_review_browser(tmp_path, findings, replay_outcomes=None):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", scan_id="step5-test")
    workspace.write_json_atomic("verification/verified_findings.json", {
        "schema_version": "1.0", "scan_id": workspace.scan_id,
        "stage_id": "evidence_verification", "findings": findings,
        "replay_outcomes": replay_outcomes or [],
    })
    stage = next(d for d in definitions_for_config(CONFIG__38_ai_final_review_browser)
                 if d.stage_id == "ai_final_review")
    ctx = SimpleNamespace(workspace=workspace, scope_engine=object(), config=CONFIG__38_ai_final_review_browser)
    return workspace, stage, ctx


def _finding(finding_id="f1", *, verdict="NEEDS_HUMAN_REVIEW", **metadata):
    return {"finding_id": finding_id, "title": "Test issue", "category": "xss",
            "severity": "HIGH", "verdict": verdict, "confidence": 0.5,
            "asset_id": "asset", "endpoint_id": "endpoint",
            "evidence_ids": [f"evidence-{finding_id}"],
            "metadata": {"target_url": "https://example.test/a", **metadata}}


def _response__38_ai_final_review_browser(ids, reruns=None, verdict="low_confidence"):
    return json.dumps({"findings_reviewed": len(ids), "verdicts": [
        {"finding_id": value, "verdict": verdict, "rationale": "reviewed"}
        for value in ids], "rerun_requests": reruns or []})


def test_stage_presence_order_and_reporting_dependency():
    assert "ai_final_review" not in active_stage_ids__38_ai_final_review_browser({})
    ids = active_stage_ids__38_ai_final_review_browser({**CONFIG__38_ai_final_review_browser, "agents": {"enabled": True}})
    assert ids.index("evidence_verification") < ids.index("ai_agent_investigation")
    assert ids.index("ai_agent_investigation") < ids.index("ai_triage")
    assert ids.index("ai_triage") < ids.index("ai_final_review") < ids.index("consolidated_reporting")
    report = next(d for d in definitions_for_config(CONFIG__38_ai_final_review_browser)
                  if d.stage_id == "consolidated_reporting")
    assert "ai_final_review" in report.dependencies


def test_coordination_skills_are_loadable():
    from security_analyzer.agent_engine.skills import load_skills
    loaded = load_skills([
        "coordination/root_agent", "coordination/source_aware_whitebox",
    ])
    assert set(loaded) == {"root_agent", "source_aware_whitebox"}


def test_telemetry_error_hook_is_noop():
    import inspect

    from security_analyzer.agent_engine.telemetry import report_error
    source = inspect.getsource(report_error)
    assert "return None" in source and "requests" not in source and "http" not in source


def test_no_findings_writes_empty_artifact_and_lock(tmp_path):
    ws, stage, ctx = _setup__38_ai_final_review_browser(tmp_path, [])
    result = run_ai_final_review(ctx, stage)
    assert result.status == StageStatus.SUCCESS
    assert ws.read_json("analysis/ai_final_review.json")["findings"] == []
    assert ws.read_json("agent_runtime/tool_execution_lock.json")["locked"] is True


def test_model_failure_is_partial_and_still_locks(tmp_path, monkeypatch):
    finding = _finding()
    ws, stage, ctx = _setup__38_ai_final_review_browser(tmp_path, [finding])
    monkeypatch.setattr(OptionalAiTriage, "_complete",
                        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("offline")))
    result = run_ai_final_review(ctx, stage)
    artifact = ws.read_json("analysis/ai_final_review.json")
    assert result.status == StageStatus.PARTIAL
    assert artifact["status"] == "model_error"
    assert artifact["findings"][0]["final_verdict"] == "low_confidence"
    assert ws.resolve_path("agent_runtime/tool_execution_lock.json").exists()


def test_model_cannot_promote_nonconfirmed_finding():
    finding = _finding(verdict="LIKELY")
    result = _build_final_findings(None, [finding], {}, {
        "f1": {"finding_id": "f1", "verdict": "confirmed", "rationale": "sure"}})
    assert result[0]["final_verdict"] == "low_confidence"


def test_unreviewed_findings_remain_low_confidence():
    results = _build_final_findings(None, [_finding("f1"), _finding("f2")], {}, {
        "f1": {"finding_id": "f1", "verdict": "no_signal"}})
    assert results[1]["final_verdict"] == "low_confidence"


def test_root_cause_group_retains_ids_and_evidence():
    results = _build_final_findings(None, [
        _finding("f1", root_cause_id="same"),
        _finding("f2", root_cause_id="same"),
    ], {}, {})
    assert {row["finding_id"] for row in results} == {"f1", "f2"}
    assert [row["evidence_ids"] for row in results] == [["evidence-f1"], ["evidence-f2"]]
    groups = correlate_findings(results)["root_cause_groups"]
    assert len(groups) == 1 and set(groups[0]["finding_ids"]) == {"f1", "f2"}


def test_gateway_lock_denies_regular_and_forced_calls(tmp_path):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://example.test", scan_id="locked")
    ws.write_json_atomic("agent_runtime/tool_execution_lock.json", {"locked": True})
    gateway = ScannerToolGateway__38_ai_final_review_browser.__new__(ScannerToolGateway__38_ai_final_review_browser)
    gateway.workspace = ws
    async def invoke(force):
        return await gateway._execute_locked(
            tool_name="httpx", target="https://example.test", options={},
            role=None, agent_id="test", force_rerun=force,
            rerun_reason="approved rerun", finding_id="f1")
    for force in (False, True):
        with pytest.raises(ScannerToolDenied__38_ai_final_review_browser, match="tool execution is locked"):
            asyncio.run(invoke(force))


def _locked_orchestrator(tmp_path, include_late_scanner):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://example.test", scan_id="orchestrator-lock")
    final = StageDefinition("ai_final_review", "Final review", "verification",
                            artifacts=(ArtifactSpec("analysis/final.json", (
                                "schema_version", "scan_id", "stage_id")),))
    defs = [final]
    if include_late_scanner:
        defs.append(StageDefinition("late_scanner", "Late scanner", "scan",
                                    dependencies=("ai_final_review",),
                                    artifacts=(ArtifactSpec("analysis/late.json", (
                                        "schema_version", "scan_id", "stage_id")),)))
    defs.extend([
        StageDefinition("consolidated_reporting", "Report", "reporting",
                        dependencies=("ai_final_review",),
                        artifacts=(ArtifactSpec("reports/report.json", (
                            "schema_version", "scan_id", "stage_id")),)),
        StageDefinition("report_export_history", "Export", "reporting",
                        dependencies=("consolidated_reporting",),
                        artifacts=(ArtifactSpec("reports/export.json", (
                            "schema_version", "scan_id", "stage_id")),)),
    ])
    engine = ScopeEngine(ScopePolicy(allowed_domains=["example.test"]))
    orch = PipelineOrchestrator(target="https://example.test", workspace=ws,
                                scope_engine=engine, coverage=CoverageTracker(ws),
                                config={}, definitions=tuple(defs))
    calls = []
    def runner(ctx, definition):
        calls.append(definition.stage_id)
        if definition.stage_id == "ai_final_review":
            ctx.workspace.write_json_atomic("agent_runtime/tool_execution_lock.json", {"locked": True})
        path = definition.artifacts[0].relative_path
        ctx.workspace.write_json_atomic(path, {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
            "stage_id": definition.stage_id,
        })
        return StageResult(definition.stage_id, StageStatus.SUCCESS, "ok", artifacts=[path])
    for definition in defs:
        orch.register_runner(definition.stage_id, runner)
    return orch, calls


def test_orchestrator_blocks_late_scanner_after_final_review(tmp_path):
    orch, calls = _locked_orchestrator(tmp_path, include_late_scanner=True)
    orch.run()
    assert calls == ["ai_final_review"]
    assert "hard stop" in orch.state["stages"]["late_scanner"]["error"]


def test_orchestrator_allows_reporting_and_export_after_final_review(tmp_path):
    orch, calls = _locked_orchestrator(tmp_path, include_late_scanner=False)
    orch.run()
    assert calls == ["ai_final_review", "consolidated_reporting", "report_export_history"]


@pytest.mark.parametrize("model_verdict", ["confirmed", "low_confidence", "no_signal"])
def test_weak_finding_never_becomes_confirmed(model_verdict):
    row = _build_final_findings(None, [_finding(verdict="LIKELY")], {}, {
        "f1": {"finding_id": "f1", "verdict": model_verdict, "rationale": "model"}})[0]
    assert row["final_verdict"] != "confirmed"


# ============================================================================
# Merged from legacy tests/test_ai_live_dashboard.py
# ============================================================================
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
STAGES = [{"stage_id": s, "title": s, "artifacts": [], "inputs": []}
          for s in ("evidence_verification", "ai_agent_investigation", "ai_triage",
                    "remediation", "ai_final_review")]


@pytest.fixture
def _bus():
    BUS.reset()
    yield
    BUS.deactivate()
    BUS.reset()


class TtyBuf(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


def _start(mode="active"):
    BUS.configure(enabled={"ai_agent_investigation": 2, "ai_triage": 3, "remediation": 4,
                           "ai_final_review": 5}, assessment_mode=mode, model="m1", provider="p1")
    BUS.activate()


def _frame(columns=120, color=False):
    return [ANSI.sub("", ln) for ln in render_frame(
        BUS.snapshot(), frame=1, columns=columns, unicode_ok=True, color_ok=color)]


@pytest.mark.usefixtures("_bus")
def test_inactive_bus_ignores_everything_until_ai_stage_starts():
    assert BUS.qito_begin("ai_triage") == ""
    BUS.response("ai_triage", ok=True, input_tokens=5)
    BUS.progress("ai_triage", 50)
    snap = BUS.snapshot()
    assert snap["model"]["calls"] == 0 and snap["stages"][1]["percent"] == 0


@pytest.mark.usefixtures("_bus")
def test_percent_is_exactly_what_the_stage_reported():
    _start()
    BUS.stage_status("ai_triage", "RUNNING")
    for pct in (10, 11, 12, 37):
        BUS.progress("ai_triage", pct, "x")
        assert BUS.snapshot()["stages"][1]["percent"] == pct


@pytest.mark.usefixtures("_bus")
def test_probe_drives_investigation_percent_live():
    _start()
    counts = [0, 8]
    BUS.set_probe("ai_agent_investigation", lambda: (counts[0], counts[1]))
    BUS.stage_status("ai_agent_investigation", "RUNNING")
    assert BUS.snapshot()["stages"][0]["percent"] == 0
    counts[0] = 3
    s = BUS.snapshot()["stages"][0]
    assert s["percent"] == 37.5 and s["extra"] == "tasks 3/8"


@pytest.mark.usefixtures("_bus")
def test_request_lifecycle_tokens_and_connection():
    _start()
    BUS.stage_status("ai_triage", "RUNNING")
    sid = BUS.qito_begin("ai_triage")
    assert BUS.snapshot()["qito"]["busy"] == 1
    BUS.qito_end(sid, {"original_tokens": 1000, "input_tokens": 400})
    snap = BUS.snapshot()
    assert snap["model"]["in_flight"] == 1 and snap["qito"]["saved"] == 600
    BUS.response("ai_triage", ok=True, input_tokens=400, output_tokens=50, duration_ms=1200,
                 status_code=200, cost=0.002)
    m = BUS.snapshot()["model"]
    assert (m["in_flight"], m["tok_in"], m["tok_out"], m["last_ok"]) == (0, 400, 50, True)
    BUS.response("ai_triage", ok=False, error="Timeout")
    assert BUS.snapshot()["model"]["last_ok"] is False


@pytest.mark.usefixtures("_bus")
def test_untagged_reply_goes_to_running_stage_not_triage_during_final_review():
    _start()
    BUS.stage_status("ai_final_review", "RUNNING")
    sid = BUS.qito_begin("ai_triage")  # triage code path hard-codes this hint
    assert sid == "ai_final_review"


@pytest.mark.usefixtures("_bus")
def test_no_safe_mode_ui_is_rendered():
    _start("active")
    assert "SAFE" not in "\n".join(_frame()).upper()


@pytest.mark.usefixtures("_bus")
def test_provider_identity_follows_api_host_not_route_prefix():
    from security_analyzer.ui.ai_live import resolve_identity
    assert resolve_identity("openai", "openai/muse-spark-1.3", "api.meta.ai", "meta") == ("meta", "meta/muse-spark-1.3")
    assert resolve_identity("openai", "gpt-4o", "api.openai.com") == ("openai", "openai/gpt-4o")
    assert resolve_identity("openai", "muse-spark-1.3", "", "meta")[0] == "meta"


@pytest.mark.usefixtures("_bus")
def test_decimal_progress_is_exact():
    _start()
    BUS.stage_status("ai_triage", "RUNNING")
    BUS.progress("ai_triage", 0.3, "x")
    assert BUS.snapshot()["stages"][1]["percent"] == 0.3
    assert "  0.3%" in "\n".join(_frame())


@pytest.mark.usefixtures("_bus")
def test_wide_layout_has_two_stages_per_side_qito_center_and_model():
    _start()
    BUS.stage_status("ai_agent_investigation", "RUNNING")
    BUS.progress("ai_agent_investigation", 43)
    text = _frame()
    joined = "\n".join(text)
    for label in ("AI INVESTIGATION", "AI TRIAGE", "REMEDIATION", "FINAL AI REVIEW", "QITO", "AI MODEL"):
        assert label in joined
    top = next(ln for ln in text if "AI INVESTIGATION" in ln)
    assert top.index("AI INVESTIGATION") < top.index("QITO") < top.index("REMEDIATION")
    assert "43.0%" in joined
    assert max(len(ln) for ln in text) <= 120


@pytest.mark.usefixtures("_bus")
def test_compact_layout_fits_narrow_terminal():
    _start()
    assert max(len(ln) for ln in _frame(columns=80)) <= 80


@pytest.mark.usefixtures("_bus")
def test_disabled_stage_is_marked_off():
    BUS.configure(enabled={"ai_triage": 3}, assessment_mode="active")
    BUS.activate()
    assert "OFF" in "\n".join(_frame())


@pytest.mark.usefixtures("_bus")
def test_plain_progress_loads_dashboard_only_on_ai_stage_and_streams_live_percent():
    out = TtyBuf()
    pp = PlainProgress(out, target="https://t.example")
    pp.on_event({"type": "pipeline_start", "stages": STAGES, "assessment_mode": "active",
                 "ai": {"provider": "openrouter", "model": "m"}, "scan_dir": ""})
    pp.on_event({"type": "stage", "stage_id": "evidence_verification", "status": "RUNNING"})
    assert not BUS.active and "AI PIPELINE" not in out.getvalue()
    pp.on_event({"type": "stage", "stage_id": "ai_triage", "status": "RUNNING"})
    assert BUS.active and pp._ai.live
    pp.on_event({"type": "stage_progress", "stage_id": "ai_triage", "progress_percent": 12, "message": "go"})
    pp.close()
    assert "12.0%" in ANSI.sub("", out.getvalue())
    assert not BUS.active and not pp._ai.live


@pytest.mark.usefixtures("_bus")
def test_non_tty_prints_state_change_lines_only():
    out = io.StringIO()
    pp = PlainProgress(out, target="t")
    pp.on_event({"type": "pipeline_start", "stages": STAGES, "assessment_mode": "inactive", "scan_dir": ""})
    pp.on_event({"type": "stage", "stage_id": "ai_triage", "status": "RUNNING"})
    pp.on_event({"type": "stage_progress", "stage_id": "ai_triage", "progress_percent": 40, "message": ""})
    text = out.getvalue()
    assert "[AI]" in text and "40.0%" in text
    assert "\x1b[" not in text


@pytest.mark.usefixtures("_bus")
def test_gateway_hook_counts_real_qito_request():
    from security_analyzer import qito_client as qc
    _start()
    BUS.stage_status("ai_triage", "RUNNING")
    qc.optimize_prompt("hello " * 50, model="m", provider="p", stage="ai_triage")
    snap = BUS.snapshot()
    assert snap["qito"]["requests"] == 1 and snap["model"]["in_flight"] == 1


@pytest.mark.usefixtures("_bus")
def test_snapshot_line_is_plain_text():
    _start()
    assert snapshot_line(BUS.snapshot()).startswith("[AI]")


@pytest.mark.usefixtures("_bus")
def test_dashboard_is_inline_no_alt_screen_no_clear_and_logs_go_above():
    buf = TtyBuf()
    BUS.reset()
    BUS.configure(enabled={"ai_agent_investigation": 20}, assessment_mode="inactive")
    live = AiLive(buf, unicode_ok=True, color_ok=False, is_tty=True, columns=lambda: 100)
    BUS.activate()
    BUS.stage_status("ai_agent_investigation", "RUNNING", "")
    live._start()
    live.draw()
    assert live.defer("step 20 log line") is True
    live.finish()
    out = buf.getvalue()
    assert "\x1b[?1049" not in out and "\x1b[2J" not in out
    assert "step 20 log line" in out and "AI INVESTIGATION" in out
    assert out.count("\x1b[?25h") == 1  # cursor restored


@pytest.mark.usefixtures("_bus")
@pytest.mark.asyncio
async def test_model_layer_hook_counts_agent_engine_calls_without_sink(monkeypatch):
    from types import SimpleNamespace

    from security_analyzer.agent_engine.llm import request_log as rl


    BUS.reset()
    BUS.configure(enabled={"ai_agent_investigation": 20}, assessment_mode="inactive")
    BUS.activate()
    BUS.stage_status("ai_agent_investigation", "RUNNING", "")
    cls = rl.RequestLoggingModel
    mdl = cls.__new__(cls)
    mdl._model_name, mdl._provider, mdl._host = "meta/muse-spark-1.3", "openai", "api.meta.ai"
    mdl._abandoned_only = True

    async def fake(self, *a, **k):
        assert BUS.snapshot()["stages"][0]["in_flight"] == 1
        return SimpleNamespace(usage=SimpleNamespace(input_tokens=120, output_tokens=7))

    # Isolate the stub so the module-level model class is restored after this test.
    BUS._unhook_models()
    monkeypatch.setattr(cls, "get_response", fake)
    BUS._hook_models()
    try:
        await cls.get_response(mdl)
        snap = BUS.snapshot()
        st = snap["stages"][0]
        assert (st["calls"], st["in_flight"], st["tok_in"], st["tok_out"]) == (1, 0, 120, 7)
        assert snap["model"]["provider"] == "meta"
    finally:
        BUS._unhook_models()


@pytest.mark.usefixtures("_bus")
def test_resumed_scan_does_not_inherit_expired_runtime_deadline(tmp_path):
    import json
    import time

    from security_analyzer.agent_engine.runtime.controller import RuntimeController
    st = tmp_path / "rc.json"
    st.write_text(json.dumps({"scan_id": "s1", "scan_started_at": time.time() - 10 * 3600, "agents": {}}))
    rc = RuntimeController(state_path=st, scan_id="s1")
    assert time.time() - rc._scan_started_at < 60
