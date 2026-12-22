"""Security Analyzer step 29: assessment mode.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_assessment_mode_config.py
- tests/test_assessment_mode_core_discovery.py
- tests/test_assessment_mode_intelligence.py
- tests/test_assessment_mode_root_authority.py
- tests/test_assessment_mode_sections6_8.py
- tests/test_auth_browser_assessment_mode.py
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


from io import BytesIO  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import requests  # noqa: E402
import yaml  # noqa: E402
from security_analyzer.authentication.session_manager import SessionManager  # noqa: E402
from security_analyzer.exploitation.policy import ExploitationPolicy  # noqa: E402
from security_analyzer.governance.approval_manager import ApprovalManager  # noqa: E402
from security_analyzer.runtime.nuclei_policy import nuclei_tags_for_mode  # noqa: E402
from security_analyzer.runtime.tool_gateway import _load_configuration  # noqa: E402
from security_analyzer.runtime.tool_policy import ScannerToolDenied, ScannerToolPolicy  # noqa: E402
from security_analyzer.runtime.tool_schemas import default_tool_specs  # noqa: E402
from security_analyzer.tools.execution import ToolExecutor  # noqa: E402
from security_analyzer.utils.http_client import ScopedHttpClient  # noqa: E402

from security_analyzer.agent_runtime.contracts import (  # noqa: E402
    AgentContext,
    AgentRole,
    ToolInvocation,
    ToolResultStatus,
    ToolRisk,
)
from security_analyzer.authentication.storage_state_store import StorageStateStore  # noqa: E402
from security_analyzer.browser.application_crawler import _browser_settings  # noqa: E402
from security_analyzer.browser.browser_manager import ScopedBrowserManager  # noqa: E402
from security_analyzer.browser.interaction_engine import InteractionEngine  # noqa: E402
from security_analyzer.browser.route_discovery import RouteDiscovery  # noqa: E402
from security_analyzer.browser.session_manager import BrowserSessionManager  # noqa: E402
from security_analyzer.core.assessment_mode import get_assessment_mode, safe_mode_enabled  # noqa: E402
from security_analyzer.core.config_validation import load_assessment_mode, validate_settings  # noqa: E402
from security_analyzer.core.exceptions import ConfigurationError  # noqa: E402
from security_analyzer.integrations.proxy.http_models import HTTPRequest  # noqa: E402
from security_analyzer.integrations.proxy.replay_engine import ReplayEngine  # noqa: E402
from security_analyzer.integrations.proxy.request_mutator import RequestMutator  # noqa: E402
from security_analyzer.intelligence.threat_model_stage import run_threat_model_planning  # noqa: E402
from security_analyzer.tools.models import ToolDefinition  # noqa: E402
from security_analyzer.utils.request_safety import (  # noqa: E402
    GRAPHQL_BOUNDED_INTROSPECTION_QUERY,
    GRAPHQL_TYPENAME_QUERY,
    is_readonly_graphql_introspection,
)
from security_analyzer.verification.poc_replayer import DeterministicPocReplayer  # noqa: E402
from security_analyzer.vulnerability_engine.base import AssessmentRequest, CandidateStatus  # noqa: E402
from security_analyzer.vulnerability_engine.dispatcher import VulnerabilityDispatcher  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_assessment_mode_config.py
# ============================================================================
def test_active_mode_preserves_safe_assessment_behavior() -> None:
    config = validate_settings({"assessment": {"mode": "active"}})

    assert config["safe_mode"] is True
    assert config["browser"]["allow_state_changing_requests"] is False
    assert config["proxy_intelligence"]["allow_state_changing_replay"] is False


def test_inactive_mode_enables_configured_active_assessment_controls() -> None:
    config = validate_settings({"assessment": {"mode": "inactive"}})

    assert config["safe_mode"] is False
    assert config["browser"]["allow_state_changing_requests"] is True
    assert config["proxy_intelligence"]["allow_state_changing_replay"] is True


@pytest.mark.parametrize("mode", ["", "enabled", "disabled", "unrestricted", None, True, 1, [], {}])
def test_invalid_assessment_mode_is_rejected(mode: object) -> None:
    with pytest.raises(ConfigurationError, match="assessment.mode"):
        validate_settings({"assessment": {"mode": mode}})


def test_stage_seven_read_only_contract_is_not_overridden_by_mode() -> None:
    with pytest.raises(ConfigurationError, match="Step 7 is read-only"):
        validate_settings({
            "assessment": {"mode": "inactive"},
            "deep_checks": {"allow_state_changing_probes": True},
        })


# ============================================================================
# Merged from legacy tests/test_assessment_mode_core_discovery.py
# ============================================================================
class FakeScope:
    def evaluate_url(self, url, headers=None, check_dns=True):
        return SimpleNamespace(
            allowed=True, normalized_url=url, reason="", resolved_ips=(),
        )

    def enforce_url(self, url, check_dns=True):
        return self.evaluate_url(url, check_dns=check_dns).normalized_url


def _spec(name: str):
    return next(item for item in default_tool_specs() if item.name == name)


def test_assessment_mode_is_single_validated_source():
    assert get_assessment_mode({}) == "active"
    assert safe_mode_enabled({"assessment": {"mode": "active"}}) is True
    assert safe_mode_enabled({"assessment": {"mode": "inactive"}}) is False
    for value in ("enabled", "disabled", "", None, True, 1, [], {}):
        with pytest.raises(ConfigurationError):
            get_assessment_mode({"assessment": {"mode": value}})


def test_scanner_gateway_loads_assessment_mode_and_context_override(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "settings.yaml").write_text(
        yaml.safe_dump({"assessment": {"mode": "inactive"}}),
        encoding="utf-8",
    )
    assert _load_configuration(tmp_path)["assessment_mode"] == "inactive"
    assert _load_configuration(
        tmp_path, settings={"assessment": {"mode": "active"}}
    )["assessment_mode"] == "active"


def test_active_mode_blocks_state_changing_scanner_before_scope_or_execution(tmp_path):
    policy = ScannerToolPolicy(
        project_root=tmp_path,
        configuration={"assessment_mode": "active", "require_egress_proxy": False},
    )
    with pytest.raises(ScannerToolDenied, match="assessment.mode=active"):
        policy.validate(
            _spec("hydra"), target="https://example.test/",
            options={}, role=AgentRole.AUTHENTICATION,
            scope_engine=FakeScope(), proxy_url="http://127.0.0.1:3128",
        )


def test_inactive_mode_allows_state_changing_scanner_to_reach_approval_layer(tmp_path):
    policy = ScannerToolPolicy(
        project_root=tmp_path,
        configuration={"assessment_mode": "inactive", "require_egress_proxy": False},
    )
    target, options, _ = policy.validate(
        _spec("john"), target="https://example.test/",
        options={}, role=AgentRole.VERIFICATION,
        scope_engine=FakeScope(), proxy_url="http://127.0.0.1:3128",
    )
    assert target == "https://example.test/"
    assert options == {}


def _http_client(mode: str):
    session = requests.Session()
    response = requests.Response()
    response.status_code = 200
    response.raw = BytesIO(b"ok")
    session.send = lambda *args, **kwargs: response
    return ScopedHttpClient(
        FakeScope(), session=session, assessment_mode=mode,
    )


def test_http_transport_active_mode_blocks_non_read_methods_before_send():
    client = _http_client("active")
    with pytest.raises(PermissionError, match="assessment.mode=active"):
        client.post("https://example.test/api/item")


def test_http_transport_active_mode_blocks_destructive_get_before_send():
    client = _http_client("active")
    with pytest.raises(PermissionError, match="assessment.mode=active"):
        client.get("https://example.test/account/logout")


def test_http_transport_inactive_mode_executes_only_explicitly_authorized_write():
    client = _http_client("inactive")
    response = client.post(
        "https://example.test/api/item",
        json_body={"name": "test"},
        allow_state_changing=True,
    )
    assert response.status_code == 200
    assert response.content == b"ok"


def test_http_transport_active_mode_cannot_be_overridden_by_call_flag():
    client = _http_client("active")
    with pytest.raises(PermissionError, match="assessment.mode=active"):
        client.post(
            "https://example.test/api/item",
            json_body={"name": "test"},
            allow_state_changing=True,
        )


class _Registry:
    def __init__(self, definition):
        self.definition = definition

    def get(self, _name):
        return self.definition


class _PermissionPolicy:
    def __init__(self, approval_required):
        self.approval_required = approval_required
        self.called = False

    def authorize(self, *args, **kwargs):
        self.called = True
        return self.approval_required


async def _never_run(_ctx, _args):
    raise AssertionError("a state-changing test tool must not run in this unit test")


def _state_changing_invocation():
    return ToolInvocation(
        invocation_id="mode-check-1",
        scan_id="scan-mode-1",
        task_id="task-mode-1",
        tool_name="state_change_test",
        target="https://example.test/",
        risk=ToolRisk.STATE_CHANGING,
        arguments={},
    )


@pytest.mark.asyncio
async def test_generic_tool_executor_blocks_state_changing_risk_in_active_mode():
    definition = ToolDefinition(
        name="state_change_test", description="test", risk=ToolRisk.STATE_CHANGING,
        handler=_never_run, allowed_roles=(AgentRole.RECON,), capability="test",
        requires_scope=False,
    )
    permissions = _PermissionPolicy(approval_required=True)
    executor = ToolExecutor(
        _Registry(definition), permission_policy=permissions,
        configuration={"assessment": {"mode": "active"}},
    )
    result = await executor.execute(
        _state_changing_invocation(), agent_id="agent",
        role=AgentRole.RECON, task_capabilities=("test",),
        scan_context=AgentContext(
            scan_id="scan-mode-1", target="https://example.test/",
            scope_fingerprint="scope-fingerprint",
        ),
        workspace=None, scope_engine=None,
    )
    assert result.status is ToolResultStatus.DENIED
    assert permissions.called is False


@pytest.mark.asyncio
async def test_generic_tool_executor_inactive_mode_still_requires_human_approval():
    definition = ToolDefinition(
        name="state_change_test", description="test", risk=ToolRisk.STATE_CHANGING,
        handler=_never_run, allowed_roles=(AgentRole.RECON,), capability="test",
        requires_scope=False,
    )
    permissions = _PermissionPolicy(approval_required=True)
    executor = ToolExecutor(
        _Registry(definition), permission_policy=permissions,
        configuration={"assessment": {"mode": "inactive"}},
    )
    result = await executor.execute(
        _state_changing_invocation(), agent_id="agent",
        role=AgentRole.RECON, task_capabilities=("test",),
        scan_context=AgentContext(
            scan_id="scan-mode-1", target="https://example.test/",
            scope_fingerprint="scope-fingerprint",
        ),
        workspace=None, scope_engine=None,
    )
    assert result.status is ToolResultStatus.DENIED
    assert permissions.called is True
    assert result.error_code == "ToolPermissionError"


def test_inactive_mode_does_not_automatically_follow_state_changing_redirect():
    client = _http_client("inactive")
    response = requests.Response()
    response.status_code = 302
    response.headers["Location"] = "https://example.test/account/logout"
    response.raw = BytesIO(b"")
    calls = []
    client.session.send = lambda *args, **kwargs: (calls.append(args[0]) or response)
    result = client.post(
        "https://example.test/api/item",
        json_body={"name": "test"},
        allow_state_changing=True,
    )
    assert result.status_code == 302
    assert len(calls) == 1


def test_active_mode_allows_only_explicit_non_destructive_authentication_post():
    client = _http_client("active")
    response = client.post(
        "https://example.test/api/login",
        json_body={"username": "tester"},
        allow_authentication_request=True,
    )
    assert response.status_code == 200


def test_active_mode_authentication_exemption_rejects_logout_path():
    client = _http_client("active")
    with pytest.raises(PermissionError, match="authentication exemption"):
        client.post(
            "https://example.test/api/logout",
            json_body={},
            allow_authentication_request=True,
        )


class _ReplayWorkspace:
    scan_id = "scan-replay-mode"

    def write_json_atomic(self, _path, _payload):
        raise AssertionError("active mode must refuse before evidence persistence")


class _ReplayInventory:
    def all_endpoints(self):
        return []


class _ReplayScope:
    def enforce_url(self, url, check_dns=True):
        return url

    def evaluate_url(self, url, headers=None, check_dns=True):
        return SimpleNamespace(
            allowed=True, normalized_url=url, reason="", resolved_ips=(),
        )


def test_poc_replayer_cannot_bypass_active_mode_with_operator_flag():
    replayer = DeterministicPocReplayer(
        workspace=_ReplayWorkspace(),
        scope_engine=_ReplayScope(),
        coverage=None,
        inventory=_ReplayInventory(),
        auth_manager=None,
        assessment_mode="active",
    )
    result = replayer.replay_poc_sequence(
        [{"method": "POST", "url": "https://example.test/api/update", "body": "x"}],
        candidate_id="candidate-1",
        stage_id="verification",
        allow_state_changing=True,
    )
    assert result["verification_status"] == "refused"
    assert "assessment/action policy" in result["reason"]


# ============================================================================
# Merged from legacy tests/test_assessment_mode_intelligence.py
# ============================================================================
class _Scope:
    def evaluate_url(self, url, headers=None, check_dns=True):
        return SimpleNamespace(
            allowed=True, normalized_url=url, reason="", resolved_ips=(),
        )


def _client(mode: str):
    session = requests.Session()
    response = requests.Response()
    response.status_code = 200
    response.raw = BytesIO(b"ok")
    calls = []
    session.send = lambda prepared, **kwargs: (calls.append(prepared) or response)
    return ScopedHttpClient(_Scope(), session=session, assessment_mode=mode), calls


def test_fixed_graphql_introspection_payloads_are_exactly_allowlisted():
    assert is_readonly_graphql_introspection(
        "https://example.test/graphql", "POST", GRAPHQL_TYPENAME_QUERY,
    )
    assert is_readonly_graphql_introspection(
        "https://example.test/api/graphql", "POST", GRAPHQL_BOUNDED_INTROSPECTION_QUERY,
    )
    assert not is_readonly_graphql_introspection(
        "https://example.test/graphql", "POST", {"query": "mutation { deleteUser(id: 1) }"},
    )
    assert not is_readonly_graphql_introspection(
        "https://example.test/api/update", "POST", GRAPHQL_TYPENAME_QUERY,
    )
    assert not is_readonly_graphql_introspection(
        "https://example.test/graphql", "GET", GRAPHQL_TYPENAME_QUERY,
    )


@pytest.mark.parametrize("payload", [GRAPHQL_TYPENAME_QUERY, GRAPHQL_BOUNDED_INTROSPECTION_QUERY])
def test_active_mode_allows_only_fixed_readonly_graphql_introspection_post(payload):
    client, calls = _client("active")
    response = client.post(
        "https://example.test/graphql",
        json_body=payload,
        allow_readonly_graphql_introspection=True,
    )
    assert response.status_code == 200
    assert len(calls) == 1


def test_active_mode_does_not_allow_modified_graphql_post_payload():
    client, calls = _client("active")
    with pytest.raises(PermissionError, match="fixed GraphQL introspection"):
        client.post(
            "https://example.test/graphql",
            json_body={"query": "query { __schema { mutationType { name } } }"},
            allow_readonly_graphql_introspection=True,
        )
    assert calls == []


def test_nuclei_tags_follow_assessment_mode():
    configured = {"tags": "exposure,misconfig,takeover,cve"}
    assert nuclei_tags_for_mode(configured, "active") == (
        "cve", "exposure", "misconfig", "takeover",
    )
    assert nuclei_tags_for_mode(configured, "inactive") == (
        "cve", "exposure", "misconfig", "takeover",
    )
    assert nuclei_tags_for_mode({}, "active") == ()
    assert nuclei_tags_for_mode({}, "inactive") == ()


def test_nuclei_tag_policy_rejects_invalid_mode_and_tags():
    with pytest.raises(ValueError, match="assessment_mode"):
        nuclei_tags_for_mode({"tags": "exposure"}, "unrestricted")
    with pytest.raises(ValueError, match="invalid tag"):
        nuclei_tags_for_mode({"tags": "exposure;bad tag"}, "inactive")


def test_threat_model_records_assessment_mode_separately_from_scan_profile(tmp_path):
    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test")
    workspace.write_json_atomic(
        "inventory/unified_endpoints.json",
        {"endpoints": [{"canonical_url": "https://example.test/api/items/1", "method": "GET"}]},
    )
    ctx = SimpleNamespace(
        workspace=workspace,
        target="https://example.test",
        config={"scan_mode": "quick", "assessment": {"mode": "inactive"}},
        scope_engine=_Scope(),
    )
    result = run_threat_model_planning(
        ctx, SimpleNamespace(stage_id="threat_model_planning"),
    )
    artifact = workspace.read_json("analysis/threat_model.json")
    assert result.status.value in {"SUCCESS", "PARTIAL"}
    assert artifact["mode"] == "quick"
    assert artifact["assessment_mode"] == "inactive"



def test_nuclei_stage_applies_mode_specific_tags_to_direct_subprocess(tmp_path, monkeypatch):
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.scanners.nuclei_runner import run_nuclei_assessment

    class _Governor:
        def __init__(self):
            self.command = None

        def run_process(self, command, **kwargs):
            self.command = list(command)
            return SimpleNamespace(
                returncode=0, timed_out=False, inactivity_timed_out=False,
                cancelled=False, output_truncated=False, callback_error="",
                stderr="", stdout="",
            )

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    coverage = CoverageTracker(workspace)
    scope = SimpleNamespace(
        policy=SimpleNamespace(excluded_paths=[]),
        evaluate_url=lambda url, **kwargs: SimpleNamespace(
            allowed=True, normalized_url=url, reason="", resolved_ips=("93.184.216.34",),
        ),
    )
    governor = _Governor()
    ctx = SimpleNamespace(
        target="https://example.test/",
        workspace=workspace,
        coverage=coverage,
        scope_engine=scope,
        resource_governor=governor,
        config={
            "assessment": {"mode": "active"},
            "nuclei": {
                "enabled": True, "tags": "exposure,misconfig,cve,takeover",
                "max_targets": 1, "rate_limit": 1, "concurrency": 1,
                "bulk_size": 1, "severities": "low,medium,high",
                "automatic_scan": False,
            },
            "limits": {
                "max_urls_per_stage": 1, "requests_per_host_per_sec": 1,
                "max_scan_duration_sec": 60,
            },
            "timeouts": {"nuclei_sec": 30, "http_connect_sec": 2, "http_read_sec": 2},
            "scope": {"check_dns": True},
        },
        progress_callback=None,
    )
    monkeypatch.setattr("security_analyzer.scanners.nuclei_runner.scanner_binary", lambda _name: "/usr/bin/nuclei")
    monkeypatch.setattr("security_analyzer.scanners.nuclei_runner.resolve_nuclei_templates", lambda *_a, **_k: None)
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")

    result = run_nuclei_assessment(ctx, SimpleNamespace(stage_id="nuclei_assessment"))
    assert result.status.value == "SUCCESS"
    assert governor.command is not None
    tag_index = governor.command.index("-tags")
    assert governor.command[tag_index + 1] == "cve,exposure,misconfig,takeover"
    artifact = workspace.read_json("analysis/nuclei_findings.json")
    assert artifact["assessment_mode"] == "active"
    assert artifact["effective_tags"] == ["cve", "exposure", "misconfig", "takeover"]


# ============================================================================
# Merged from legacy tests/test_assessment_mode_root_authority.py
# ============================================================================
def test_only_project_root_settings_file_controls_assessment_mode(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    # The installed packaged defaults must not supply or override the mode.
    assert load_assessment_mode() == "active"

    project_settings = tmp_path / "config" / "settings.yaml"
    project_settings.parent.mkdir()
    project_settings.write_text("assessment:\n  mode: inactive\n", encoding="utf-8")
    assert load_assessment_mode() == "inactive"

    project_settings.write_text("assessment:\n  mode: active\n", encoding="utf-8")
    assert load_assessment_mode() == "active"


def test_assessment_mode_lives_in_the_single_project_config():
    root = Path(__file__).resolve().parents[1]
    assert not (root / "src" / "security_analyzer" / "data" / "config").exists()
    data = yaml.safe_load((root / "config" / "settings.yaml").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    assert data["assessment"]["mode"] in {"active", "inactive"}


def test_explicit_missing_project_settings_does_not_fall_back_to_packaged(tmp_path):
    missing = tmp_path / "project" / "config" / "settings.yaml"
    with pytest.raises(ConfigurationError, match="Project settings file does not exist"):
        load_assessment_mode(missing)


def test_invalid_project_mode_fails_closed(tmp_path):
    settings = tmp_path / "config" / "settings.yaml"
    settings.parent.mkdir()
    settings.write_text("assessment:\n  mode: unrestricted\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="assessment.mode"):
        load_assessment_mode(settings)


class _PlannerWorkspace:
    def __init__(self):
        self.scan_id = "mode-test"
        self.data = {}

    def read_json(self, relative):
        if relative not in self.data:
            raise FileNotFoundError(relative)
        return self.data[relative]

    def write_json_atomic(self, relative, value):
        self.data[relative] = value


def test_adaptive_planner_permissions_follow_the_central_mode():
    from security_analyzer.intelligence.adaptive_planner import AdaptiveInvestigationPlanner

    endpoint = {
        "endpoint_id": "ep_mode",
        "url": "https://authorized.example/api/webhook",
        "canonical_url": "https://authorized.example/api/webhook",
        "method": "GET",
        "scheme": "https",
        "hostname": "authorized.example",
        "port": 443,
        "path": "/api/webhook",
        "query_param_names": ["callback"],
        "scope_status": "in_scope",
        "discovered": True,
        "excluded": False,
        "authenticated": False,
        "auth_contexts": ["anonymous"],
        "discovery_sources": ["agent_investigation"],
        "reachable": True,
    }
    active = AdaptiveInvestigationPlanner(_PlannerWorkspace(), assessment_mode="active")
    active_task = active.observe(
        endpoint=endpoint,
        observation="Webhook callback URL is fetched by the server.",
        evidence_id="evu_" + "a" * 24,
        agent_id="agent001",
    )["tasks"][0]
    assert active_task["assessment_mode"] == "active"
    assert active_task["required_permissions"] == ["in_scope", "read_only"]

    inactive = AdaptiveInvestigationPlanner(_PlannerWorkspace(), assessment_mode="inactive")
    inactive_task = inactive.observe(
        endpoint=endpoint,
        observation="Webhook callback URL is fetched by the server.",
        evidence_id="evu_" + "b" * 24,
        agent_id="agent001",
    )["tasks"][0]
    assert inactive_task["assessment_mode"] == "inactive"
    assert inactive_task["required_permissions"] == [
        "in_scope", "read_only", "state_changing"
    ]
    assert inactive_task["approval_required_for_active_testing"] is True


# ============================================================================
# Merged from legacy tests/test_assessment_mode_sections6_8.py
# ============================================================================
class _ScopePolicy:
    def fingerprint(self):
        return "scope-v1"


class _Scope__assessment_mode_sections6_:
    policy = _ScopePolicy()

    def enforce_url(self, url, check_dns=True):
        if "authorized.example" not in url:
            raise PermissionError("out of scope")
        return url


class _Transport:
    def __init__(self):
        self.calls = []

    def send(self, **kwargs):
        self.calls.append(kwargs)
        return {"status_code": 200, "headers": {}, "body": b"ok"}


def _state_task():
    return {
        "category": "sql_injection",
        "method": "POST",
        "risk": "low",
        "identity_id": "anonymous",
        "target_url": "https://authorized.example/api/search",
    }


def test_exploitation_mode_blocks_active_and_requires_approval_when_inactive():
    scope = _Scope__assessment_mode_sections6_()
    assert not ExploitationPolicy(
        scope, assessment_mode="active", approved_state_change=True,
    ).evaluate(_state_task())[0]
    assert not ExploitationPolicy(
        scope, assessment_mode="inactive",
    ).evaluate(_state_task())[0]
    assert ExploitationPolicy(
        scope, assessment_mode="inactive", approved_state_change=True,
    ).evaluate(_state_task())[0]


def test_proxy_replay_mode_cannot_be_overridden_by_approval_in_active_mode():
    request = HTTPRequest("POST", "https://authorized.example/api/item", body=b"x")
    transport = _Transport()
    active = ReplayEngine(transport=transport, assessment_mode="active")
    with pytest.raises(PermissionError, match="assessment.mode=active"):
        active.replay(
            request, scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1",
            approved_state_change=True,
        )
    assert transport.calls == []


def test_proxy_replay_inactive_still_requires_exact_approval():
    request = HTTPRequest("POST", "https://authorized.example/api/item", body=b"x")
    transport = _Transport()
    inactive = ReplayEngine(transport=transport, assessment_mode="inactive")
    with pytest.raises(PermissionError, match="human approval"):
        inactive.replay(request, scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1")
    result = inactive.replay(
        request, scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1",
        approved_state_change=True,
    )
    assert result["status"] == "succeeded"
    assert len(transport.calls) == 1


def test_request_mutator_uses_mode_for_state_changing_preview():
    request = HTTPRequest("GET", "https://authorized.example/api/item")
    with pytest.raises(PermissionError, match="assessment.mode=active"):
        RequestMutator(assessment_mode="active").preview(request, {"method": "POST"})
    preview = RequestMutator(assessment_mode="inactive").preview(
        request, {"method": "POST", "json_body": {"name": "test"}},
    )
    assert preview.method == "POST"


def test_race_condition_methodology_is_blocked_only_in_active_mode():
    request = AssessmentRequest("race_conditions", "https://authorized.example/checkout")
    active = VulnerabilityDispatcher(assessment_mode="active").plan(request)
    inactive = VulnerabilityDispatcher(assessment_mode="inactive").plan(request)
    assert active.status is CandidateStatus.BLOCKED
    assert inactive.status is CandidateStatus.BLOCKED  # no dedicated explicit approval/tool workflow


def test_approval_binding_is_mode_specific():
    invocation = SimpleNamespace(
        scan_id="scan-1", task_id="task-1", invocation_id="invoke-1",
        tool_name="proxy.replay_request", risk=ToolRisk.CONTROLLED_TEST,
        target="https://authorized.example/", arguments={"request_id": "r1"},
    )
    active = ApprovalManager.binding(
        invocation=invocation, agent_id="api-agent", role="api_security",
        target_fingerprint="target-v1", assessment_mode="active",
    )
    inactive = ApprovalManager.binding(
        invocation=invocation, agent_id="api-agent", role="api_security",
        target_fingerprint="target-v1", assessment_mode="inactive",
    )
    assert active["assessment_mode"] == "active"
    assert inactive["assessment_mode"] == "inactive"
    assert active["target_fingerprint"] == inactive["target_fingerprint"] == "target-v1"
    assert active != inactive


@pytest.mark.asyncio
async def test_proxy_service_blocks_mutating_replay_in_active_and_requires_approval_inactive():
    from security_analyzer.integrations.proxy.service import ProxyService

    raw = b"POST /api/item HTTP/1.1\r\nHost: authorized.example\r\nContent-Length: 1\r\n\r\nx"

    class Client:
        async def get_request(self, _request_id):
            return SimpleNamespace(
                request=SimpleNamespace(raw=raw, url="https://authorized.example/api/item", port=443)
            )

    class Workspace:
        def append_jsonl(self, *_args, **_kwargs):
            pass

    transport = _Transport()
    active = ProxyService(Client(), Workspace(), replay_transport=transport, assessment_mode="active")
    with pytest.raises(PermissionError, match="assessment.mode=active"):
        await active.replay_request(
            "request-1", scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1",
        )
    inactive = ProxyService(Client(), Workspace(), replay_transport=transport, assessment_mode="inactive")
    with pytest.raises(PermissionError, match="human approval"):
        await inactive.replay_request(
            "request-1", scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1",
        )
    result = await inactive.replay_request(
        "request-1", scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1",
        approved_state_change=True,
    )
    assert result["status"] == "succeeded"
    assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_mcp_manager_treats_opaque_calls_as_unsafe_in_active_mode():
    from security_analyzer.integrations.mcp.config import McpConnectionConfig
    from security_analyzer.integrations.mcp.manager import McpManager, McpPolicyError

    config = McpConnectionConfig(
        name="test", url="https://authorized.example/mcp",
        target="https://authorized.example", allowed_tools=("read_data",),
    )
    active = McpManager((config,), assessment_mode="active")
    with pytest.raises(McpPolicyError, match="assessment.mode=active"):
        await active.call_tool(
            "test", "read_data", {}, scan_target=config.target,
            scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1", approved=True,
        )

    inactive = McpManager((config,), assessment_mode="inactive")
    with pytest.raises(McpPolicyError, match="requires exact human approval"):
        await inactive.call_tool(
            "test", "read_data", {}, scan_target=config.target,
            scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1",
        )


@pytest.mark.asyncio
async def test_mcp_inactive_mode_executes_only_after_approval():
    from security_analyzer.integrations.mcp.config import McpConnectionConfig
    from security_analyzer.integrations.mcp.manager import McpManager

    config = McpConnectionConfig(
        name="test", url="https://authorized.example/mcp",
        target="https://authorized.example", allowed_tools=("read_data",),
    )

    class Session:
        async def initialize(self):
            pass

        async def list_tools(self):
            return SimpleNamespace(tools=[
                SimpleNamespace(name="read_data", inputSchema={"type": "object"})
            ])

        async def call_tool(self, _name, _arguments):
            return {"content": [{"type": "text", "text": "ok"}]}

    class SessionContext:
        async def __aenter__(self):
            return Session()

        async def __aexit__(self, *_args):
            return False

    async def session_factory(_config):
        return SessionContext()

    manager = McpManager(
        (config,), session_factory=session_factory, assessment_mode="inactive",
    )
    result = await manager.call_tool(
        "test", "read_data", {}, scan_target=config.target,
        scope_engine=_Scope__assessment_mode_sections6_(), scope_fingerprint="scope-v1", approved=True,
    )
    assert result["content"][0]["text"] == "ok"


def test_metasploit_check_is_not_blocked_by_legacy_assessment_mode(monkeypatch, tmp_path):
    from security_analyzer.integrations.exploitation import metasploit_adapter as adapter

    events = []

    class Workspace:
        scan_id = "scan-1"
        scan_dir = str(tmp_path)

    class Bus:
        def __init__(self, _workspace):
            pass

        def publish_stage_tool(self, *_args, **_kwargs):
            events.append("published")

    monkeypatch.setattr(adapter, "ArtifactBus", Bus)
    monkeypatch.setattr(adapter, "resolve_binary", lambda _name: (None, "not installed"))
    result = adapter.run_metasploit_module(
        "exploit/linux/http/test_check", "authorized.example",
        config={
            "metasploit_enabled": True,
            "metasploit_approved_modules": ["exploit/linux/http/test_check"],
            "metasploit_approved_targets": ["authorized.example"],
            "scanner_tools": {"require_egress_proxy": False, "allow_direct_network_tools": True},
        },
        workspace=Workspace(), scope_engine=_Scope__assessment_mode_sections6_(), assessment_mode="active",
        module_info={
            "inspection_succeeded": True, "check_supported": True,
            "supports_proxy": False, "supported_options": ["RHOSTS", "RPORT"],
            "required_options": [],
        },
    )
    assert result["status"] == "PARTIAL"
    assert result["reason_code"] == "TOOL_NOT_INSTALLED"
    assert result["result"]["classification"] == "UNSUPPORTED"
    assert events == ["published"]


# ============================================================================
# Merged from legacy tests/test_auth_browser_assessment_mode.py
# ============================================================================
def test_browser_settings_derive_all_state_change_guards_from_assessment_mode(tmp_path: Path):
    ctx = SimpleNamespace(
        config={"assessment": {"mode": "inactive"}, "browser": {"allow_state_changing_requests": False}},
        workspace=SimpleNamespace(project_root=tmp_path),
    )
    settings = _browser_settings(ctx)
    assert settings["assessment_mode"] == "inactive"
    assert settings["allow_state_changing_requests"] is True
    assert settings["allow_websocket"] is True
    assert settings["block_destructive_get"] is False


def test_browser_session_manager_ignores_stale_feature_flags_and_uses_mode(tmp_path: Path):
    workspace = SimpleNamespace(project_root=tmp_path)
    inactive = BrowserSessionManager(
        scope_engine=object(), workspace=workspace, target="https://app.example/",
        agent_id="agent-inactive",
        browser_config={
            "assessment_mode": "inactive",
            "allow_state_changing_requests": False,
            "allow_websocket": False,
            "block_destructive_get": True,
        },
    )
    assert inactive.safe_mode is False
    assert inactive.config["allow_state_changing_requests"] is True
    assert inactive.config["allow_websocket"] is True
    assert inactive.config["block_destructive_get"] is False
    inactive.close()

    active = BrowserSessionManager(
        scope_engine=object(), workspace=workspace, target="https://app.example/",
        agent_id="agent-active", browser_config={"assessment_mode": "active"},
    )
    assert active.safe_mode is True
    assert active.config["allow_state_changing_requests"] is False
    assert active.config["allow_websocket"] is False
    assert active.config["block_destructive_get"] is True
    active.close()


def test_scoped_browser_manager_defaults_to_safe_mode_guards():
    manager = ScopedBrowserManager(scope_engine=object())
    assert manager.allow_state_changing_requests is False
    assert manager.block_destructive_get is True
    assert manager.allow_websocket is None


def test_route_discovery_changes_only_state_change_filter_by_mode():
    class Page:
        def evaluate(self, _script):
            return {
                "links": [
                    {"href": "/logout", "text": "Logout"},
                    {"href": "/dashboard", "text": "Dashboard"},
                ],
                "forms": [{"action": "/api/update", "method": "POST", "inputs": ["name"]}],
                "inlineScripts": '"/api/logout"',
            }

    active = RouteDiscovery(safe_mode=True).extract_from_page(Page(), "https://app.example/")
    inactive = RouteDiscovery(safe_mode=False).extract_from_page(Page(), "https://app.example/")
    assert not any(url.endswith("/logout") for url in active["links"])
    assert any(url.endswith("/logout") for url in inactive["links"])
    assert active["forms"][0].is_potentially_mutating is True
    assert inactive["forms"][0].is_potentially_mutating is True


def test_interaction_engine_blocks_submit_in_active_mode_and_allows_inactive():
    class Locator:
        def __init__(self):
            self.submitted = False
        def evaluate(self, script):
            if "tagName" in script:
                return "form"
            self.submitted = True
            return None
    class Page:
        def __init__(self):
            self.item = Locator()
        def locator(self, _selector):
            return SimpleNamespace(first=self.item)

    page = Page()
    with pytest.raises(PermissionError, match="assessment.mode is active"):
        InteractionEngine().execute(page, "submit", "#login", safe_mode=True)
    result = InteractionEngine().execute(page, "submit", "#login", safe_mode=False)
    assert result["submitted"] is True
    assert page.item.submitted is True


def test_interaction_engine_allows_non_disclosure_button_only_in_inactive_mode():
    class Locator:
        def __init__(self):
            self.clicked = False
        def evaluate(self, _script):
            return "button"
        def get_attribute(self, key, **_kwargs):
            return {"type": "button"}.get(key)
        def inner_text(self, **_kwargs):
            return "Save changes"
        def click(self, **_kwargs):
            self.clicked = True
    class Page:
        def __init__(self):
            self.item = Locator()
        def locator(self, _selector):
            return SimpleNamespace(first=self.item)

    page = Page()
    with pytest.raises(PermissionError, match="assessment.mode is active"):
        InteractionEngine().execute(page, "click", "#save", safe_mode=True)
    result = InteractionEngine().execute(page, "click", "#save", safe_mode=False)
    assert result["status"] == "ok"
    assert page.item.clicked is True


def test_authentication_logout_invalidation_is_blocked_in_active_mode(tmp_path: Path):
    store = StorageStateStore(project_root=tmp_path, scan_id="safe-mode-test")
    manager = SessionManager(
        scope_engine=object(), store=store, assessment_mode="active",
    )
    result = manager.verify_logout_invalidation(None, None)
    assert result["tested"] is False
    assert result["skipped"] is True
    assert "safe_mode_active" in result["reason"]


def test_authentication_logout_invalidation_policy_can_run_in_inactive_mode(tmp_path: Path):
    store = StorageStateStore(project_root=tmp_path, scan_id="inactive-mode-test")
    manager = SessionManager(
        scope_engine=object(), store=store, assessment_mode="inactive",
    )
    # The policy gate is passed; missing profile data is then reported normally.
    result = manager.verify_logout_invalidation(
        SimpleNamespace(logout_url="", whoami_url=""),
        SimpleNamespace(authenticated=False),
    )
    assert result["tested"] is False
    assert result["reason"] == "logout_url or whoami_url not configured"


def test_invalid_authentication_mode_fails_closed(tmp_path: Path):
    store = StorageStateStore(project_root=tmp_path, scan_id="invalid-mode-test")
    with pytest.raises(Exception, match="assessment.mode"):
        SessionManager(scope_engine=object(), store=store, assessment_mode="unrestricted")


def test_active_browser_blocks_destructive_get_fetch_not_only_navigation():
    class Scope:
        def evaluate_url(self, url, check_dns=True):
            return SimpleNamespace(allowed=True, reason="", normalized_url=url)
    class Request:
        url = "https://app.example/api/logout"
        method = "GET"
        resource_type = "fetch"
        headers = {}
        def is_navigation_request(self):
            return False
    class Route:
        request = Request()
        def __init__(self):
            self.aborted = False
        def abort(self, *_args, **_kwargs):
            self.aborted = True
        def continue_(self, **_kwargs):
            raise AssertionError("destructive GET must not be continued")

    manager = ScopedBrowserManager(Scope(), block_destructive_get=True)
    route = Route()
    manager._intercept_route(route)
    assert route.aborted is True
    assert manager.blocked_requests[0]["reason"] == "destructive_get_blocked"
