"""Security Analyzer step 27: stage hardening, tool approval and scanner governance regressions.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_60_stage01_preflight_hardening.py
- tests/test_60_stage_tool_approval_and_arjun_integration.py
- tests/test_61_stage02_05_quality.py
- tests/test_62_stage06_09_quality.py
- tests/test_63_stage10_11_quality.py
- tests/test_64_stage13_27_scanner_governance_regressions.py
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


from types import SimpleNamespace
from security_analyzer.core.preflight import (
    _redact_target,
    run_preflight_scope_lock,
    verify_preflight_digest,
)
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
from security_analyzer.core.stage_registry import DEFAULT_STAGE_DEFINITIONS, validate_stage_artifacts
from security_analyzer.core.workspace import WorkspaceManager
import asyncio
import json
from security_analyzer.agent_runtime.contracts import AgentRole, ToolRisk
from security_analyzer.runtime.stage_tool_client import StageToolClient
from security_analyzer.runtime.tool_schemas import default_tool_specs
from security_analyzer.core.stage_quality import (
    attach_quality,
    build_dns_quality,
    build_domain_quality,
    build_http_quality,
    build_network_quality,
)
from security_analyzer.core.stage_quality import (
    build_auth_quality,
    build_browser_quality,
    build_directory_quality,
    build_source_quality,
)
from security_analyzer.core.stage_quality import (
    build_packet_quality,
    build_redirect_quality,
)
import tempfile
from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.runtime.stage_capabilities import strategies_for_stage, validate_stage_capabilities
from security_analyzer.runtime.stage_tool_client import StageToolResult


# ============================================================================
# Merged from legacy tests/test_60_stage01_preflight_hardening.py
# ============================================================================
CLEAN = {"tools": [], "missing_required": [], "missing_optional": []}


def _run(tmp_path, monkeypatch, *, report=CLEAN, target="https://example.test", policy=None):
    monkeypatch.setattr(
        "security_analyzer.core.preflight.DependencyManager.inspect_all",
        lambda self, profile: report,
    )
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", scan_id="preflight-test")
    scope = ScopeEngine(policy or ScopePolicy(allowed_domains=["example.test"]))
    ctx = SimpleNamespace(target=target, workspace=workspace, scope_engine=scope, config={})
    result = run_preflight_scope_lock(ctx, DEFAULT_STAGE_DEFINITIONS[0])
    return workspace, result


def test_required_keys_and_validation_still_pass(tmp_path, monkeypatch):
    workspace, result = _run(tmp_path, monkeypatch)
    assert result.status.value == "SUCCESS"
    validate_stage_artifacts(workspace, DEFAULT_STAGE_DEFINITIONS[0])
    artifact = workspace.read_json("analysis/preflight.json")
    for key in DEFAULT_STAGE_DEFINITIONS[0].artifacts[0].required_keys:
        assert key in artifact


def test_new_sections_present(tmp_path, monkeypatch):
    workspace, _ = _run(tmp_path, monkeypatch)
    artifact = workspace.read_json("analysis/preflight.json")
    for key in ("target_analysis", "scope_summary", "advisories", "readiness", "environment",
                "egress_policy", "preflight_fingerprint", "artifact_digest"):
        assert key in artifact
    assert artifact["readiness"]["verdict"] == "READY"
    assert artifact["target_analysis"]["host"] == "example.test"


def test_digest_detects_tampering(tmp_path, monkeypatch):
    workspace, _ = _run(tmp_path, monkeypatch)
    artifact = workspace.read_json("analysis/preflight.json")
    assert verify_preflight_digest(artifact)
    artifact["scope_fingerprint"] = "tampered"
    assert not verify_preflight_digest(artifact)


def test_broad_scope_is_advised_not_blocked(tmp_path, monkeypatch):
    policy = ScopePolicy(allowed_domains=["example.test", "com"], allowed_cidrs=["10.0.0.0/8"])
    workspace, result = _run(tmp_path, monkeypatch, policy=policy)
    codes = {a["code"] for a in workspace.read_json("analysis/preflight.json")["advisories"]}
    assert {"SCOPE_SINGLE_LABEL_DOMAIN", "SCOPE_BROAD_CIDR"} <= codes
    assert result.status.value == "SUCCESS"


def test_missing_tool_stays_success_by_default(tmp_path, monkeypatch):
    report = {"tools": [], "missing_required": ["nmap"], "missing_optional": []}
    _, result = _run(tmp_path, monkeypatch, report=report)
    assert result.status.value == "SUCCESS"
    assert result.metrics["missing_required_tools"] == 1


def test_strict_gate_is_opt_in(tmp_path, monkeypatch):
    report = {"tools": [], "missing_required": ["nmap"], "missing_optional": []}
    monkeypatch.setenv("RIFTAVYR_PREFLIGHT_STRICT", "1")
    workspace, result = _run(tmp_path, monkeypatch, report=report)
    assert result.status.value == "FAILED" and result.error == "preflight_strict_gate"
    assert workspace.read_json("analysis/preflight.json")["stage_id"] == "assessment_preflight"


def test_out_of_scope_and_blank_targets_fail_cleanly(tmp_path, monkeypatch):
    first, second = tmp_path / "one", tmp_path / "two"
    first.mkdir()
    second.mkdir()
    _, outside = _run(first, monkeypatch, target="https://evil.test/")
    assert outside.status.value == "FAILED"
    _, blank = _run(second, monkeypatch, target="  ")
    assert blank.status.value == "FAILED" and blank.error == "target_empty"


def test_credentials_are_redacted():
    assert "secret" not in _redact_target("https://user:secret@example.test/x")
    assert _redact_target("https://example.test/x") == "https://example.test/x"


# ============================================================================
# Merged from legacy tests/test_60_stage_tool_approval_and_arjun_integration.py
# ============================================================================
class _Workspace:
    scan_id = "scan-test"

    def __init__(self, root: Path):
        self.project_root = root


class _Gateway:
    def __init__(self, root: Path):
        self.workspace = _Workspace(root)
        self.configuration = {}
        self.scope_engine = SimpleNamespace(
            policy=SimpleNamespace(fingerprint=lambda: "scope-fingerprint"),
            evaluate_url=lambda *_args, **_kwargs: SimpleNamespace(allowed=True),
        )
        self.registry = SimpleNamespace(
            get=lambda name: next(spec for spec in default_tool_specs() if spec.name == name)
        )
        self.call = None

    async def execute(self, **kwargs):
        self.call = kwargs
        approval = kwargs["approval_check"]
        reason = await approval({
            "tool_name": kwargs["tool_name"],
            "target": kwargs["target"],
            "options": kwargs["options"],
        }) if approval else None
        if reason:
            from security_analyzer.runtime.tool_policy import ScannerToolDenied
            raise ScannerToolDenied(reason)
        return {
            "status": "succeeded", "stdout": "{}", "exit_code": 0,
            "invocation_id": "invocation-test", "executed_tool": kwargs["tool_name"],
        }


@pytest.mark.skipif(not (Path(__file__).resolve().parents[1] / "config" / "wordlists" / "riftavyr-arjun-params.txt").exists(), reason="Arjun wordlist is not part of this checkout")
def test_arjun_builder_uses_observed_cli_flags_and_json_stdout():
    spec = next(item for item in default_tool_specs() if item.name == "arjun")
    argv = spec.command_builder(
        "/usr/bin/arjun", "https://api.example.test/v1/items",
        {"threads": 3, "rate_limit": 4, "timeout_sec": 12},
        "http://127.0.0.1:1337", {},
    )
    assert argv[:3] == ["/usr/bin/arjun", "-u", "https://api.example.test/v1/items"]
    assert "--stable" not in argv
    assert argv[argv.index("-T") + 1] == "12"
    assert argv[argv.index("-oJ") + 1] == "/dev/stdout"
    assert "--json" not in argv
    assert "--timeout" not in argv
    assert "--proxy" not in argv


def test_human_approval_callback_creates_and_consumes_exact_approval(tmp_path, monkeypatch):
    from security_analyzer.governance import approval_manager as approval_module

    records = {"request": None, "consumed": None}

    class FakeApprovalManager:
        def __init__(self, _workspace):
            pass

        def request(self, **kwargs):
            records["request"] = kwargs
            return {"request_id": "approval-1234567890abcdef", "status": "approved"}

        def consume(self, request_id, **kwargs):
            records["consumed"] = (request_id, kwargs)

    monkeypatch.setattr(approval_module, "ApprovalManager", FakeApprovalManager)
    gateway = _Gateway(tmp_path)
    client = StageToolClient(gateway, stage_id="api_js_intelligence", role=AgentRole.API_SECURITY)
    callback = client._human_approval_check("arjun", strategy_id="api_js_intelligence/arjun/baseline")

    result = asyncio.run(callback({
        "tool_name": "arjun",
        "target": "https://api.example.test/v1/items",
        "options": {"threads": 3, "rate_limit": 3, "timeout_sec": 10},
    }))

    assert result is None
    assert records["request"]["agent_id"] == "stage:api_js_intelligence"
    assert records["request"]["role"] is AgentRole.API_SECURITY
    invocation = records["request"]["invocation"]
    assert invocation.tool_name == "arjun"
    assert invocation.risk is ToolRisk.CONTROLLED_TEST
    assert invocation.scan_id == "scan-test"
    assert records["consumed"][0] == "approval-1234567890abcdef"


def test_human_approval_binding_changes_when_credential_file_changes(tmp_path, monkeypatch):
    from security_analyzer.governance import approval_manager as approval_module

    input_file = tmp_path / "passwords.txt"
    input_file.write_text("one\n", encoding="utf-8")
    seen = []

    class FakeApprovalManager:
        def __init__(self, _workspace):
            pass

        def request(self, **kwargs):
            seen.append(kwargs["invocation"].invocation_id)
            return {"request_id": "pending-1234567890abcdef", "status": "pending"}

        def consume(self, *_args, **_kwargs):
            raise AssertionError("pending approval must not be consumed")

    monkeypatch.setattr(approval_module, "ApprovalManager", FakeApprovalManager)
    client = StageToolClient(_Gateway(tmp_path), stage_id="auth_session_lifecycle", role=AgentRole.AUTHENTICATION)
    callback = client._human_approval_check("hydra", strategy_id="auth_session_lifecycle/hydra/audit")
    args = {
        "tool_name": "hydra", "target": "https://api.example.test/",
        "options": {"login_list": str(input_file), "password_list": str(input_file)},
    }
    first = asyncio.run(callback(args))
    input_file.write_text("two\n", encoding="utf-8")
    second = asyncio.run(callback(args))
    assert "approval_required:" in first
    assert "approval_required:" in second
    assert len(seen) == 2 and seen[0] != seen[1]


def test_arjun_parameter_discovery_uses_api_security_role_and_normalizes_output(tmp_path, monkeypatch):
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.intelligence import api_intelligence

    calls = []

    class FakeResult:
        ok = True
        stdout = json.dumps({
            "url": "https://api.example.test/v1/items",
            "method": "GET",
            "params": ["debug", "page"],
        })
        reason = ""
        category = "ok"

    class FakeClient:
        def run(self, tool, target, options, **kwargs):
            calls.append((tool, target, options, kwargs))
            return FakeResult()

    # Patch the local import target used by the runner.
    import security_analyzer.runtime.stage_tool_client as stage_client_module
    monkeypatch.setattr(stage_client_module.StageToolClient, "from_context", lambda *_a, **_k: FakeClient())

    engine = ScopeEngine(ScopePolicy(allowed_domains=["api.example.test"]))
    ctx = SimpleNamespace(
        scope_engine=engine,
        config={"scope": {"check_dns": False}},
    )
    stage = SimpleNamespace(stage_id="api_js_intelligence")
    result = api_intelligence._run_arjun_parameter_discovery(
        ctx, stage, ["https://api.example.test/v1/items"],
    )
    assert result["status"] == "completed"
    assert result["parameters_found"] == 2
    assert result["parameter_map"][0]["parameters"] == ["debug", "page"]
    assert calls[0][0] == "arjun"
    assert calls[0][3]["require_human_approval"] is True


def test_hydra_is_narrowly_allowed_only_with_authentication_role_and_human_approval():
    import yaml
    from security_analyzer.governance.action_policy import ActionPolicy
    from security_analyzer.tools.permissions import ToolPermissionPolicy
    from security_analyzer.runtime.tool_registry import ScannerToolRegistry

    root = Path(__file__).resolve().parents[1]
    policy = ToolPermissionPolicy(ActionPolicy.from_file(root / "config" / "permissions.yaml"))
    registry = ScannerToolRegistry()
    spec = registry.get("hydra")
    definition = registry.definition("hydra")
    requires_approval = policy.authorize(
        definition,
        agent_id="authentication-agent",
        role=AgentRole.AUTHENTICATION,
        task_capabilities=("scanner_execution",),
        requested_risk=spec.risk,
        initiated_by="human",
        production_target=True,
    )
    assert spec.risk is ToolRisk.STATE_CHANGING
    assert requires_approval is True
    assert not policy.policy.for_agent("authentication-agent").allowed_tools
    assert policy.policy.for_agent("authentication-agent").max_risk is ToolRisk.STATE_CHANGING
    assert policy.policy.tool_requires_approval("hydra") is True
    permissions = root / "config" / "permissions.yaml"
    assert yaml.safe_load(permissions.read_text())["agents"]["authentication-agent"]["max_risk"] == "state_changing"


def test_stage_tool_client_uses_human_approval_callback_when_requested(tmp_path, monkeypatch):
    from security_analyzer.governance import approval_manager as approval_module

    class ApprovedManager:
        def __init__(self, _workspace):
            pass

        def request(self, **_kwargs):
            return {"request_id": "approval-1234567890abcdef", "status": "approved"}

        def consume(self, *_args, **_kwargs):
            return {"status": "consumed"}

    monkeypatch.setattr(approval_module, "ApprovalManager", ApprovedManager)
    gateway = _Gateway(tmp_path)
    client = StageToolClient(gateway, stage_id="api_js_intelligence", role=AgentRole.API_SECURITY)
    result = client.run(
        "arjun", "https://api.example.test/v1/items",
        {"threads": 3, "rate_limit": 3, "timeout_sec": 10},
        strategy_id="api_js_intelligence/arjun/baseline",
        require_human_approval=True,
    )
    assert result.ok
    assert gateway.call["role"] is AgentRole.API_SECURITY
    assert gateway.call["approval_check"] is not client._pipeline_approval_check


def test_api_security_scanners_keep_exact_human_approval_policy():
    from security_analyzer.governance.action_policy import ActionPolicy
    from security_analyzer.tools.permissions import ToolPermissionPolicy
    from security_analyzer.runtime.tool_registry import ScannerToolRegistry

    root = Path(__file__).resolve().parents[1]
    policy = ToolPermissionPolicy(ActionPolicy.from_file(root / "config" / "permissions.yaml"))
    registry = ScannerToolRegistry()
    expected_approval = {"arjun": True, "nikto": False, "wpscan": False}
    for tool in ("arjun", "nikto", "wpscan"):
        spec = registry.get(tool)
        required = policy.authorize(
            registry.definition(tool),
            agent_id="api-agent",
            role=AgentRole.API_SECURITY,
            task_capabilities=("scanner_execution",),
            requested_risk=spec.risk,
                initiated_by="human",
            production_target=True,
        )
        assert required is True
        assert policy.policy.tool_requires_approval(tool) is expected_approval[tool]


def test_consumed_approval_requires_a_new_approval_for_a_retry(tmp_path, monkeypatch):
    from datetime import UTC, datetime, timedelta
    from security_analyzer.governance import approval_manager as approval_module

    rows = []

    class Store:
        def list(self):
            return rows

    class RetryApprovalManager:
        def __init__(self, _workspace):
            self.store = Store()

        def request(self, **kwargs):
            invocation_id = kwargs["invocation"].invocation_id
            rows.append({
                "binding": {"invocation_id": invocation_id},
                "status": "pending",
                "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
            })
            return {"request_id": f"request-{len(rows):02d}", "status": "pending"}

    monkeypatch.setattr(approval_module, "ApprovalManager", RetryApprovalManager)
    client = StageToolClient(_Gateway(tmp_path), stage_id="api_js_intelligence", role=AgentRole.API_SECURITY)
    callback = client._human_approval_check("arjun", strategy_id="api_js_intelligence/arjun/retry")
    args = {
        "tool_name": "arjun", "target": "https://api.example.test/v1/items",
        "options": {"threads": 3, "rate_limit": 3, "timeout_sec": 10},
    }
    first = asyncio.run(callback(args))
    first_id = rows[0]["binding"]["invocation_id"]
    rows[0]["status"] = "consumed"
    second = asyncio.run(callback(args))
    second_id = rows[1]["binding"]["invocation_id"]
    assert "approval_required:" in first and "approval_required:" in second
    assert first_id != second_id


def test_arjun_no_parameters_is_successful_empty_discovery(tmp_path, monkeypatch):
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.intelligence import api_intelligence

    class FakeResult:
        ok = True
        stdout = "\033[1;93m[!]\033[0m No parameters were discovered.\n"
        reason = ""
        category = "ok"

    class FakeClient:
        def run(self, *_args, **_kwargs):
            return FakeResult()

    import security_analyzer.runtime.stage_tool_client as stage_client_module
    monkeypatch.setattr(
        stage_client_module.StageToolClient, "from_context",
        lambda *_a, **_k: FakeClient(),
    )
    ctx = SimpleNamespace(
        scope_engine=ScopeEngine(ScopePolicy(allowed_domains=["api.example.test"])),
        config={"scope": {"check_dns": False}},
    )
    stage = SimpleNamespace(stage_id="api_js_intelligence")
    result = api_intelligence._run_arjun_parameter_discovery(
        ctx, stage, ["https://api.example.test/v1/items"],
    )
    assert result["status"] == "completed"
    assert result["targets_tested"] == 1
    assert result["parameters_found"] == 0
    assert result["failures"] == []


def test_arjun_retries_one_transient_timeout_without_stage_wide_budget(monkeypatch):
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.intelligence import api_intelligence

    calls = []

    class FakeResult:
        def __init__(self, ok, category, stdout=""):
            self.ok, self.category, self.stdout = ok, category, stdout
            self.reason = "transient timeout" if not ok else ""

    class FakeClient:
        def run(self, *_args, **_kwargs):
            calls.append(1)
            if len(calls) == 1:
                return FakeResult(False, "timeout")
            return FakeResult(True, "ok", json.dumps({
                "url": "https://api.example.test/v1/items",
                "method": "GET",
                "params": ["page"],
            }))

    import security_analyzer.runtime.stage_tool_client as stage_client_module
    monkeypatch.setattr(
        stage_client_module.StageToolClient,
        "from_context",
        lambda *_a, **_k: FakeClient(),
    )

    ctx = SimpleNamespace(
        scope_engine=ScopeEngine(ScopePolicy(allowed_domains=["api.example.test"])),
        config={
            "scope": {"check_dns": False},
            "scanner_tools": {
                "tool_settings": {
                    "arjun": {"default_execution_timeout_sec": 10}
                }
            },
        },
    )
    stage = SimpleNamespace(stage_id="api_js_intelligence")
    result = api_intelligence._run_arjun_parameter_discovery(
        ctx,
        stage,
        ["https://api.example.test/v1/items"],
    )

    assert len(calls) == 2
    assert result["status"] == "completed"
    assert result["parameters_found"] == 1
    assert result["retry_attempts"] == 1


# ============================================================================
# Merged from legacy tests/test_61_stage02_05_quality.py
# ============================================================================
def test_domain_quality_flags_interest_wildcard_and_idn():
    hosts = [{"hostname": f"h{i}.example.test", "root_domain": "example.test",
              "ip_addresses": ["1.1.1.1"], "sources": ["a", "b"]} for i in range(10)]
    hosts.append({"hostname": "admin-staging.example.test", "root_domain": "example.test",
                  "ip_addresses": ["2.2.2.2"], "sources": ["a"]})
    hosts.append({"hostname": "xn--80ak6aa92e.example.test", "root_domain": "example.test",
                  "ip_addresses": [], "sources": ["a"]})
    payload = {"hosts": hosts, "enumeration_tools": {"subfinder": {"attempts": 1, "successful_runs": 1, "required": True},
                                                      "amass": {"attempts": 1, "successful_runs": 0, "failed_runs": 1, "required": False}}}
    q = build_domain_quality(payload)
    assert q["available"] and q["host_count"] == 12 and q["possible_wildcard_dns"] is True
    assert q["high_interest_hosts"][0]["tokens"] == ["admin", "staging"]
    assert q["idn_hostnames"] and q["tool_success_ratio"] == 1.0
    assert q["required_tools_attempted"] == 1
    assert q["required_tools_succeeded"] == 1
    assert q["optional_tools_attempted"] == ["amass"]
    assert q["optional_tools_failed"] == ["amass"]
    assert 0 <= q["score"] <= 100 and q["grade"] in "ABCDE"


def test_dns_quality_finds_dangling_takeover_and_email_gaps():
    payload = {"records": [
        {"hostname": "a.example.test", "root_domain": "example.test", "resolved_ips": [],
         "cname_records": ["x.herokuapp.com"], "takeover_provider": "heroku", "resolution_error": "NXDOMAIN",
         "dns_txt_checked": True, "has_spf": False, "has_dmarc": True, "whois_checked": True,
         "whois": {"dnssec": "unsigned", "name_servers": ["ns1.example.test"]}},
    ], "dnsrecon": {"status": "SUCCESS"}}
    q = build_dns_quality(payload)
    assert q["dangling_cname_hosts"] == ["a.example.test"] and q["takeover_candidate_hosts"] == ["a.example.test"]
    assert q["domains_with_email_auth_gaps"] == ["example.test"]
    assert q["single_nameserver_domains"] == ["example.test"] and q["dnssec_unsigned_domains"] == ["example.test"]


def test_network_quality_reports_risky_ports_and_scanner_ratio():
    payload = {"services": [
        {"hostname": "h", "port": 3389, "service": "rdp", "sources": ["nmap", "naabu"]},
        {"hostname": "h", "port": 443, "service": "", "sources": ["nmap"]}],
        "scanner_outcomes": [{"status": "SUCCESS"}, {"status": "FAILED"}, {"status": "SKIPPED"}],
        "scanner_targets_total": 2, "scanner_targets_attempted": 2, "direct_network_scanners_enabled": True}
    q = build_network_quality(payload)
    assert q["risky_exposures"] == [{"host": "h", "port": 3389, "service": "RDP"}]
    assert q["scanner_success_ratio"] == 0.5 and q["unidentified_service_count"] == 1
    assert q["hosts_confirmed_by_multiple_sources"] == 1


def test_http_quality_detects_version_disclosure_errors_and_slow_probes():
    payload = {"probes": [
        {"reachable": True, "status_code": 200, "server": "nginx/1.18.0", "content_type": "text/html",
         "title": "", "technologies": ["nginx"], "elapsed_ms": 4000, "url": "https://a.test/"},
        {"reachable": False, "error": "ConnectTimeout", "url": "https://b.test/"}],
        "convergence": {"state": "converged"}}
    q = build_http_quality(payload)
    assert q["server_version_disclosures"] == ["nginx/1.18.0"] and q["error_counts"] == {"ConnectTimeout": 1}
    assert q["slow_probe_urls"] == ["https://a.test/"] and q["html_without_title_count"] == 1
    assert q["reachable_ratio"] == 0.5


def test_empty_and_malformed_payloads_never_raise():
    for builder in (build_domain_quality, build_dns_quality, build_network_quality, build_http_quality):
        assert builder({})["available"] is True
        assert builder({"hosts": "x", "records": 5, "services": None, "probes": {}})["available"] is True


def test_attach_quality_is_safe_and_only_adds_one_key():
    payload = {"a": 1}
    attach_quality(payload, build_http_quality)
    assert set(payload) == {"a", "quality"}

    def boom(_payload):
        raise RuntimeError("x")
    broken = attach_quality({"a": 1}, boom)
    assert broken["quality"] == {"available": False, "reason": "RuntimeError"} and broken["a"] == 1


# ============================================================================
# Merged from legacy tests/test_62_stage06_09_quality.py
# ============================================================================
def test_source_quality_counts_scanners_hotspots_and_agentic_state():
    payload = {
        "scanners": [{"scanner": "opengrep", "status": "SUCCESS", "error_code": ""},
                     {"scanner": "trivy", "status": "FAILED", "error_code": "timeout"}],
        "findings": [{"scanner": "opengrep", "path": "a.py", "category": "sqli", "severity": "high"},
                     {"scanner": "opengrep", "path": "a.py", "category": "xss", "severity": "medium"}],
        "routes": [{"path": "/x"}], "agentic": {"status": "partial"},
        "evidence_policy": "candidate_only",
    }
    q = build_source_quality(payload)
    assert q["scanner_success_ratio"] == 0.5 and q["scanners_with_errors"] == ["trivy"]
    assert q["hotspot_files"][0] == {"path": "a.py", "findings": 2}
    assert q["findings_by_severity"] == {"high": 1, "medium": 1} and q["agentic_status"] == "partial"


def test_auth_quality_anonymous_only_and_multi_identity_and_logout_risk():
    anon = build_auth_quality({"total_identities": 1, "authenticated_identities": 0,
                               "records": [{"identity": {"auth_method": "anonymous"}}]})
    assert anon["anonymous_only"] is True and anon["score"] == 50
    payload = {"total_identities": 2, "authenticated_identities": 2, "records": [
        {"identity": {"auth_method": "api_login", "identity_id": "alice"}, "validation": {"state": "valid"},
         "cookie_security_issues": [{"issue": "missing_httponly"}],
         "logout_invalidation": {"tested": True, "server_invalidated_session": False}},
        {"identity": {"auth_method": "api_login", "identity_id": "bob"}, "validation": {"state": "valid"},
         "cookie_security_issues": [], "logout_invalidation": {"tested": False}}]}
    q = build_auth_quality(payload)
    assert q["ready_for_multi_identity_testing"] is True
    assert q["logout_did_not_invalidate_session"] == ["alice"]
    assert q["cookie_issue_counts"] == {"missing_httponly": 1}
    assert q["valid_session_ratio"] == 1.0 and q["score"] == 90


def test_browser_quality_finds_api_third_party_and_errors():
    payload = {
        "visited_pages": ["https://a.test/", "https://a.test/b"], "navigation_errors": ["x"],
        "network_exchanges": [
            {"method": "POST", "url": "https://a.test/api/x", "status_code": 500, "is_api_candidate": True,
             "resource_type": "fetch"},
            {"method": "GET", "url": "https://cdn.other.test/lib.js", "status_code": 200, "resource_type": "script"}],
        "endpoints": [{"hostname": "a.test", "method": "POST", "query_param_names": ["id"],
                       "discovery_sources": ["playwright_network"]}],
        "katana": {"status": "success"}, "unreachable_origins": ["https://z.test"],
    }
    q = build_browser_quality(payload)
    assert q["api_candidate_count"] == 1 and q["third_party_hosts_contacted"] == ["cdn.other.test"]
    assert q["state_changing_endpoint_count"] == 1 and q["response_class_counts"] == {"2xx": 1, "5xx": 1}
    assert q["navigation_error_ratio"] == 0.333 and q["unreachable_origin_count"] == 1


def test_directory_quality_flags_sensitive_paths_and_catch_all():
    rows = [{"url": f"https://a.test/p{i}", "path": f"/p{i}", "status_code": 200, "content_length": 512,
             "source": "ffuf"} for i in range(10)]
    rows.append({"url": "https://a.test/.git/config", "path": "/.git/config", "status_code": 200,
                 "content_length": 90, "source": "ffuf"})
    q = build_directory_quality({"paths": rows, "targets_tested": 3, "targets_skipped": 1,
                                 "wordlist_size": 500, "tools_used": ["ffuf"], "host_failures": {}})
    assert q["sensitive_path_hit_count"] == 1 and q["sensitive_path_hits"][0]["tokens"] == [".git", "config"]
    assert q["possible_catch_all_responses"] is True and q["target_coverage_ratio"] == 0.75


def test_empty_and_malformed_payloads_never_raise__62_stage06_09_quality():
    for builder in (build_source_quality, build_auth_quality, build_browser_quality, build_directory_quality):
        assert builder({})["available"] is True
        assert builder({"scanners": "x", "findings": 3, "records": None, "visited_pages": {},
                        "network_exchanges": "y", "paths": 5, "endpoints": None})["available"] is True


def test_attach_quality_adds_only_the_quality_key():
    payload = {"k": 1}
    attach_quality(payload, build_directory_quality)
    assert set(payload) == {"k", "quality"}


# ============================================================================
# Merged from legacy tests/test_63_stage10_11_quality.py
# ============================================================================
def test_wire_quality_flags_weak_tls_cert_and_http10():
    payload = {"mode": "wire_metadata", "unreachable_targets": [{"url": "https://z.test"}], "hosts": [
        {"hostname": "a.test", "scheme": "https", "http": {"http_version": "HTTP/1.0", "server": "nginx/1.18.0"},
         "endpoints": [{"ip": "1.1.1.1", "tls_version": "TLSv1.1", "cipher": "RC4-SHA", "days_to_expiry": 5,
                        "tls_handshake_ms": 20.0},
                       {"ip": "1.1.1.2", "tls_version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "alpn": "h2"}]},
        {"hostname": "b.test", "scheme": "http", "http": {"http_version": "HTTP/1.1", "server": ""}, "endpoints": []}]}
    q = build_packet_quality(payload)
    assert q["weak_tls_endpoints"] == ["a.test: TLSv1.1"] and q["weak_cipher_endpoints"] == ["a.test: RC4-SHA"]
    assert q["http10_hosts"] == ["a.test"] and q["plaintext_http_hosts"] == ["b.test"]
    assert q["certificates_expiring_30d"] == ["a.test: 5d"] and q["inconsistent_backends"] == ["a.test"]
    assert q["reachable_ratio"] == 0.667 and 0 <= q["score"] <= 100 and q["available"] is True


def test_pcap_quality_and_malformed_payloads_never_raise():
    q = build_packet_quality({"tools": {"tshark": {"status": "SUCCESS", "output_refs": ["x"]}}, "capture": {"mode": "supplied_pcap"}})
    assert q["tool_succeeded"] is True and q["score"] == 100
    for bad in ({}, {"hosts": "x", "capture": 5}, {"chains": None}):
        p = dict(bad)
        attach_quality(p, build_packet_quality)
        assert "quality" in p
        attach_quality(p, build_redirect_quality)
        assert p["quality"].get("available") is True


def test_redirect_quality_detects_downgrade_loop_temp_upgrade_and_open_redirect_candidate():
    payload = {
        "unprocessed_chains": 1, "out_of_scope_hops": 2, "catchall_hosts": ["x.test"],
        "info_notes": ["ffuf catch-all calibration not run: scoped egress proxy is not enforced"],
        "convergence": {"state": "converged"},
        "chains": [
            {"start_url": "https://a.test/go?next=https://evil.test", "final_url": "http://evil.test/", "cross_host": True,
             "scheme_downgrade": True, "hop_count": 2, "terminated_reason": "completed",
             "hops": [{"url": "https://a.test/go", "status_code": 302, "location": "http://evil.test/"},
                      {"url": "http://evil.test/", "status_code": 404, "location": ""}]},
            {"start_url": "http://b.test/", "final_url": "https://b.test/", "cross_host": False, "scheme_downgrade": False,
             "hop_count": 2, "terminated_reason": "completed",
             "hops": [{"url": "http://b.test/", "status_code": 302, "location": "https://b.test/"},
                      {"url": "https://b.test/", "status_code": 200, "location": ""}]},
            {"start_url": "https://c.test/", "final_url": "https://c.test/", "cross_host": False, "scheme_downgrade": False,
             "hop_count": 2, "terminated_reason": "max_redirects_exceeded (5)",
             "hops": [{"url": "https://c.test/", "status_code": 301}, {"url": "https://c.test/", "status_code": 301}]},
        ]}
    q = build_redirect_quality(payload)
    assert q["scheme_downgrades"] == ["https://a.test/go?next=https://evil.test"]
    assert q["http_to_https_via_temporary_redirect"] == ["http://b.test/"]
    assert q["redirect_loops"] == ["https://c.test/"] and q["catchall_calibration_ran"] is False
    assert q["open_redirect_candidates"][0]["parameter"] == "next"
    assert q["chains_ending_in_error_status"] == ["https://a.test/go?next=https://evil.test"]
    assert q["trace_coverage_ratio"] == 0.75 and 0 <= q["score"] <= 100


def test_redirect_quality_empty_is_healthy_not_error():
    q = build_redirect_quality({"chains": [], "convergence": {"state": "converged"}, "info_notes": []})
    assert q["no_redirects_observed"] is True and q["score"] == 100


def test_remaining_approval_gated_tools_have_strategy_metadata():
    expected = {
        "security_review": {"nikto", "wpscan"},
        "zap_assessment": {"zap-baseline.py", "zap-full-scan.py"},
        "sqlmap_assessment": {"sqlmap"},
        "credential_security_audit": {"john", "hashcat"},
    }
    for stage_id, tools in expected.items():
        actual = {strategy.tool for strategy in strategies_for_stage(stage_id)}
        assert tools <= actual
    assert validate_stage_capabilities() == []


class _Workspace__64_stage13_27_scanner_gove:
    scan_id = "scan-test"

    def __init__(self):
        self.payloads = {}
        self.root = Path(tempfile.mkdtemp(prefix="stage-task-journal-test-"))

    def resolve_path(self, relative_path):
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def append_jsonl(self, relative_path, row):
        with self.resolve_path(relative_path).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")

    def write_text_atomic(self, path, content):
        self.payloads[path] = content

    def write_json_atomic(self, path, payload):
        self.payloads[path] = payload


class _PendingClient:
    def __init__(self):
        self.calls = []

    def run(self, tool, target, options=None, **kwargs):
        self.calls.append((tool, target, dict(options or {}), kwargs))
        return StageToolResult(
            False, "", "approval_required: pending test approval", "denied",
            invocation_id=f"inv-{tool}",
        )


def test_sqlmap_is_executed_by_its_own_stage_without_routine_approval(monkeypatch):
    from security_analyzer.runtime.stage_tool_client import StageToolClient
    from security_analyzer.tools.adapters.sqlmap import SqlmapAdapter
    from security_analyzer.tools.factory import build_stage_adapters

    assert "sqlmap_assessment" in build_stage_adapters()

    class _Scope:
        def evaluate_url(self, url, *, check_dns=True):
            return SimpleNamespace(allowed=True, normalized_url=url)

    class _MemoryWorkspace(_Workspace__64_stage13_27_scanner_gove):
        def write_text_atomic(self, path, content):
            self.payloads[path] = content

    class _Client:
        def __init__(self):
            self.calls = []

        def run(self, tool, target, options=None, **kwargs):
            self.calls.append((tool, target, dict(options or {}), kwargs))
            return StageToolResult(
                True,
                "Parameter: id (GET)\nType: boolean-based blind\nTitle: AND boolean-based blind",
                exit_code=0, invocation_id="inv-sqlmap", executed_tool="sqlmap",
                output_refs=("stages/sqlmap.json",), duration_sec=2.0,
            )

    client = _Client()
    monkeypatch.setattr(StageToolClient, "from_context", lambda *_args, **_kwargs: client)
    workspace = _MemoryWorkspace()
    ctx = SimpleNamespace(
        config={
            "sqlmap_enabled": True,
            "scope": {"check_dns": True},
            "timeouts": {"sqlmap_sec": 60},
            "scanner_tools": {"tool_settings": {"sqlmap": {"default_risk": 1, "default_level": 1}}},
        },
        target="https://app.example.test/",
        workspace=workspace,
        scope_engine=_Scope(),
        upstream_artifacts={
            "browser_capture": {
                "browser/crawl_routes.json": {
                    "endpoints": [{
                        "url": "https://app.example.test/items?id=7",
                        "canonical_url": "https://app.example.test/items?id=7",
                        "method": "GET", "query_param_names": ["id"],
                        "auth_contexts": ["identity:anonymous"],
                    }]
                }
            },
            "api_js_intelligence": {
                "analysis/api_catalog.json": {
                    "operations": [{
                        "url": "https://app.example.test/items?id=7",
                        "method": "GET", "query_params": ["id"],
                    }]
                }
            },
        },
    )
    result = SqlmapAdapter().run(ctx, SimpleNamespace(stage_id="sqlmap_assessment"))

    assert result.status is StageStatus.SUCCESS
    assert len(client.calls) == 1
    assert client.calls[0][0] == "sqlmap"
    assert client.calls[0][3].get("require_human_approval") is not True
    assert client.calls[0][3]["strategy_id"] == (
        "sqlmap_assessment/sqlmap/parameter_candidate_triage/initial"
    )
    assessment = workspace.payloads["analysis/sqlmap_assessment.json"]
    assert len(assessment["candidates"]) == 1
    assert assessment["findings"][0]["category"] == "sql_injection"
    assert assessment["findings"][0]["verdict"] == "LIKELY"
    assert len(assessment["correlations"]) == 1
    assert "id=%5BREDACTED%5D" in assessment["candidates"][0]["url"]

    resumed = SqlmapAdapter().run(ctx, SimpleNamespace(stage_id="sqlmap_assessment"))
    assert resumed.status is StageStatus.SUCCESS
    assert len(client.calls) == 1  # completed candidate is not executed twice
    task_rows = [
        __import__("json").loads(line)
        for line in workspace.resolve_path("analysis/sqlmap_tasks.jsonl").read_text().splitlines()
    ]
    assert any(row["state"] == "completed" and row["task_id"] for row in task_rows)


def test_sqlmap_pipeline_authorization_is_scope_bound_and_audited():
    import asyncio
    from security_analyzer.runtime.stage_tool_client import StageToolClient
    from security_analyzer.agent_runtime.contracts import AgentRole

    events = []
    class _Scope:
        def evaluate_url(self, target, *, check_dns=True):
            return SimpleNamespace(allowed=True, normalized_url=target)
    class _Audit:
        def record(self, **kwargs):
            events.append(kwargs)
    class _Registry:
        def get(self, _tool):
            return SimpleNamespace(risk=SimpleNamespace(value="controlled_test"))
    client = object.__new__(StageToolClient)
    client._stage_id = "sqlmap_assessment"
    client._agent_id = "stage:sqlmap_assessment"
    client._role = AgentRole.API_SECURITY
    client._gateway = SimpleNamespace(
        scope_engine=_Scope(), configuration={"allow_time_based_sqlmap": False},
        governance=SimpleNamespace(audit=_Audit()), registry=_Registry(),
        workspace=SimpleNamespace(scan_id="scan-1"),
    )
    args = {
        "tool_name": "sqlmap", "target": "https://authorized.example/item?id=1",
        "options": {
            "parameter": "id", "method": "GET", "risk": 1, "level": 1,
            "threads": 1, "timeout_sec": 30, "execution_timeout_sec": 30,
            "techniques": ["B", "E", "U"],
        },
    }
    assert asyncio.run(client._pipeline_approval_check(args)) is None
    assert events and events[0]["event"] == "scanner_tool_auto_approval_granted"
    args["options"]["risk"] = 2
    assert "out-of-policy" in asyncio.run(client._pipeline_approval_check(args))


def test_sqlmap_disabled_stage_emits_contract_without_initializing_gateway(monkeypatch):
    from security_analyzer.runtime.stage_tool_client import StageToolClient
    from security_analyzer.tools.adapters.sqlmap import SqlmapAdapter

    def unexpected_gateway(*_args, **_kwargs):
        raise AssertionError("disabled SQLMap must not initialize the scanner gateway")

    monkeypatch.setattr(StageToolClient, "from_context", unexpected_gateway)
    workspace = _Workspace__64_stage13_27_scanner_gove()
    ctx = SimpleNamespace(config={"sqlmap_enabled": False}, workspace=workspace)
    result = SqlmapAdapter().run(ctx, SimpleNamespace(stage_id="sqlmap_assessment"))
    assert result.status is StageStatus.SKIPPED
    assert workspace.payloads["analysis/sqlmap_assessment.json"]["status"] == "SKIPPED"


def test_nuclei_adapter_is_independent_from_zap_and_sqlmap():
    from security_analyzer.tools.adapters.nuclei import NucleiAdapter

    adapter = NucleiAdapter()
    adapter._runner = lambda _ctx, _stage: StageResult(
        "nuclei_assessment", StageStatus.SUCCESS, "Nuclei completed",
        artifacts=["analysis/nuclei_findings.json"],
    )
    workspace = _Workspace__64_stage13_27_scanner_gove()
    ctx = SimpleNamespace(config={}, target="https://app.example.test/",
                          workspace=workspace, upstream_artifacts={})
    result = adapter.run(ctx, SimpleNamespace(stage_id="nuclei_assessment"))
    assert result.status is StageStatus.SUCCESS
    assert workspace.payloads == {}


def test_stage20_requests_human_approval_and_does_not_guess_hashcat_mode(monkeypatch, tmp_path):
    from security_analyzer.core.stages.credential_audit import run_credential_security_audit
    from security_analyzer.runtime.stage_tool_client import StageToolClient

    hash_file = tmp_path / "approved-hashes.txt"
    hash_file.write_text("$2b$12$examplehash\n", encoding="utf-8")
    client = _PendingClient()
    monkeypatch.setattr(StageToolClient, "from_context", lambda *_args, **_kwargs: client)
    workspace = _Workspace__64_stage13_27_scanner_gove()
    ctx = SimpleNamespace(
        config={"approved_hash_inventory_path": str(hash_file)},
        target="https://app.example.test/",
        workspace=workspace,
    )
    result = run_credential_security_audit(ctx, SimpleNamespace(stage_id="credential_security_audit"))

    assert result.status is StageStatus.PARTIAL
    assert len(client.calls) == 1
    assert client.calls[0][0] == "john"
    assert client.calls[0][3].get("require_human_approval") is True
    assert client.calls[0][3]["strategy_id"] == (
        "credential_security_audit/john/offline_hash_audit/initial"
    )
    payload = workspace.payloads["analysis/credential_security_audit.json"]
    assert payload["tools"]["john"]["status"] == "WAITING_APPROVAL"
    assert payload["tools"]["hashcat"]["status"] == "SKIPPED"
    assert payload["tools"]["hashcat"]["reason_code"] == "HASH_MODE_NOT_CONFIGURED"
    assert payload["credential_material"] == "withheld"


def test_stage20_hashcat_requires_explicit_mode_and_human_approval(monkeypatch, tmp_path):
    from security_analyzer.core.stages.credential_audit import run_credential_security_audit
    from security_analyzer.runtime.stage_tool_client import StageToolClient

    hash_file = tmp_path / "approved-hashes.txt"
    hash_file.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n", encoding="utf-8")
    client = _PendingClient()
    monkeypatch.setattr(StageToolClient, "from_context", lambda *_args, **_kwargs: client)
    workspace = _Workspace__64_stage13_27_scanner_gove()
    wordlist = tmp_path / "approved-wordlist.txt"
    wordlist.write_text("password\n", encoding="utf-8")
    ctx = SimpleNamespace(
        config={
            "approved_hash_inventory_path": str(hash_file),
            "hashcat_hash_mode": 0,
            "credential_audit_wordlist_path": str(wordlist),
        },
        target="https://app.example.test/",
        workspace=workspace,
    )
    result = run_credential_security_audit(ctx, SimpleNamespace(stage_id="credential_security_audit"))

    assert result.status is StageStatus.PARTIAL
    assert [call[0] for call in client.calls] == ["john", "hashcat"]
    assert all(call[3].get("require_human_approval") is True for call in client.calls)
    assert client.calls[1][2]["hash_mode"] == 0
    assert client.calls[1][2]["wordlist"] == str(wordlist.resolve())
    payload = workspace.payloads["analysis/credential_security_audit.json"]
    assert payload["tools"]["hashcat"]["status"] == "WAITING_APPROVAL"


def test_approval_gated_stage13_16_20_scanners_match_permission_risks():
    from security_analyzer.agent_runtime.contracts import AgentRole, ToolRisk
    from security_analyzer.governance.action_policy import ActionPolicy
    from security_analyzer.runtime.tool_registry import ScannerToolRegistry
    from security_analyzer.tools.permissions import ToolPermissionPolicy

    root = Path(__file__).resolve().parents[1]
    policy = ToolPermissionPolicy(ActionPolicy.from_file(root / "config" / "permissions.yaml"))
    registry = ScannerToolRegistry()
    cases = (
        ("zap-baseline.py", AgentRole.API_SECURITY, "api-agent", ToolRisk.CONTROLLED_TEST),
        ("nikto", AgentRole.API_SECURITY, "api-agent", ToolRisk.CONTROLLED_TEST),
        ("wpscan", AgentRole.API_SECURITY, "api-agent", ToolRisk.CONTROLLED_TEST),
        ("john", AgentRole.VERIFICATION, "verification-agent", ToolRisk.STATE_CHANGING),
        ("hashcat", AgentRole.VERIFICATION, "verification-agent", ToolRisk.STATE_CHANGING),
    )
    for tool, role, agent_id, expected_risk in cases:
        spec = registry.get(tool)
        assert spec.risk is expected_risk
        requires_approval = policy.authorize(
            registry.definition(tool),
            agent_id=agent_id,
            role=role,
            task_capabilities=("scanner_execution",),
            requested_risk=spec.risk,
                initiated_by="human",
            production_target=True,
        )
        assert requires_approval is True
        assert policy.policy.tool_requires_approval(tool) is (tool in {"john", "hashcat"})


def test_sqlmap_is_bounded_controlled_test_not_always_approval_gated():
    from security_analyzer.agent_runtime.contracts import ToolRisk
    from security_analyzer.runtime.tool_registry import ScannerToolRegistry
    from security_analyzer.governance.action_policy import ActionPolicy

    root = Path(__file__).resolve().parents[1]
    policy = ActionPolicy.from_file(root / "config" / "permissions.yaml")
    spec = ScannerToolRegistry().get("sqlmap")
    assert spec.risk is ToolRisk.CONTROLLED_TEST
    assert policy.tool_requires_approval("sqlmap") is False


def test_hashcat_command_builder_rejects_implicit_hash_mode(tmp_path):
    spec = next(item for item in default_tool_specs() if item.name == "hashcat")
    hash_file = tmp_path / "hashes.txt"
    wordlist = tmp_path / "wordlist.txt"
    hash_file.write_text("hash\n", encoding="utf-8")
    wordlist.write_text("password\n", encoding="utf-8")

    with pytest.raises(ValueError, match="explicitly configured"):
        spec.command_builder(
            "/usr/bin/hashcat", "https://app.example.test/",
            {"hash_file": str(hash_file), "wordlist": str(wordlist)}, None, {},
        )

    argv = spec.command_builder(
        "/usr/bin/hashcat", "https://app.example.test/",
        {"hash_file": str(hash_file), "wordlist": str(wordlist), "hash_mode": 0}, None, {},
    )
    assert argv[argv.index("-m") + 1] == "0"
