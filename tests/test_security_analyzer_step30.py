"""Security Analyzer step 30: ZAP assessment and Metasploit validation.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_step2_zap_assessment.py
- tests/test_step3_metasploit_validation.py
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


import json  # noqa: E402
import re  # noqa: E402
import tempfile  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.runtime.tool_executor import ProcessResult  # noqa: E402
from security_analyzer.tools.factory import build_stage_adapters  # noqa: E402

from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageStatus  # noqa: E402
from security_analyzer.tools.adapters.zap import (  # noqa: E402
    _collect_candidates,
    _report_alerts,
    _sanitize_alert,
    run_zap_assessment,
)


# ============================================================================
# Merged from legacy tests/test_step2_zap_assessment.py
# ============================================================================
class Workspace:
    scan_id = "scan-step2"

    def __init__(self):
        self.files = {}
        self.root = Path(tempfile.mkdtemp(prefix="zap-assessment-test-"))

    def resolve_path(self, relative_path):
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def append_jsonl(self, relative_path, row):
        self.files.setdefault(relative_path, []).append(row)
        with self.resolve_path(relative_path).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")

    def write_json_atomic(self, path, payload):
        self.files[path] = payload


class Scope:
    def evaluate_url(self, url, check_dns=True):
        allowed = url.startswith("https://authorized.example/")
        return SimpleNamespace(
            allowed=allowed,
            normalized_url=url,
            reason="out_of_scope" if not allowed else "",
        )


class FakeClient:
    def __init__(self, calls):
        self.calls = calls
        self._gateway = SimpleNamespace(proxy_url="http://127.0.0.1:3128")

    def run(self, tool, target, options, *, strategy_id=None):
        self.calls.append((tool, target, options, strategy_id))
        stdout = (
            '{"site":[{"alerts":[{"pluginId":"10001","name":"X-Frame-Options Header Not Set",'
            '"risk":"Medium","confidence":"High","url":"https://authorized.example/","param":"",'
            '"cweid":"693","evidence":"header missing","description":"Missing frame header",'
            '"solution":"Set X-Frame-Options","reference":"https://example.test/ref"}]}]}'
        )
        return SimpleNamespace(
            ok=True, category="ok", stdout=stdout, reason="", exit_code=0,
            duration_sec=1.2, invocation_id=f"invoke-{tool}", output_refs=("logs/zap/stdout.txt",),
        )


def make_context(config=None):
    workspace = Workspace()
    upstream = {
        "browser_capture": {
            "browser/crawl_routes.json": {
                "endpoints": [
                    {"url": "https://authorized.example/account?id=1", "method": "GET"},
                    {"url": "https://outside.example/private", "method": "GET"},
                ]
            }
        },
        "api_js_intelligence": {
            "analysis/api_catalog.json": {
                "operations": [
                    {"url": "https://authorized.example/api/items", "method": "GET"},
                    {"url": "https://authorized.example/api/items", "method": "POST"},
                ]
            }
        },
        "sqlmap_assessment": {
            "analysis/sqlmap_findings.json": {"findings": []}
        },
    }
    return SimpleNamespace(
        workspace=workspace, target="https://authorized.example/",
        upstream_artifacts=upstream, scope_engine=Scope(), auth_manager=None,
        config={"scope": {"check_dns": False}, "timeouts": {"zap_assessment_sec": 600},
                "scanner_tools": {"require_egress_proxy": True},
                "browser": {"proxy": {"enabled": True}}, **(config or {})},
    )


def test_stage_order_places_zap_between_sqlmap_and_nuclei():
    order = {item.stage_id: item.logical_order for item in STAGE_DEFINITIONS}
    assert order["sqlmap_assessment"] == 16
    assert order["zap_assessment"] == 17
    assert order["nuclei_assessment"] == 18


def test_candidate_collection_uses_stage8_api_and_scope_filtering():
    ctx = make_context()
    rows, rejected, burp_count, burp_evidence, burp_status = _collect_candidates(ctx)
    assert rejected == 1
    assert burp_count == 0
    assert burp_evidence == []
    assert burp_status.startswith("unavailable:")
    assert len(rows) == 3
    assert {row["source_stages"][0] for row in rows} <= {
        "browser_capture", "api_js_intelligence"
    }


def test_alert_report_parser_extracts_deduplicated_alerts():
    payload = '{"site":[{"alerts":[{"pluginId":"1","name":"A","url":"https://a.test/"},'
    payload += '{"pluginId":"1","name":"A","url":"https://a.test/"}]}]}'
    assert len(_report_alerts(payload)) == 1




def test_raw_zap_alerts_redact_query_values_and_secrets():
    sanitized = _sanitize_alert({
        "pluginId": "1",
        "name": "Sensitive URL",
        "url": "https://authorized.example/item?access_token=abc&id=7",
        "evidence": "Authorization: Bearer supersecret",
    })
    assert "abc" not in sanitized["url"]
    assert "7" not in sanitized["url"]
    assert "supersecret" not in sanitized["evidence"]
    from urllib.parse import unquote
    assert "[REDACTED]" in unquote(sanitized["url"])
    assert "[REDACTED]" in sanitized["evidence"]


def test_zap_baseline_is_independent_and_normalizes_findings(monkeypatch):
    import security_analyzer.tools.adapters.zap as module

    ctx = make_context({"zap_assessment": {
        "enabled": True, "baseline_enabled": True,
        "active_scan_enabled": False, "active_scan_authorized": False,
    }})
    calls = []
    monkeypatch.setattr(
        module.StageToolClient, "from_context",
        lambda *args, **kwargs: FakeClient(calls),
    )
    stage = SimpleNamespace(stage_id="zap_assessment")
    result = run_zap_assessment(ctx, stage)
    assert result.status.value == "PARTIAL"
    assert [call[0] for call in calls] == ["zap-baseline.py"]
    artifact = ctx.workspace.files["analysis/zap_assessment.json"]
    assert artifact["stage_id"] == "zap_assessment"
    assert artifact["findings"][0]["scanner_source"] == "owasp_zap"
    assert artifact["findings"][0]["metadata"]["plugin_id"] == "10001"
    assert ctx.workspace.files["analysis/zap_findings.json"]["findings"]


def test_active_scan_is_blocked_without_explicit_authorization(monkeypatch):
    import security_analyzer.tools.adapters.zap as module

    ctx = make_context({"zap_assessment": {
        "enabled": True, "baseline_enabled": True,
        "active_scan_enabled": True, "active_scan_authorized": False,
    }})
    calls = []
    monkeypatch.setattr(
        module.StageToolClient, "from_context",
        lambda *args, **kwargs: FakeClient(calls),
    )
    result = run_zap_assessment(ctx, SimpleNamespace(stage_id="zap_assessment"))
    assert result.status.value == "PARTIAL"
    assert [call[0] for call in calls] == ["zap-baseline.py"]
    assert any(row["status"] == "BLOCKED_BY_POLICY"
               for row in ctx.workspace.files["analysis/zap_assessment.json"]["executions"])


def test_active_scan_runs_only_after_explicit_authorization(monkeypatch):
    import security_analyzer.tools.adapters.zap as module

    ctx = make_context({"zap_assessment": {
        "enabled": True, "baseline_enabled": False,
        "active_scan_enabled": True, "active_scan_authorized": True,
    }})
    calls = []
    monkeypatch.setattr(
        module.StageToolClient, "from_context",
        lambda *args, **kwargs: FakeClient(calls),
    )
    result = run_zap_assessment(ctx, SimpleNamespace(stage_id="zap_assessment"))
    assert result.status.value == "PARTIAL"
    assert [call[0] for call in calls] == ["zap-full-scan.py"]
    finding = ctx.workspace.files["analysis/zap_assessment.json"]["findings"][0]
    assert finding["tool"] == "zap-full-scan.py"


def test_pipeline_policy_auto_authorizes_baseline_without_human_prompt():
    import asyncio

    from security_analyzer.runtime.stage_tool_client import StageToolClient

    from security_analyzer.agent_runtime.contracts import AgentRole

    audit_rows = []

    class Registry:
        def get(self, name):
            return SimpleNamespace(risk=SimpleNamespace(value="controlled_test"))

    class Scope:
        def evaluate_url(self, target, check_dns=True):
            return SimpleNamespace(allowed=True)

    gateway = SimpleNamespace(
        configuration={"zap_assessment": {
            "enabled": True, "baseline_enabled": True,
            "active_scan_enabled": False, "active_scan_authorized": False,
        }},
        registry=Registry(), scope_engine=Scope(),
        governance=SimpleNamespace(audit=SimpleNamespace(record=lambda **row: audit_rows.append(row))),
        workspace=SimpleNamespace(scan_id="scan-step2"),
    )
    client = StageToolClient(gateway, stage_id="zap_assessment", role=AgentRole.API_SECURITY)
    decision = asyncio.run(client._pipeline_approval_check({
        "tool_name": "zap-baseline.py",
        "target": "https://authorized.example/",
        "options": {"max_duration_min": 10},
    }))
    assert decision is None
    assert audit_rows and audit_rows[0]["actor_id"] == "policy:zap_assessment"


def test_nuclei_has_no_zap_dependency_or_tool_ownership():
    nuclei = next(row for row in STAGE_DEFINITIONS if row.stage_id == "nuclei_assessment")
    assert "zap_assessment" not in nuclei.dependencies
    from security_analyzer.runtime.tool_schemas import default_tool_specs
    specs = {spec.name: spec for spec in default_tool_specs()}
    assert specs["zap-baseline.py"].capability == "zap_assessment"
    assert specs["zap-full-scan.py"].capability == "zap_assessment"


def test_zap_report_expands_each_alert_instance_and_preserves_confidence():
    from security_analyzer.tools.adapters.zap import _finding

    report = {
        "site": [{
            "alerts": [{
                "pluginid": "10020",
                "alert": "X-Frame-Options Header Not Set",
                "riskdesc": "Medium (High)",
                "riskcode": "2",
                "confidence": "High",
                "desc": "The response does not set the header.",
                "instances": [
                    {"uri": "https://authorized.example/a", "method": "GET", "evidence": "first"},
                    {"uri": "https://authorized.example/b", "method": "POST", "evidence": "second"},
                ],
            }]
        }]
    }
    rows = _report_alerts(__import__("json").dumps(report))
    assert len(rows) == 2
    assert rows[0]["url"] == "https://authorized.example/a"
    assert rows[1]["url"] == "https://authorized.example/b"
    finding = _finding(rows[1], {
        "candidate_id": "candidate-1", "url": "https://authorized.example/",
        "method": "GET", "source_stages": ["browser_capture"],
        "evidence_refs": ["browser/crawl_routes.json"],
    }, "invocation-1")
    assert finding["metadata"]["method"] == "POST"
    assert finding["metadata"]["confidence"] == 0.90
    assert finding["description"] == "The response does not set the header."


def test_zap_threshold_exit_codes_are_success_when_report_is_valid():
    from security_analyzer.tools.adapters.zap import _zap_execution_status

    report = '{"site":[{"alerts":[]}]}'
    for code in (0, 1, 2):
        result = SimpleNamespace(
            category="ok", timed_out=False, exit_code=code, stdout=report, ok=(code == 0),
        )
        assert _zap_execution_status(result) == "SUCCESS"
    failed = SimpleNamespace(
        category="ok", timed_out=False, exit_code=3, stdout=report, ok=False,
    )
    assert _zap_execution_status(failed) == "FAILED"


def test_zap_burp_traffic_uses_scope_checked_redacted_exchange(monkeypatch):
    import asyncio

    from security_analyzer.tools.adapters import zap as module

    class Backend:
        def __init__(self, timeout=8):
            self.timeout = timeout

        async def connect(self):
            return None

        async def list_requests(self, *, limit=50):
            return [{
                "id": "burp-request-1", "method": "POST",
                "url": "https://authorized.example/login", "status": 200,
            }]

        async def close(self):
            return None

    monkeypatch.setattr(
        "security_analyzer.integrations.proxy.burp_client.BurpBackend", Backend,
    )
    async_bridge = __import__(
        "security_analyzer.runtime.async_bridge", fromlist=["run_coro_sync"],
    )
    monkeypatch.setattr(async_bridge, "run_coro_sync", lambda awaitable: asyncio.run(awaitable))
    intelligence = __import__(
        "security_analyzer.integrations.proxy.intelligence", fromlist=["inspect_exchange"],
    )

    async def inspect(_backend, request_id, _scope, max_body_chars=12000):
        assert request_id == "burp-request-1"
        assert max_body_chars == 0
        return {
            "url": "https://authorized.example/login",
            "captured_at": "2026-12-11T10:00:00Z",
            "request": {
                "method": "POST", "start_line": "POST /login HTTP/1.1",
                "headers": {
                    "content-type": "application/json",
                    "Referer": "https://authorized.example/start?token=hidden",
                },
                "content_type": "application/json",
                "parameters": [{"name": "username", "location": "json"}],
            },
            "response": {
                "status_code": 200,
                "headers": {"Location": "https://authorized.example/next?session=hidden"},
                "content_type": "application/json",
                "response_bytes": 20, "is_redirect": False,
            },
            "response_available": True,
        }

    monkeypatch.setattr(intelligence, "inspect_exchange", inspect)
    ctx = make_context()
    rows, rejected, count, evidence, burp_status = module._collect_candidates(ctx)
    assert rejected == 1
    assert count == 1
    assert burp_status == "connected"
    assert any("burp_proxy" in row["source_stages"] for row in rows)
    assert evidence[0]["evidence_status"] == "inspected"
    assert evidence[0]["request"]["parameters"][0]["location"] == "json"
    assert evidence[0]["response"]["status_code"] == 200
    assert "hidden" not in str(evidence[0])


def test_authorized_full_scan_replaces_baseline_to_avoid_second_zap_spider(monkeypatch):
    import security_analyzer.tools.adapters.zap as module

    calls = []
    monkeypatch.setattr(module.StageToolClient, "from_context", lambda *args, **kwargs: FakeClient(calls))
    ctx = make_context({
        "zap_assessment": {
            "enabled": True, "baseline_enabled": True,
            "active_scan_enabled": True, "active_scan_authorized": True,
        }
    })
    result = run_zap_assessment(ctx, SimpleNamespace(stage_id="zap_assessment"))
    assert result.status in {StageStatus.SUCCESS, StageStatus.PARTIAL}
    assert [call[0] for call in calls] == ["zap-baseline.py", "zap-full-scan.py"]


# ============================================================================
# Merged from legacy tests/test_step3_metasploit_validation.py
# ============================================================================
class _Workspace:
    scan_id = "scan-step3"

    def __init__(self, tmp_path):
        self.scan_dir = str(tmp_path)
        self.files = {}
        self.text_files = {}

    def write_json_atomic(self, path, value):
        self.files[path] = value

    def write_text_atomic(self, path, value):
        self.text_files[path] = value


class _Scope:
    def __init__(self):
        self.checked = []

    def enforce_url(self, url, check_dns=True):
        self.checked.append((url, check_dns))
        if "outside.example" in url:
            raise PermissionError("out of scope")


def test_metasploit_stage_is_inserted_after_detection_before_verification():
    order = {row.stage_id: row.logical_order for row in STAGE_DEFINITIONS}
    assert len(STAGE_DEFINITIONS) == 30
    assert order["sqlmap_assessment"] == 16
    assert order["zap_assessment"] == 17
    assert order["nuclei_assessment"] == 18
    assert order["metasploit_validation"] == 19
    assert order["authorization_idor"] == 20
    assert order["evidence_verification"] == 24
    assert "metasploit_validation" in next(
        row for row in STAGE_DEFINITIONS if row.stage_id == "evidence_verification"
    ).dependencies
    assert "metasploit_validation" in build_stage_adapters()


def test_metasploit_check_command_is_non_exploit_and_uses_finding_scope(monkeypatch, tmp_path):
    from security_analyzer.integrations.exploitation import metasploit_adapter as adapter

    calls = []
    events = []

    class Bus:
        def __init__(self, _workspace):
            pass

        def publish_stage_tool(self, *_args, **_kwargs):
            events.append("published")

    monkeypatch.setattr(adapter, "ArtifactBus", Bus)
    monkeypatch.setattr(adapter, "resolve_binary", lambda _name: ("/usr/bin/msfconsole", None))

    def fake_run(binary, resource, **kwargs):
        calls.append((binary, resource, kwargs))
        return ProcessResult(
            returncode=0,
            stdout="The target is vulnerable. CheckCode::Vulnerable",
            stderr="",
            duration_sec=1.25,
            stdout_truncated=False,
            stderr_truncated=False,
        ), "invocation-check-1"

    monkeypatch.setattr(adapter, "_run_console", fake_run)
    workspace = _Workspace(tmp_path)
    scope = _Scope()
    result = adapter.run_metasploit_module(
        "exploit/linux/http/example_check",
        "authorized.example",
        config={
            "metasploit_enabled": True,
            "metasploit_non_destructive_only": True,
            "metasploit_approved_modules": ["exploit/linux/http/example_check"],
            "metasploit_approved_targets": ["authorized.example"],
            "scanner_tools": {"require_egress_proxy": False, "allow_direct_network_tools": True},
        },
        workspace=workspace,
        scope_engine=scope,
        assessment_mode="active",
        port=8443,
        target_url="https://authorized.example:8443/app?secret=must-not-persist",
        finding_id="finding-1",
        module_info={
            "inspection_succeeded": True,
            "check_supported": True,
            "supports_proxy": False,
            "supported_options": ["RHOSTS", "RPORT", "SSL", "TARGETURI"],
            "required_options": [],
        },
    )
    assert result["status"] == "SUCCESS"
    assert result["result"]["classification"] == "CONFIRMED"
    assert result["result"]["action"] == "check"
    assert "https://authorized.example:8443/app" in scope.checked[0][0]
    assert "secret=must-not-persist" not in str(result)
    resource = calls[0][1]
    assert "check\nexit -y" in resource
    assert not re.search(r"(?im)^\\s*(?:run|exploit)\\b", resource)
    assert "set RHOSTS authorized.example" in resource
    assert "set RPORT 8443" in resource
    assert events == ["published"]
    assert "logs/metasploit/invocation-check-1.txt" in workspace.text_files



def test_metasploit_empty_allowlists_fail_closed_before_console_execution(monkeypatch, tmp_path):
    from security_analyzer.integrations.exploitation import metasploit_adapter as adapter

    class Bus:
        def __init__(self, _workspace):
            pass

        def publish_stage_tool(self, *_args, **_kwargs):
            return "artifact"

    monkeypatch.setattr(adapter, "ArtifactBus", Bus)
    monkeypatch.setattr(
        adapter, "_run_console",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("must not execute")),
    )
    result = adapter.run_metasploit_module(
        "exploit/linux/http/example_check",
        "authorized.example",
        config={
            "metasploit_enabled": True,
            "metasploit_non_destructive_only": True,
            "metasploit_approved_modules": [],
            "metasploit_approved_targets": [],
            "scanner_tools": {"require_egress_proxy": False, "allow_direct_network_tools": True},
        },
        workspace=_Workspace(tmp_path),
        scope_engine=_Scope(),
        target_url="https://authorized.example:8443/app",
    )
    assert result["status"] == "PARTIAL"
    assert result["reason_code"] == "MODULE_NOT_ALLOWLISTED"

def test_metasploit_proxy_mode_fails_closed_without_module_proxy_support(monkeypatch, tmp_path):
    from security_analyzer.integrations.exploitation import metasploit_adapter as adapter

    class Bus:
        def __init__(self, _workspace):
            pass

        def publish_stage_tool(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(adapter, "ArtifactBus", Bus)
    monkeypatch.setattr(adapter, "resolve_binary", lambda _name: ("/usr/bin/msfconsole", None))
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:8080")
    monkeypatch.setattr(adapter, "_run_console", lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("must not execute")))
    result = adapter.run_metasploit_module(
        "exploit/linux/http/example_check", "authorized.example",
        config={
            "metasploit_enabled": True,
            "metasploit_approved_modules": ["exploit/linux/http/example_check"],
            "metasploit_approved_targets": ["authorized.example"],
            "scanner_tools": {"require_egress_proxy": True},
        },
        workspace=_Workspace(tmp_path), scope_engine=_Scope(),
        module_info={
            "inspection_succeeded": True, "check_supported": True,
            "supports_proxy": False, "supported_options": ["RHOSTS", "RPORT"],
            "required_options": [],
        },
    )
    assert result["status"] == "PARTIAL"
    assert result["result"]["classification"] == "UNSUPPORTED"
    assert result["reason_code"] == "MODULE_PROXY_UNSUPPORTED"


def test_metasploit_stage_matches_cve_and_writes_provenance(monkeypatch, tmp_path):
    import security_analyzer.tools.adapters.metasploit as stage

    workspace = _Workspace(tmp_path)
    scope = _Scope()
    ctx = SimpleNamespace(
        workspace=workspace,
        scope_engine=scope,
        config={
            "metasploit_enabled": True,
            "metasploit_non_destructive_only": True,
            "metasploit_approved_modules": ["exploit/linux/http/apache_example"],
            "metasploit_approved_targets": ["authorized.example"],
            "scanner_tools": {"require_egress_proxy": False, "allow_direct_network_tools": True},
        },
        upstream_artifacts={
            "network_service_mapping": {
                "analysis/network_service_map.json": {
                    "services": [{
                        "hostname": "authorized.example", "address": "10.0.0.1",
                        "port": 8443, "service": "https", "product": "Apache HTTP Server",
                        "version": "2.4", "in_scope": True,
                    }]
                }
            },
            "nuclei_assessment": {
                "analysis/nuclei_findings.json": {
                    "findings": [{
                        "finding_id": "nuclei-finding-1",
                        "title": "Apache HTTP Server CVE-2024-12345",
                        "metadata": {
                            "cve": ["CVE-2024-12345"],
                            "service": "Apache HTTP Server",
                            "url": "https://authorized.example:8443/app?token=hidden",
                            "auth_context_refs": ["auth-session-1"],
                        },
                        "evidence_ids": ["evidence-1"],
                    }]
                }
            }
        },
    )
    monkeypatch.setattr(stage, "resolve_binary", lambda _name: ("/usr/bin/msfconsole", None))
    monkeypatch.setattr(stage, "_burp_history", lambda _ctx: ([
        {"request_id": "burp-1", "method": "GET", "url": "https://authorized.example:8443/app", "status": 200}
    ], "connected"))
    monkeypatch.setattr(stage, "discover_metasploit_modules", lambda *args, **kwargs: {
        "modules": ["exploit/linux/http/apache_example"], "exit_code": 0,
        "timed_out": False, "invocation_id": "search-1",
    })
    monkeypatch.setattr(stage, "inspect_metasploit_module", lambda *args, **kwargs: {
        "module": "exploit/linux/http/apache_example",
        "inspection_succeeded": True, "check_supported": True,
        "supports_proxy": False, "supported_options": ["RHOSTS", "RPORT", "SSL"],
        "required_options": [], "description": "Apache HTTP Server remote check",
    })
    monkeypatch.setattr(stage, "run_metasploit_module", lambda *args, **kwargs: {
        "status": "SUCCESS", "invocation_id": "check-1", "exit_code": 0,
        "result": {
            "validation_id": "validation-1", "classification": "CONFIRMED",
            "mode": "native_authorized", "target": "authorized.example",
            "port": 8443, "output_excerpt": "CheckCode::Vulnerable",
            "raw_evidence_ref": "logs/metasploit/check-1.txt",
        },
        "metrics": {"duration_sec": 2.0},
    })
    result = stage.run_metasploit_validation(ctx, SimpleNamespace(stage_id="metasploit_validation"))
    assert result.status is StageStatus.SUCCESS
    artifact = workspace.files["analysis/metasploit_validation.json"]
    assert artifact["stage_id"] == "metasploit_validation"
    assert artifact["validations"][0]["finding_id"] == "nuclei-finding-1"
    assert artifact["validations"][0]["classification"] == "CONFIRMED"
    assert artifact["validations"][0]["authentication_context_refs"] == ["auth-session-1"]
    assert artifact["validations"][0]["burp_request_refs"][0]["request_id"] == "burp-1"
    assert artifact["validations"][0]["service_context"]["product"] == "Apache HTTP Server"
    assert "token=hidden" not in str(artifact)
    assert artifact["validations"][0]["action"] == "check"
    assert artifact["summary"]["confirmed"] == 1


def test_step2_zap_findings_are_consumed_by_normalized_finding_pipeline():
    from security_analyzer.verification.evidence_adapters import _COLLECTION_KEYS, _STAGE19_ARTIFACTS
    from security_analyzer.verification.finding_deduplicator import FindingDeduplicator

    findings = FindingDeduplicator().collect_and_deduplicate({
        "analysis/zap_findings.json": {
            "findings": [{
                "finding_id": "zap-finding-1", "title": "Missing CSP",
                "category": "security_misconfiguration", "severity": "MEDIUM",
                "verdict": "LIKELY", "metadata": {"url": "https://authorized.example/"},
            }]
        }
    })
    assert any("zap-finding-1" in row.metadata.get("source_finding_ids", []) for row in findings)
    assert _STAGE19_ARTIFACTS["analysis/metasploit_validation.json"] == "metasploit_validation"
    assert "validations" in _COLLECTION_KEYS


def test_cve_search_is_validated_and_module_names_are_parsed(monkeypatch, tmp_path):
    from security_analyzer.integrations.exploitation import metasploit_adapter as adapter

    calls = []

    def fake_run(binary, resource, **kwargs):
        calls.append(resource)
        return ProcessResult(
            returncode=0,
            stdout="exploit/linux/http/apache_example 2024-01-01 excellent Check description\n",
            stderr="", duration_sec=0.2, stdout_truncated=False, stderr_truncated=False,
        ), "search-1"

    monkeypatch.setattr(adapter, "_run_console", fake_run)
    found = adapter.discover_metasploit_modules(
        "CVE-2024-12345", binary="/usr/bin/msfconsole", workspace=_Workspace(tmp_path)
    )
    assert found["modules"] == ["exploit/linux/http/apache_example"]
    assert "search type:exploit cve:CVE-2024-12345" in calls[0]
    import pytest
    with pytest.raises(ValueError, match="valid CVE"):
        adapter.discover_metasploit_modules(
            "CVE-2024-12345; exit", binary="/usr/bin/msfconsole", workspace=_Workspace(tmp_path)
        )


def test_module_inspection_requires_explicit_check_support(monkeypatch, tmp_path):
    from security_analyzer.integrations.exploitation import metasploit_adapter as adapter

    monkeypatch.setattr(adapter, "_run_console", lambda *_args, **_kwargs: (
        ProcessResult(
            returncode=0,
            stdout="Check supported: Yes\nRHOSTS  yes  The target host\nRPORT  80  yes  Target port\nProxies  no  Proxy chain\n",
            stderr="", duration_sec=0.1, stdout_truncated=False, stderr_truncated=False,
        ), "info-1",
    ))
    info = adapter.inspect_metasploit_module(
        "exploit/linux/http/apache_example",
        binary="/usr/bin/msfconsole", workspace=_Workspace(tmp_path),
    )
    assert info["check_supported"] is True
    assert info["supports_proxy"] is True
    assert {"RHOSTS", "RPORT", "PROXIES"} <= set(info["supported_options"])


def test_scope_rejection_prevents_metasploit_console_execution(monkeypatch, tmp_path):
    from security_analyzer.integrations.exploitation import metasploit_adapter as adapter

    class Bus:
        def __init__(self, _workspace):
            pass

        def publish_stage_tool(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(adapter, "ArtifactBus", Bus)
    monkeypatch.setattr(adapter, "resolve_binary", lambda _name: ("/usr/bin/msfconsole", None))
    monkeypatch.setattr(adapter, "_run_console", lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("must not execute")))
    result = adapter.run_metasploit_module(
        "exploit/linux/http/example_check", "outside.example",
        config={
            "metasploit_enabled": True,
            "scanner_tools": {"require_egress_proxy": False, "allow_direct_network_tools": True},
        },
        workspace=_Workspace(tmp_path), scope_engine=_Scope(),
        module_info={
            "inspection_succeeded": True, "check_supported": True,
            "supports_proxy": False, "supported_options": ["RHOSTS", "RPORT"],
            "required_options": [],
        },
    )
    assert result["status"] == "PARTIAL"
    assert result["result"]["classification"] == "BLOCKED_BY_POLICY"
    assert result["reason_code"] == "SCOPE_OR_INPUT_REJECTED"


def test_metasploit_proxy_check_uses_verified_scope_proxy(monkeypatch, tmp_path):
    from security_analyzer.integrations.exploitation import metasploit_adapter as adapter

    calls = []

    class Bus:
        def __init__(self, _workspace):
            pass

        def publish_stage_tool(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(adapter, "ArtifactBus", Bus)
    monkeypatch.setattr(adapter, "resolve_binary", lambda _name: ("/usr/bin/msfconsole", None))
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:8080")

    def fake_run(binary, resource, **kwargs):
        calls.append((resource, kwargs))
        return ProcessResult(
            returncode=0, stdout="CheckCode::Safe - target appears safe",
            stderr="", duration_sec=0.5, stdout_truncated=False, stderr_truncated=False,
        ), "proxy-check-1"

    monkeypatch.setattr(adapter, "_run_console", fake_run)
    result = adapter.run_metasploit_module(
        "exploit/linux/http/example_check", "authorized.example",
        config={
            "metasploit_enabled": True,
            "metasploit_approved_modules": ["exploit/linux/http/example_check"],
            "metasploit_approved_targets": ["authorized.example"],
            "scanner_tools": {"require_egress_proxy": True},
        },
        workspace=_Workspace(tmp_path), scope_engine=_Scope(),
        module_info={
            "inspection_succeeded": True, "check_supported": True,
            "supports_proxy": True, "supported_options": ["RHOSTS", "RPORT", "PROXIES"],
            "required_options": [],
        },
    )
    assert result["status"] == "SUCCESS"
    assert result["result"]["mode"] == "riftavyr_scope_proxy"
    assert result["result"]["classification"] == "INCONCLUSIVE"
    assert "set Proxies http:127.0.0.1:8080" in calls[0][0]
    assert calls[0][1]["proxy_url"] == "http://127.0.0.1:8080"


def _metasploit_test_context(tmp_path, findings):
    workspace = _Workspace(tmp_path)
    ctx = SimpleNamespace(
        workspace=workspace,
        scope_engine=_Scope(),
        config={
            "metasploit_enabled": True,
            "metasploit_non_destructive_only": True,
            "metasploit_approved_modules": ["exploit/linux/http/apache_example"],
            "metasploit_approved_targets": [
                "authorized.example", "one.authorized.example", "two.authorized.example",
            ],
            "scanner_tools": {"require_egress_proxy": False, "allow_direct_network_tools": True},
        },
        upstream_artifacts={
            "nuclei_assessment": {
                "analysis/nuclei_findings.json": {"findings": findings}
            }
        },
    )
    return ctx


def test_metasploit_attempted_counts_failed_real_checks(monkeypatch, tmp_path):
    import security_analyzer.tools.adapters.metasploit as stage

    findings = [
        {
            "finding_id": "same-finding",
            "title": "Apache CVE-2024-12345",
            "metadata": {"cve": ["CVE-2024-12345"], "service": "Apache HTTP Server",
                         "url": f"https://{host}:8443/app"},
        }
        for host in ("one.authorized.example", "two.authorized.example")
    ]
    ctx = _metasploit_test_context(tmp_path, findings)
    monkeypatch.setattr(stage, "resolve_binary", lambda _name: ("/usr/bin/msfconsole", None))
    monkeypatch.setattr(stage, "_burp_history", lambda _ctx: ([], "unavailable"))
    monkeypatch.setattr(stage, "discover_metasploit_modules", lambda *args, **kwargs: {
        "modules": ["exploit/linux/http/apache_example"], "exit_code": 0,
        "timed_out": False, "invocation_id": "search",
    })
    monkeypatch.setattr(stage, "inspect_metasploit_module", lambda *args, **kwargs: {
        "inspection_succeeded": True, "check_supported": True, "supports_proxy": False,
        "supported_options": ["RHOSTS", "RPORT"], "required_options": [],
        "description": "Apache HTTP Server check",
    })
    calls = []

    def failed_check(module, host, **kwargs):
        calls.append(host)
        return {
            "status": "FAILED", "invocation_id": f"failed-{host}", "exit_code": 1,
            "result": {"classification": "FAILED", "target": host, "port": 8443},
            "metrics": {"duration_sec": 1},
            "reason": "check_process_failed",
        }

    monkeypatch.setattr(stage, "run_metasploit_module", failed_check)
    result = stage.run_metasploit_validation(
        ctx, SimpleNamespace(stage_id="metasploit_validation"),
    )
    artifact = ctx.workspace.files["analysis/metasploit_validation.json"]
    assert result.status is StageStatus.PARTIAL
    assert len(calls) == 2
    assert artifact["summary"]["attempted"] == 2
    assert artifact["summary"]["failed"] == 2


def test_metasploit_not_applicable_candidates_are_counted_once(monkeypatch, tmp_path):
    import security_analyzer.tools.adapters.metasploit as stage

    ctx = _metasploit_test_context(tmp_path, [{
        "finding_id": "finding-no-module",
        "title": "Apache CVE-2024-12345",
        "metadata": {
            "cve": ["CVE-2024-12345"], "service": "Apache HTTP Server",
            "url": "https://authorized.example/app",
        },
    }])
    monkeypatch.setattr(stage, "resolve_binary", lambda _name: ("/usr/bin/msfconsole", None))
    monkeypatch.setattr(stage, "_burp_history", lambda _ctx: ([], "unavailable"))
    monkeypatch.setattr(stage, "discover_metasploit_modules", lambda *args, **kwargs: {
        "modules": [], "exit_code": 0, "timed_out": False, "invocation_id": "search",
    })
    result = stage.run_metasploit_validation(
        ctx, SimpleNamespace(stage_id="metasploit_validation"),
    )
    artifact = ctx.workspace.files["analysis/metasploit_validation.json"]
    assert result.status is StageStatus.SKIPPED
    assert artifact["summary"]["not_applicable"] == 1


def test_metasploit_without_operator_allowlists_is_skipped_not_policy_blocked(monkeypatch, tmp_path):
    import security_analyzer.tools.adapters.metasploit as stage

    ctx = _metasploit_test_context(tmp_path, [{
        "finding_id": "finding-unconfigured",
        "title": "Apache CVE-2024-12345",
        "metadata": {
            "cve": ["CVE-2024-12345"],
            "service": "Apache HTTP Server",
            "url": "https://authorized.example/app",
        },
    }])
    ctx.config["metasploit_approved_modules"] = []
    monkeypatch.setattr(
        stage, "resolve_binary",
        lambda _name: (None, "not_installed"),
    )

    result = stage.run_metasploit_validation(
        ctx, SimpleNamespace(stage_id="metasploit_validation"),
    )

    artifact = ctx.workspace.files["analysis/metasploit_validation.json"]
    assert result.status is StageStatus.PARTIAL
    assert artifact["candidate_inventory"][0]["status"] == "UNSUPPORTED"
    assert artifact["candidate_inventory"][0]["reason"] == "msfconsole_not_installed"
    assert artifact["summary"]["unsupported"] == 1
    assert artifact["summary"]["blocked_by_policy"] == 0


def test_metasploit_processes_all_candidates_and_inspects_all_discovered_modules(monkeypatch, tmp_path):
    import security_analyzer.tools.adapters.metasploit as stage

    findings = [{
        "finding_id": f"finding-{index}",
        "title": "Apache HTTP Server CVE-2024-12345",
        "metadata": {
            "cve": ["CVE-2024-12345"],
            "service": "Apache HTTP Server",
            "url": f"https://authorized.example:8443/app/{index}",
        },
        "evidence_ids": [],
    } for index in range(26)]
    ctx = SimpleNamespace(
        workspace=_Workspace(tmp_path),
        scope_engine=_Scope(),
        config={
            "metasploit_enabled": True,
            "metasploit_non_destructive_only": True,
            "metasploit_approved_modules": [
                f"exploit/linux/http/apache_check_{index:02d}" for index in range(15)
            ],
            "metasploit_approved_targets": ["authorized.example"],
            "scanner_tools": {"require_egress_proxy": False, "allow_direct_network_tools": True},
        },
        upstream_artifacts={
            "network_service_mapping": {
                "analysis/network_service_map.json": {
                    "services": [{
                        "hostname": "authorized.example", "address": "10.0.0.1",
                        "port": 8443, "service": "https", "product": "Apache HTTP Server",
                        "version": "2.4", "in_scope": True,
                    }]
                }
            },
            "nuclei_assessment": {"analysis/nuclei_findings.json": {"findings": findings}},
        },
    )
    modules = [f"exploit/linux/http/apache_check_{index:02d}" for index in range(15)]
    inspected = []
    executed = []
    monkeypatch.setattr(stage, "resolve_binary", lambda _name: ("/usr/bin/msfconsole", None))
    monkeypatch.setattr(stage, "_burp_history", lambda _ctx: ([], "not_configured"))
    monkeypatch.setattr(stage, "discover_metasploit_modules", lambda *args, **kwargs: {
        "modules": modules, "exit_code": 0, "timed_out": False,
        "invocation_id": "discovery-all",
    })

    def inspect(module, **kwargs):
        inspected.append(module)
        return {
            "module": module, "inspection_succeeded": True, "check_supported": True,
            "supports_proxy": False, "supported_options": ["RHOSTS", "RPORT", "SSL"],
            "required_options": [], "description": "Apache HTTP Server non-destructive check",
        }

    def execute(module, host, **kwargs):
        executed.append(module)
        return {
            "status": "SUCCESS", "invocation_id": f"check-{len(executed)}", "exit_code": 0,
            "result": {
                "validation_id": f"validation-{len(executed)}", "classification": "CONFIRMED",
                "mode": "native_authorized", "target": host, "port": 8443,
                "output_excerpt": "CheckCode::Vulnerable",
            },
            "metrics": {"duration_sec": 0.01},
        }

    monkeypatch.setattr(stage, "inspect_metasploit_module", inspect)
    monkeypatch.setattr(stage, "run_metasploit_module", execute)
    result = stage.run_metasploit_validation(
        ctx, SimpleNamespace(stage_id="metasploit_validation"),
    )
    artifact = ctx.workspace.files["analysis/metasploit_validation.json"]
    assert result.status is StageStatus.SUCCESS
    assert artifact["summary"]["eligible"] == 26
    assert artifact["summary"]["attempted"] == 26 * 15
    assert len(executed) == 26 * 15
    assert len(inspected) == 15 * 26
    assert artifact["summary"]["module_candidates"] == 15 * 26
