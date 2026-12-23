"""Security Analyzer step 10: security review, online checks, threat model and Nuclei.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_21_stage09_security_review_stage10_online_checks.py
- tests/test_22_stage13_threat_model_stage14_nuclei.py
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
# Merged from legacy tests/test_21_stage09_security_review_stage10_online_checks.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_09_security_review__10_online_security_checks.py
# ==========================================================================
# ============================================================================
# merged from test_stage_09_security_review.py
# ============================================================================
"""Stage 09 - security_review: 4 tests (consolidated from the original per-topic test files)."""

import socket as src2_socket  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace as src1_SimpleNamespace  # noqa: E402
from unittest.mock import patch as src2_patch  # noqa: E402

import requests as src1_requests  # noqa: E402

from security_analyzer.core.coverage_tracker import CoverageTracker as src1_CoverageTracker  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src4_CoverageTracker  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src4_ExecutionContext  # noqa: E402
from security_analyzer.core.resource_governor import ResourceLimitExceeded as src4_ResourceLimitExceeded  # noqa: E402
from security_analyzer.core.scope_engine import ScopeDecision as src1_ScopeDecision  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src1_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src2_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src4_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src1_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src2_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src4_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src4_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src4_StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src1_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src2_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src4_WorkspaceManager  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src1_UnifiedEndpointInventory  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src4_UnifiedEndpointInventory  # noqa: E402
from security_analyzer.models.endpoint import EndpointRecord as src4_EndpointRecord  # noqa: E402
from security_analyzer.models.finding import FindingRecord as src1_FindingRecord  # noqa: E402
from security_analyzer.models.finding import FindingRecord as src2_FindingRecord  # noqa: E402
from security_analyzer.models.finding import Severity as src1_Severity  # noqa: E402
from security_analyzer.models.finding import Severity as src2_Severity  # noqa: E402
from security_analyzer.models.finding import Verdict as src1_Verdict  # noqa: E402
from security_analyzer.models.finding import Verdict as src2_Verdict  # noqa: E402
from security_analyzer.scanners.header_exposure_scanner import run_security_review as src4_run_security_review  # noqa: E402
from security_analyzer.verification.poc_replayer import DeterministicPocReplayer as src1_DeterministicPocReplayer  # noqa: E402


def src1__replayer(tmp_path: Path):
    workspace = src1_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://example.com/')
    engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['example.com'], allowed_ports=[443]))
    engine.evaluate_url = lambda url, **kwargs: src1_ScopeDecision(True, url, 'controlled unit-test scope', ('93.184.216.34',))
    coverage = src1_CoverageTracker(workspace)
    inventory = src1_UnifiedEndpointInventory(workspace)
    replayer = src1_DeterministicPocReplayer(workspace=workspace, scope_engine=engine, coverage=coverage, inventory=inventory, auth_manager=None)
    return (workspace, engine, coverage, inventory, replayer)

def src1__response(status: int, body: bytes, content_type: str='application/json', headers=None):
    response = src1_requests.Response()
    response.status_code = status
    response._content = body
    response.headers.update({'Content-Type': content_type})
    if headers:
        response.headers.update(headers)
    response.url = 'https://example.com/resource'
    return response

def src4__ctx(tmp_path: Path, *, governor=None, target='https://example.com/'):
    workspace = src4_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(target)
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['example.com'], allowed_ports=[80, 443]))
    coverage = src4_CoverageTracker(workspace)
    return src4_ExecutionContext(target=target, workspace=workspace, scope_engine=engine, coverage=coverage, config={'timeouts': {'nuclei_sec': 3, 'tls_sec': 2, 'dns_sec': 2, 'http_connect_sec': 2, 'http_read_sec': 2, 'max_redirects': 2}, 'limits': {'max_urls_per_stage': 10, 'max_header_review_endpoints': 5, 'requests_per_host_per_sec': 5}, 'nuclei': {'max_targets': 5, 'rate_limit': 5, 'concurrency': 2, 'bulk_size': 2, 'severities': 'low,medium,high,critical'}, 'scope': {'check_dns': True}}, resource_governor=governor)

def src4__stage(stage_id: str) -> src4_StageDefinition:
    return src4_StageDefinition(stage_id, stage_id, 'analysis')

def src2__workspace(tmp_path: Path) -> src2_WorkspaceManager:
    workspace = src2_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://authorized.example')
    return workspace


def test_cors_header_reflection_is_not_confirmed_without_browser_readability_proof(tmp_path):
    workspace, _, _, _, replayer = src1__replayer(tmp_path)
    response = src1__response(200, b'{"private":"value"}', headers={'Access-Control-Allow-Origin': 'https://untrusted-origin.example', 'Access-Control-Allow-Credentials': 'true'})
    replayer._client_for_identity = lambda _identity: src1_SimpleNamespace(get=lambda *args, **kwargs: response)
    finding = src1_FindingRecord(title='CORS reflection', category='cors_origin_reflection', severity=src1_Severity.HIGH, verdict=src1_Verdict.LIKELY, confidence=0.8, asset_id='asset_1', endpoint_id='endpoint_1')
    outcome = replayer._replay_cors(finding, 'https://example.com/resource', stage_id='evidence_verification')
    assert outcome.verdict == src1_Verdict.NEEDS_HUMAN_REVIEW
    assert outcome.telemetry['requires_browser_validation'] is True
    assert outcome.evidence_record is not None


def test_posture_finding_without_verified_source_is_not_confirmed(tmp_path):
    _, _, _, _, replayer = src1__replayer(tmp_path)
    finding = src1_FindingRecord(title='Missing HSTS', category='missing_strict_transport_security', severity=src1_Severity.MEDIUM, verdict=src1_Verdict.LIKELY, confidence=0.7, asset_id='asset_1', endpoint_id='endpoint_1', metadata={'target_url': 'https://example.com/'})
    outcome = replayer.verify_finding(finding)
    assert outcome.verdict == src1_Verdict.NEEDS_HUMAN_REVIEW
    assert 'provenance' in outcome.reason.lower()


def test_header_review_stops_cleanly_when_request_budget_is_exhausted(tmp_path, monkeypatch):
    ctx = src4__ctx(tmp_path, governor=object())
    inventory = src4_UnifiedEndpointInventory(ctx.workspace)
    inventory.upsert_endpoint(src4_EndpointRecord(endpoint_id='ep_test', url='https://example.com/', canonical_url='https://example.com/', method='GET', scheme='https', hostname='example.com', port=443, path='/', reachable=True))
    inventory.save(stage_id='test')

    class FakeClient:

        def __init__(self, *args, **kwargs):
            pass

        def get(self, *args, **kwargs):
            raise src4_ResourceLimitExceeded('request cap reached')
    monkeypatch.setattr('security_analyzer.scanners.header_exposure_scanner.ScopedHttpClient', FakeClient)
    result = src4_run_security_review(ctx, src4__stage('security_review'))
    assert result.status == src4_StageStatus.PARTIAL
    assert result.metrics['targets_tested'] == 0
    payload = ctx.workspace.read_json('analysis/security_headers.json')
    assert payload['notes']


def test_http_exposure_server_error_is_inconclusive_not_false_positive(tmp_path: Path) -> None:
    import requests

    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
    from security_analyzer.verification.poc_replayer import DeterministicPocReplayer
    workspace = src2__workspace(tmp_path)
    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['authorized.example']))
    coverage = CoverageTracker(workspace)
    inventory = UnifiedEndpointInventory(workspace)
    replayer = DeterministicPocReplayer(workspace=workspace, scope_engine=engine, coverage=coverage, inventory=inventory, auth_manager=None)
    response = requests.Response()
    response.status_code = 503
    response.headers['Content-Type'] = 'text/plain'
    response._content = b'temporarily unavailable'

    class _Client:

        def get(self, *args, **kwargs):
            return response
    replayer._client_for_identity = lambda identity_id: _Client()
    finding = src2_FindingRecord(title='Exposed artifact', category='nuclei:test-template', severity=src2_Severity.HIGH, verdict=src2_Verdict.LIKELY, confidence=0.7, asset_id='asset_1', endpoint_id='ep_1', metadata={'target_url': 'https://authorized.example/openapi.json'})
    with src2_patch('socket.getaddrinfo', return_value=[(src2_socket.AF_INET, src2_socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]):
        outcome = replayer.verify_finding(finding)
    assert outcome.verdict == src2_Verdict.INCONCLUSIVE
    assert outcome.evidence_record is not None


# ============================================================================
# merged from test_stage_10_online_security_checks.py
# ============================================================================
"""Stage 10 - online_security_checks: 4 tests (consolidated from the original per-topic test files)."""

import ssl as src2_ssl  # noqa: E402
import subprocess as src2_subprocess  # noqa: E402
import threading as src2_threading  # noqa: E402
from pathlib import Path as src1_Path  # noqa: E402

import pytest as src2_pytest  # noqa: E402

from security_analyzer.core.resource_governor import ProcessResult as src1_ProcessResult  # noqa: E402
from security_analyzer.core.scope_engine import ScopeDecision as src4_ScopeDecision  # noqa: E402
from security_analyzer.scanners.tls_posture_scanner import _inspect_tls_endpoint as src4__inspect_tls_endpoint  # noqa: E402
from security_analyzer.scanners.tls_posture_scanner import _probe_legacy_protocols as src2__probe_legacy_protocols  # noqa: E402


def src2__make_cert(tmp_path):
    cert, key = (tmp_path / 'c.pem', tmp_path / 'k.pem')
    result = src2_subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=localhost'], capture_output=True)
    if result.returncode != 0:
        src2_pytest.skip('openssl not available')
    return (cert, key)


def _fake_testssl_governor(returncode, items):
    class FakeGovernor:
        commands = []

        def run_process(self, command, *, timeout_sec, **kwargs):
            import json as _json
            self.commands.append(list(command))
            output_path = src1_Path(command[command.index('--jsonfile') + 1])
            output_path.write_text(_json.dumps(items), encoding='utf-8')
            return src1_ProcessResult(command=tuple(command), returncode=returncode, stdout='', stderr='', duration_sec=0.1)
    return FakeGovernor()


def test_testssl_error_exit_code_is_not_accepted_even_if_report_exists(tmp_path, monkeypatch):
    from security_analyzer.scanners import tls_posture_scanner
    monkeypatch.setattr(tls_posture_scanner, 'scanner_binary', lambda _name: '/usr/bin/testssl.sh')
    gov = _fake_testssl_governor(248, [{'id': 'cert_notAfter', 'severity': 'OK', 'finding': 'x'}])
    findings, ok, error = tls_posture_scanner._run_testssl('https://example.com/', proxy_url='http://127.0.0.1:3128', timeout_sec=30, governor=gov, existing_categories=set())
    assert findings == []
    assert ok is False
    assert 'code 248' in error


def test_testssl_finding_count_exit_code_is_accepted(tmp_path, monkeypatch):
    from security_analyzer.scanners import tls_posture_scanner
    monkeypatch.setattr(tls_posture_scanner, 'scanner_binary', lambda _name: '/usr/bin/testssl.sh')
    items = [
        {'id': 'TLS1_3', 'severity': 'OK', 'finding': 'offered with final'},
        {'id': 'BREACH', 'severity': 'HIGH', 'finding': 'potentially vulnerable'},
    ]
    gov = _fake_testssl_governor(19, items)
    findings, ok, error = tls_posture_scanner._run_testssl('https://example.com/', proxy_url='http://127.0.0.1:3128', timeout_sec=30, governor=gov, existing_categories=set())
    assert ok is True and error == ''
    assert [f['category'] for f in findings] == ['testssl_breach']


def test_testssl_lets_proxy_resolve_dns_instead_of_dialing_raw_ips(tmp_path, monkeypatch):
    from security_analyzer.scanners import tls_posture_scanner
    monkeypatch.setattr(tls_posture_scanner, 'scanner_binary', lambda _name: '/usr/bin/testssl.sh')
    gov = _fake_testssl_governor(0, [{'id': 'TLS1_3', 'severity': 'OK', 'finding': 'offered'}])
    tls_posture_scanner._run_testssl('https://example.com/', proxy_url='http://127.0.0.1:3128', timeout_sec=30, governor=gov, existing_categories=set())
    cmd = gov.commands[-1]
    assert cmd[cmd.index('--ip') + 1] == 'proxy'
    assert cmd[cmd.index('--proxy') + 1] == '127.0.0.1:3128'
    assert cmd[-1] == 'example.com:443'


def test_testssl_report_with_only_failed_connects_is_rejected(tmp_path, monkeypatch):
    from security_analyzer.scanners import tls_posture_scanner
    monkeypatch.setattr(tls_posture_scanner, 'scanner_binary', lambda _name: '/usr/bin/testssl.sh')
    items = [
        {'id': 'TLS1_3', 'severity': 'INFO', 'finding': 'Unable to CONNECT via proxy. Fixme: unexpected value'},
        {'id': 'TLS1_2', 'severity': 'INFO', 'finding': 'Unable to CONNECT via proxy. No connection'},
    ]
    gov = _fake_testssl_governor(19, items)
    findings, ok, error = tls_posture_scanner._run_testssl('https://example.com/', proxy_url='http://127.0.0.1:3128', timeout_sec=30, governor=gov, existing_categories=set())
    assert ok is False and findings == []
    assert 'could not connect' in error


def test_probe_reports_supported_not_supported_and_untestable():
    seen = []

    def opener(context):
        seen.append((context.minimum_version, context.maximum_version))
        if context.minimum_version == src2_ssl.TLSVersion.TLSv1:
            return type('Connection', (), {'close': lambda self: None})()
        raise src2_ssl.SSLError('tlsv1 alert protocol version PROTOCOL_VERSION')
    result = src2__probe_legacy_protocols(opener)
    assert result == {'TLSv1': 'supported', 'TLSv1.1': 'not_supported'}
    assert all((minimum == maximum for minimum, maximum in seen))

    def broken(_context):
        raise ConnectionRefusedError()
    assert set(src2__probe_legacy_protocols(broken).values()) == {'untestable'}


def test_probe_flags_a_real_tls10_only_server(tmp_path):
    cert, key = src2__make_cert(tmp_path)
    server_context = src2_ssl.SSLContext(src2_ssl.PROTOCOL_TLS_SERVER)
    try:
        server_context.minimum_version = src2_ssl.TLSVersion.TLSv1
        server_context.maximum_version = src2_ssl.TLSVersion.TLSv1
        server_context.set_ciphers('ALL:@SECLEVEL=0')
        server_context.load_cert_chain(str(cert), str(key))
    except (src2_ssl.SSLError, ValueError):
        src2_pytest.skip('local OpenSSL cannot serve TLS 1.0')
    listener = src2_socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    stop = src2_threading.Event()

    def serve():
        listener.settimeout(0.5)
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except OSError:
                continue
            try:
                secured = server_context.wrap_socket(connection, server_side=True)
                secured.close()
            except Exception:
                connection.close()
    src2_threading.Thread(target=serve, daemon=True).start()

    def opener(context):
        raw = src2_socket.create_connection(('127.0.0.1', port), timeout=3)
        return context.wrap_socket(raw, server_hostname='localhost')
    try:
        result = src2__probe_legacy_protocols(opener)
    finally:
        stop.set()
        listener.close()
    if result['TLSv1'] == 'untestable':
        src2_pytest.skip('local OpenSSL cannot speak TLS 1.0')
    assert result['TLSv1'] == 'supported'
    assert result['TLSv1.1'] == 'not_supported'


def test_tls_timeout_is_not_misclassified_as_invalid_certificate(monkeypatch):
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['example.com']))
    monkeypatch.setattr(engine, 'evaluate_url', lambda url, **kwargs: src4_ScopeDecision(True, url, 'allowed', ('93.184.216.34',)))

    class FakeGovernor:

        def __init__(self):
            self.acquired = 0
            self.released = 0

        def acquire_request(self, url, timeout=None):
            self.acquired += 1

        def remaining_sec(self, requested_timeout=None):
            return 1.0

        def release_request(self):
            self.released += 1
    governor = FakeGovernor()

    class FakeHTTPSConnection:

        def __init__(self, *args, **kwargs):
            self.sock = None
            self.closed = False

        def set_tunnel(self, host, port):
            self.tunnel = (host, port)

        def connect(self):
            raise TimeoutError('test timeout')

        def close(self):
            self.closed = True
    monkeypatch.setattr('security_analyzer.scanners.tls_posture_scanner.http.client.HTTPSConnection', FakeHTTPSConnection)
    result = src4__inspect_tls_endpoint('https://example.com/', engine, timeout_sec=1, governor=governor, proxy_url='http://127.0.0.1:3128')
    assert result['certificate_valid'] is None
    assert 'timed out' in result['certificate_error'].lower()
    assert not any(finding['category'] == 'tls_certificate_invalid' for finding in result['findings'])
    assert governor.acquired == 1
    assert governor.released == 1

def test_header_review_authorizes_passive_get_probes_in_inactive_mode(tmp_path, monkeypatch):
    """Inactive mode explicitly authorizes Stage 12's bounded GET posture probes."""
    from types import SimpleNamespace

    from security_analyzer.runtime import stage_tool_client

    ctx = src4__ctx(tmp_path)
    ctx.config["assessment"] = {"mode": "inactive"}
    inventory = src4_UnifiedEndpointInventory(ctx.workspace)
    inventory.upsert_endpoint(src4_EndpointRecord(
        endpoint_id="ep_invite", url="https://example.com/invite",
        canonical_url="https://example.com/invite", method="GET", scheme="https",
        hostname="example.com", port=443, path="/invite", reachable=True,
    ))
    inventory.upsert_endpoint(src4_EndpointRecord(
        endpoint_id="ep_home", url="https://example.com/",
        canonical_url="https://example.com/", method="GET", scheme="https",
        hostname="example.com", port=443, path="/", reachable=True,
    ))
    inventory.save(stage_id="test")

    class FakeClient:
        calls = []

        def __init__(self, *args, **kwargs):
            pass

        def get(self, url, **kwargs):
            self.calls.append((url, kwargs))
            assert kwargs["allow_state_changing"] is url.endswith("/invite")
            response = src1_requests.Response()
            response.status_code = 200
            response.url = url
            response._content = b"<html>ok</html>"
            response.headers["Content-Type"] = "text/html"
            return response

    class FakeStageToolClient:
        @classmethod
        def from_context(cls, *args, **kwargs):
            return cls()

        def run(self, *args, **kwargs):
            return SimpleNamespace(
                ok=False, reason="Nikto exited with a scanner error", category="failed",
                invocation_id="test-invocation", output_refs=[],
            )

    monkeypatch.setattr(
        "security_analyzer.scanners.header_exposure_scanner.ScopedHttpClient", FakeClient
    )
    monkeypatch.setattr(stage_tool_client.StageToolClient, "from_context", FakeStageToolClient.from_context)

    result = src4_run_security_review(ctx, src4__stage("security_review"))

    assert ctx.config["assessment"]["mode"] == "inactive"
    assert result.status == src4_StageStatus.SUCCESS
    assert result.metrics["targets_authorization_skipped"] == 0
    assert result.metrics["targets_tested"] == 2
    assert result.metrics["targets_skipped"] == 0
    assert result.metrics["cms_optional_failures"] == 1
    assert "failed" not in result.summary.lower()
    from riftavyr_audit.diagnostics import text_signals
    assert text_signals(result.summary) == []
    assert len(FakeClient.calls) == 2
    assert any(url.endswith("/invite") for url, _ in FakeClient.calls)

    payload = ctx.workspace.read_json("analysis/security_headers.json")
    assert payload["authorization_skipped"] == []
    assert payload["endpoints_reviewed"] == 2


def test_domain_enumeration_optional_amass_failure_is_a_note_not_a_blocker(tmp_path):
    import time

    from riftavyr_audit.stage_watcher import BLOCKER, WARNING, evaluate_stage
    from security_analyzer.core.stage_registry import StageResult

    ctx = src4__ctx(tmp_path)
    stage = src4__stage("domain_enumeration")
    snapshot = ctx.coverage.snapshot()
    result = StageResult(
        stage_id="domain_enumeration",
        status=src4_StageStatus.SUCCESS,
        summary="Enumerated 2 in-scope host(s)",
        metrics={
            "targets_total": 2,
            "targets_tested": 2,
            "targets_skipped": 0,
            "enumeration_tools_required": 6,
            "enumeration_tools_optional": ["amass"],
            "enumeration_tools_optional_failed": ["amass"],
        },
    )
    issues = evaluate_stage(
        workspace=ctx.workspace,
        stage_def=stage,
        result=result,
        started_wall=time.time(),
        log_offset=0,
        coverage_before=snapshot,
        coverage_after=snapshot,
        project_root=tmp_path,
    )
    assert not any(issue.severity in {BLOCKER, WARNING} for issue in issues)
    assert "OPTIONAL_ENUMERATOR_ENRICHMENT_GAP" in {issue.code for issue in issues}


def test_security_review_optional_enrichment_and_sampling_are_notes_not_blockers(tmp_path):
    import time

    from riftavyr_audit.stage_watcher import BLOCKER, WARNING, evaluate_stage
    from security_analyzer.core.stage_registry import StageResult

    ctx = src4__ctx(tmp_path)
    stage = src4__stage("security_review")
    snapshot = ctx.coverage.snapshot()
    result = StageResult(
        stage_id="security_review",
        status=src4_StageStatus.SUCCESS,
        summary="Reviewed 10/10 selected endpoint(s); recorded 12 header/CORS/metrics observations",
        metrics={
            "targets_total": 10,
            "targets_tested": 10,
            "targets_skipped": 0,
            "cms_optional_failures": 1,
            "endpoint_candidates_total": 25,
            "endpoint_candidates_reviewed": 10,
            "endpoint_review_limit_applied": True,
        },
    )
    issues = evaluate_stage(
        workspace=ctx.workspace,
        stage_def=stage,
        result=result,
        started_wall=time.time(),
        log_offset=0,
        coverage_before=snapshot,
        coverage_after=snapshot,
        project_root=tmp_path,
    )
    assert not any(issue.severity in {BLOCKER, WARNING} for issue in issues)
    assert {issue.code for issue in issues} >= {
        "OPTIONAL_CMS_ENRICHMENT_GAP",
        "ENDPOINT_REVIEW_SAMPLE_LIMIT",
    }


def test_stage13_testssl_followup_is_narrowly_pipeline_approved():
    from security_analyzer.runtime.stage_tool_client import _PIPELINE_FOLLOWUP_APPROVED

    assert _PIPELINE_FOLLOWUP_APPROVED["online_security_checks"] == frozenset({"testssl.sh"})


def test_stage13_transport_only_partial_is_audited_and_reusable(tmp_path):
    import time

    from riftavyr_audit.stage_watcher import BLOCKER, WARNING, evaluate_stage
    ctx = src4__ctx(tmp_path)
    stage = src4__stage("online_security_checks")
    ctx.workspace.write_json_atomic("analysis/tls_posture.json", {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": "online_security_checks",
        "results": [
            {"url": "https://example.com/", "certificate_valid": True, "certificate_error": ""},
            {"url": "https://slow.example.com/", "certificate_valid": None,
             "certificate_error": "Connection timed out: TimeoutError"},
        ],
        "findings": [],
        "notes": ["https://slow.example.com/: Connection timed out: TimeoutError"],
        "optional_probe_notes": ["https://example.com/: legacy protocol probe unavailable"],
    })
    before = ctx.coverage.snapshot()
    ctx.coverage.record_skipped_check(
        "online_security_checks", "tls_handshake",
        "https://slow.example.com/: Connection timed out: TimeoutError",
    )
    after = ctx.coverage.snapshot()
    result = src1_SimpleNamespace(
        stage_id="online_security_checks",
        status=src4_StageStatus.PARTIAL,
        summary="Inspected 1/2 HTTPS origin(s); 3 finding(s)",
        artifacts=["analysis/tls_posture.json"],
        metrics={
            "targets_total": 2, "targets_tested": 1, "targets_skipped": 1,
            "handshake_failures": 1, "transport_only_partial": True,
        },
        reusable_partial=True,
        error="",
    )
    issues = evaluate_stage(
        workspace=ctx.workspace,
        stage_def=stage,
        result=result,
        started_wall=time.time(),
        log_offset=0,
        coverage_before=before,
        coverage_after=after,
        project_root=tmp_path,
    )
    assert not any(issue.severity in {BLOCKER, WARNING} for issue in issues), [(i.severity, i.code, i.message, i.evidence) for i in issues]
    assert {issue.code for issue in issues} >= {
        "STAGE_PARTIAL_REUSABLE", "TARGETS_SKIPPED", "TLS_ORIGIN_UNREACHABLE",
    }


def test_stage13_non_transport_gap_is_not_reusable(tmp_path):
    from riftavyr_audit.stage_watcher import _is_reusable_tls_partial

    ctx = src4__ctx(tmp_path)
    ctx.workspace.write_json_atomic("analysis/tls_posture.json", {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": "online_security_checks",
        "results": [{"certificate_valid": True},
                    {"certificate_valid": None, "certificate_error": "ScopeViolationError"}],
        "findings": [], "notes": [],
    })
    result = src1_SimpleNamespace(reusable_partial=True)
    metrics = {
        "targets_total": 2, "targets_tested": 1, "targets_skipped": 1,
        "handshake_failures": 1, "transport_only_partial": True,
    }
    assert not _is_reusable_tls_partial(ctx.workspace, "online_security_checks", result, "PARTIAL", metrics)


def test_testssl_followup_command_uses_scope_proxy_and_never_direct_network():
    from security_analyzer.runtime.tool_schemas import _testssl

    argv = _testssl(
        "/usr/bin/testssl.sh", "https://example.com:8443/", {},
        "http://127.0.0.1:3128", {},
    )
    assert argv[argv.index("--proxy") + 1] == "127.0.0.1:3128"
    assert argv[argv.index("--ip") + 1] == "proxy"
    assert argv[argv.index("--nodns") + 1] == "min"
    assert argv[-1] == "example.com:8443"


def test_testssl_followup_rejects_missing_scope_proxy():
    from security_analyzer.runtime.tool_schemas import _testssl

    with src2_pytest.raises(ValueError, match="scope-aware HTTP proxy"):
        _testssl("/usr/bin/testssl.sh", "https://example.com/", {}, None, {})


def test_stage13_followup_approval_is_stage_and_scope_bound():

    from security_analyzer.runtime.stage_tool_client import StageToolClient

    from security_analyzer.agent_runtime.contracts import AgentRole

    class Scope:
        def evaluate_url(self, url, *, check_dns=True):
            return src4_ScopeDecision(
                allowed=url == "https://example.com/",
                normalized_url=url,
                reason="test scope",
                resolved_ips=("93.184.216.34",) if url == "https://example.com/" else (),
            )

    gateway = src1_SimpleNamespace(scope_engine=Scope(), configuration={})
    client = StageToolClient(gateway, stage_id="online_security_checks", role=AgentRole.RECON)
    allowed = asyncio.run(client._pipeline_approval_check({
        "tool_name": "testssl.sh", "target": "https://example.com/",
    }))
    denied = asyncio.run(client._pipeline_approval_check({
        "tool_name": "testssl.sh", "target": "https://outside.example/",
    }))
    assert allowed is None
    assert denied == "pipeline approval target is outside scope"


def test_testssl_findings_exit_code_is_success_only_with_usable_json():
    from security_analyzer.runtime.tool_gateway import _testssl_finding_exit_is_success

    usable = '{"scanResult":[{"target":[{"id":"TLS1_3","severity":"OK","finding":"offered"}]}]}'
    unusable = '[{"id":"TLS1_3","severity":"INFO","finding":"Unable to connect; no connection"}]'
    assert _testssl_finding_exit_is_success("testssl.sh", 19, usable)
    assert not _testssl_finding_exit_is_success("testssl.sh", 248, usable)
    assert not _testssl_finding_exit_is_success("testssl.sh", 19, unusable)
    assert not _testssl_finding_exit_is_success("nuclei", 19, usable)


# ============================================================================
# Merged from legacy tests/test_22_stage13_threat_model_stage14_nuclei.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_13_threat_model_planning__14_nuclei_assessment.py
# ==========================================================================
# ============================================================================
# merged from test_stage_13_threat_model_planning.py
# ============================================================================
"""Stage 13 - threat_model_planning: 4 tests (consolidated from the original per-topic test files)."""

import asyncio  # noqa: E402
import json  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.core.stage_registry import StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.intelligence.context_budget import ContextBudget  # noqa: E402
from security_analyzer.intelligence.llm_logger import LLMRequestLogger  # noqa: E402
from security_analyzer.intelligence.threat_model_stage import run_threat_model_planning  # noqa: E402


class Scope:
    def __init__(self):
        self.checked = []

    def enforce_url(self, url, *, check_dns=True):
        self.checked.append((url, check_dns))
        if "outside.example" in url:
            raise ValueError("out of scope")


def test_hypotheses_are_ranked_and_never_verified(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", "scan1")
    workspace.write_json_atomic("inventory/unified_endpoints.json", {"endpoints": [
        {"canonical_url": "https://example.test/api/users/42?token=secret", "hostname": "example.test",
         "path": "/api/users/42", "method": "GET", "query_param_names": ["record_id"]},
        {"canonical_url": "https://example.test/login", "hostname": "example.test",
         "path": "/login", "method": "POST"},
    ]})
    context = SimpleNamespace(
        workspace=workspace, target="https://example.test",
        config={"scan_mode": "quick"},
    )
    result = run_threat_model_planning(context, SimpleNamespace(stage_id="threat_model_planning"))
    data = workspace.read_json("analysis/threat_model.json")
    assert result.status == StageStatus.SUCCESS
    assert data["status"] == "hypothesis_only"
    assert data["hypotheses"][0]["rank"] == 1
    assert all(item["verified"] is False for item in data["hypotheses"])
    assert "secret" not in json.dumps(data)
    assert workspace.read_json("analysis/agent_plan.json")["tasks"]


def test_context_budget_keeps_priority_sections():
    budget = ContextBudget(context_window_tokens=120, reserved_output_tokens=20,
                           safety_margin_tokens=10)
    fitted = budget.fit_sections(
        {"system": "scope rules", "objective": "review endpoint", "low": "x" * 1000},
        priority=("system", "objective", "low"),
    )
    assert fitted["system"] == "scope rules"
    assert fitted["objective"] == "review endpoint"
    assert "low" in fitted and "truncated" in fitted["low"]
    assert budget.usage(fitted)["estimated_input_tokens"] <= budget.input_limit_tokens


def test_tracked_llm_response_never_persists_prompt_or_completion(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", "scan1")
    logger = LLMRequestLogger(workspace)

    logger.record(agent_id="api-agent", provider="fake", model="test-model",
                  outcome="success", duration_ms=3, input_tokens=12, output_tokens=7)
    raw = workspace.resolve_path("agent_runtime/llm_requests.jsonl").read_text(encoding="utf-8")
    assert "PRIVATE_COMPLETION" not in raw and "PRIVATE_PROMPT" not in raw
    event = json.loads(raw)
    assert event["input_tokens"] == 12 and event["output_tokens"] == 7
    assert event["cost_usd"] is None
    assert logger.usage_summary()["calls"] == 1


def test_threat_model_filters_out_of_scope_and_non_http_endpoints(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", "scan-scope")
    workspace.write_json_atomic("inventory/unified_endpoints.json", {"endpoints": [
        {"canonical_url": "https://example.test/api/users/1", "method": "GET"},
        {"canonical_url": "https://outside.example/admin", "method": "POST"},
        {"canonical_url": "javascript:alert(1)", "method": "GET"},
        {"canonical_url": "https://example.test/api", "method": "TRACE"},
    ]})
    scope = Scope()
    ctx = SimpleNamespace(workspace=workspace, target="https://example.test",
                          config={"scan_mode": "standard"}, scope_engine=scope)
    result = run_threat_model_planning(ctx, SimpleNamespace(stage_id="threat_model_planning"))
    model = workspace.read_json("analysis/threat_model.json")
    assert result.status in {StageStatus.SUCCESS, StageStatus.PARTIAL}
    assert all("outside.example" not in row["endpoint"] for row in model["hypotheses"])
    assert all("javascript:" not in row["endpoint"] for row in model["hypotheses"])
    assert result.metrics["endpoints_rejected_out_of_scope"] == 1
    assert result.metrics["endpoints_rejected_invalid"] == 2


# ============================================================================
# merged from test_stage_14_nuclei_assessment.py
# ============================================================================
"""Stage 14 - nuclei_assessment: 14 tests (consolidated from the original per-topic test files)."""

import json as src2_json  # noqa: E402
import json as src4_json  # noqa: E402
from pathlib import Path  # noqa: E402

from security_analyzer.core.coverage_tracker import CoverageTracker as src2_CoverageTracker  # noqa: E402
from security_analyzer.core.nuclei_templates import resolve_nuclei_templates  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src2_ExecutionContext  # noqa: E402
from security_analyzer.core.resource_governor import ProcessResult as src4_ProcessResult  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src2_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src1_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src2_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src1_StageStatus  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src2_StageStatus  # noqa: E402
from security_analyzer.scanners import parse_nuclei_jsonl as src2_parse_nuclei_jsonl  # noqa: E402
from security_analyzer.scanners.nuclei_runner import _redact_url as src4__redact_url  # noqa: E402
from security_analyzer.scanners.nuclei_runner import _validated_local_proxy as src4__validated_local_proxy  # noqa: E402
from security_analyzer.scanners.nuclei_runner import parse_nuclei_jsonl as src4_parse_nuclei_jsonl  # noqa: E402
from security_analyzer.scanners.nuclei_runner import run_nuclei_assessment as src2_run_nuclei_assessment  # noqa: E402
from security_analyzer.scanners.nuclei_runner import run_nuclei_assessment as src4_run_nuclei_assessment  # noqa: E402


class src4__FakeGovernor:

    def __init__(self, result=None):
        self.result = result
        self.calls = []

    def run_process(self, command, *, timeout_sec, **kwargs):
        self.calls.append((list(command), timeout_sec))
        return self.result


def test_nuclei_yaml_flag_cannot_enable_scanning_without_runtime_proxy(tmp_path, monkeypatch):
    monkeypatch.delenv('SECURITY_ANALYZER_PROXY', raising=False)
    monkeypatch.delenv('SECURITY_ANALYZER_EGRESS_ENFORCED', raising=False)
    workspace = src2_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://authorized.test')
    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['authorized.test']))
    coverage = src2_CoverageTracker(workspace)
    ctx = src2_ExecutionContext(target='https://authorized.test/', workspace=workspace, scope_engine=engine, coverage=coverage, config={'nuclei': {'egress_enforced': True}})
    monkeypatch.setattr('security_analyzer.scanners.nuclei_runner.scanner_binary', lambda _: '/usr/bin/nuclei')
    result = src2_run_nuclei_assessment(ctx, src2_StageDefinition('nuclei_assessment', 'Nuclei', 'analysis'))
    assert result.status == src2_StageStatus.PARTIAL
    assert 'proxy is not configured' in result.summary
    assert workspace.read_json('analysis/nuclei_findings.json')['targets_scanned'] == []


def test_nuclei_jsonl_parser_and_missing_binary_skip(tmp_path: Path) -> None:
    sample_jsonl = [src2_json.dumps({'template-id': 'exposed-env', 'host': 'https://example.com', 'matched-at': 'https://example.com/.env', 'info': {'name': 'Exposed .env File', 'severity': 'high', 'tags': ['exposure']}})]
    parsed = src2_parse_nuclei_jsonl(sample_jsonl, {'https://example.com/.env': 'ep_12345'})
    assert len(parsed) == 1
    assert parsed[0]['severity'] == 'HIGH'
    assert parsed[0]['endpoint_id'] == 'ep_12345'
    ws = src2_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://example.com')
    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['example.com']))
    cov = src2_CoverageTracker(ws)
    ctx = src2_ExecutionContext(target='https://example.com', workspace=ws, scope_engine=engine, coverage=cov, config={})
    nuc_def = next(s for s in src2_STAGE_DEFINITIONS if s.stage_id == 'nuclei_assessment')
    with src2_patch('security_analyzer.scanners.nuclei_runner.scanner_binary', return_value=None):
        res = src2_run_nuclei_assessment(ctx, nuc_def)
    assert res.status == src2_StageStatus.SKIPPED


def test_generic_http_200_does_not_confirm_nuclei_template_match(tmp_path):
    _, _, _, _, replayer = src1__replayer(tmp_path)
    response = src1__response(200, b'ordinary page', 'text/html')
    replayer._client_for_identity = lambda _identity: src1_SimpleNamespace(get=lambda *args, **kwargs: response)
    finding = src1_FindingRecord(title='Scanner candidate', category='nuclei_template_match', severity=src1_Severity.MEDIUM, verdict=src1_Verdict.LIKELY, confidence=0.7, asset_id='asset_1', endpoint_id='endpoint_1')
    outcome = replayer._replay_http_exposure(finding, 'https://example.com/resource', stage_id='evidence_verification')
    assert outcome.verdict == src1_Verdict.NEEDS_HUMAN_REVIEW


def test_nuclei_persists_sanitized_jsonl_events_before_timeout(tmp_path, monkeypatch):
    import json

    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.scanners.nuclei_runner import run_nuclei_assessment
    workspace = src1_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://example.com/')
    engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['example.com'], allowed_ports=[443]))
    engine.evaluate_url = lambda url, **kwargs: src1_ScopeDecision(True, url, 'unit scope', ('93.184.216.34',))
    coverage = src1_CoverageTracker(workspace)

    class StreamingGovernor:

        def run_process(self, command, *, timeout_sec, stdout_line_callback, **kwargs):
            stdout_line_callback(json.dumps({'template-id': 'test-template', 'matched-at': 'https://example.com/', 'ip': '93.184.216.34', 'info': {'name': 'Test match', 'severity': 'medium', 'tags': ['safe']}, 'request': 'Authorization: Bearer must-not-be-persisted'}))
            return src1_ProcessResult(command=tuple(command), returncode=124, stdout='', stderr='partial scan', duration_sec=1, timed_out=True)
    ctx = ExecutionContext(target='https://example.com/', workspace=workspace, scope_engine=engine, coverage=coverage, config={'timeouts': {'nuclei_sec': 3}, 'limits': {'max_urls_per_stage': 10, 'requests_per_host_per_sec': 5}, 'nuclei': {'max_targets': 5, 'rate_limit': 5, 'concurrency': 2, 'bulk_size': 2, 'severities': 'low,medium,high,critical', 'inactivity_timeout_sec': 1}}, resource_governor=StreamingGovernor())
    monkeypatch.setattr('security_analyzer.scanners.nuclei_runner.scanner_binary', lambda _name: '/usr/bin/nuclei')
    monkeypatch.setenv('SECURITY_ANALYZER_PROXY', 'http://127.0.0.1:3128')
    monkeypatch.setenv('SECURITY_ANALYZER_EGRESS_ENFORCED', '1')
    result = run_nuclei_assessment(ctx, src1_StageDefinition('nuclei_assessment', 'Nuclei', 'analysis'))
    event_file = workspace.resolve_path('analysis/nuclei_events.jsonl')
    assert result.status == src1_StageStatus.PARTIAL
    assert event_file.is_file()
    event = json.loads(event_file.read_text(encoding='utf-8').splitlines()[0])
    assert event['template_id'] == 'test-template'
    assert 'request' not in event
    assert 'must-not-be-persisted' not in event_file.read_text(encoding='utf-8')


def test_nuclei_rejects_non_loopback_proxy():
    assert src4__validated_local_proxy('http://127.0.0.1:3128')
    assert src4__validated_local_proxy('http://localhost:3128')
    assert not src4__validated_local_proxy('http://proxy.example.net:3128')
    assert not src4__validated_local_proxy('https://127.0.0.1:3128')
    assert not src4__validated_local_proxy('http://user:pass@127.0.0.1:3128')


def test_nuclei_timeout_is_partial_and_does_not_claim_targets_tested(tmp_path, monkeypatch):
    fake_governor = src4__FakeGovernor(src4_ProcessResult(command=('nuclei',), returncode=124, stdout='', stderr='', duration_sec=3.0, timed_out=True))
    ctx = src4__ctx(tmp_path, governor=fake_governor)
    monkeypatch.setattr('security_analyzer.scanners.nuclei_runner.scanner_binary', lambda _: '/usr/bin/nuclei')
    monkeypatch.setenv('SECURITY_ANALYZER_PROXY', 'http://127.0.0.1:3128')
    monkeypatch.setenv('SECURITY_ANALYZER_EGRESS_ENFORCED', '1')
    monkeypatch.setattr(ctx.scope_engine, 'evaluate_url', lambda url, **kwargs: src4_ScopeDecision(True, url, 'test scope', ('93.184.216.34',)))
    result = src4_run_nuclei_assessment(ctx, src4__stage('nuclei_assessment'))
    assert result.status == src4_StageStatus.PARTIAL
    assert result.metrics['targets_tested'] == 0
    assert result.metrics['targets_skipped'] == 1
    artifact = ctx.workspace.read_json('analysis/nuclei_findings.json')
    assert artifact['execution']['timeout'] is True
    assert fake_governor.calls


def test_nuclei_url_redaction_removes_credentials_and_sensitive_query_values():
    safe = src4__redact_url('https://user:password@example.com/api?access_token=secret&page=2')
    assert safe == 'https://example.com/api?access_token=%5BREDACTED%5D&page=2'
    assert 'password' not in safe
    assert 'secret' not in safe
    path_safe = src4__redact_url('https://example.com/users/alice%40example.com/abcdefghijk.abcdefghijk.abcdefghijk')
    assert 'alice' not in path_safe
    assert 'abcdefghijk' not in path_safe


def test_nuclei_parser_omits_raw_request_and_redacts_bearer_tokens():
    raw = src4_json.dumps({'template-id': 'sample', 'host': 'https://example.com/', 'matched-at': 'https://example.com/path?token=secret-value', 'request': 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz', 'response': 'Set-Cookie: session=private-session', 'info': {'name': 'Sample', 'severity': 'high', 'tags': ['exposure']}})
    parsed = src4_parse_nuclei_jsonl(raw)
    assert len(parsed) == 1
    serialized = src4_json.dumps(parsed)
    assert 'secret-value' not in serialized
    assert 'abcdefghijklmnopqrstuvwxyz' not in serialized
    assert 'private-session' not in serialized
    assert 'request' not in parsed[0]
    assert 'response' not in parsed[0]


def test_nuclei_finding_preserves_matched_location_and_template_provenance() -> None:
    from security_analyzer.verification.finding_deduplicator import FindingDeduplicator
    findings = FindingDeduplicator().collect_and_deduplicate({'analysis/nuclei_findings.json': {'findings': [{'title': 'Potential exposed panel', 'category': 'nuclei_template_match', 'severity': 'MEDIUM', 'location': 'https://authorized.example/admin/panel', 'template_id': 'exposed-panel', 'matcher_name': 'status-code'}]}})
    assert len(findings) == 1
    assert findings[0].metadata['target_url'] == 'https://authorized.example/admin/panel'
    assert findings[0].metadata['template_id'] == 'exposed-panel'
    assert findings[0].metadata['source_artifact'] == 'analysis/nuclei_findings.json'


def test_resolves_templates_from_standard_home_location(tmp_path, monkeypatch):
    home = tmp_path / "home"
    templates = home / ".local" / "nuclei-templates"
    templates.mkdir(parents=True)
    (templates / "example.yaml").write_text("id: example\\n", encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.delenv("NUCLEI_TEMPLATES_DIR", raising=False)

    assert resolve_nuclei_templates({}, project_root=tmp_path) == templates.resolve()


def test_explicit_invalid_directory_does_not_silently_fallback(tmp_path, monkeypatch):
    home_templates = tmp_path / "home" / "nuclei-templates"
    home_templates.mkdir(parents=True)
    (home_templates / "example.yaml").write_text("id: example\\n", encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path / "home")
    monkeypatch.delenv("NUCLEI_TEMPLATES_DIR", raising=False)

    result = resolve_nuclei_templates(
        {"templates_dir": "missing-templates"},
        project_root=tmp_path,
    )
    assert result is None


def test_ignores_non_template_files(tmp_path, monkeypatch):
    home = tmp_path / "home"
    templates = home / "nuclei-templates"
    templates.mkdir(parents=True)
    (templates / "README.md").write_text("not a template", encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.delenv("NUCLEI_TEMPLATES_DIR", raising=False)

    assert resolve_nuclei_templates({}, project_root=tmp_path) is None


def test_resolves_environment_override(tmp_path, monkeypatch):
    templates = tmp_path / "custom-templates"
    templates.mkdir()
    (templates / "custom.yml").write_text("id: custom\\n", encoding="utf-8")
    monkeypatch.delenv("NUCLEI_TEMPLATES_DIR", raising=False)
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(templates))

    assert resolve_nuclei_templates({}, project_root=tmp_path) == templates.resolve()


def test_resolves_relative_config_from_project_root(tmp_path, monkeypatch):
    templates = tmp_path / "vendor" / "nuclei"
    templates.mkdir(parents=True)
    (templates / "custom.yaml").write_text("id: custom\\n", encoding="utf-8")
    monkeypatch.delenv("NUCLEI_TEMPLATES_DIR", raising=False)

    assert resolve_nuclei_templates(
        {"templates_dir": "vendor/nuclei"},
        project_root=tmp_path,
    ) == templates.resolve()
