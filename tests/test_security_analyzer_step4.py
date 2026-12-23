"""Security Analyzer step 4: preflight and domain enumeration stages.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_10_stage01_preflight_stage02_domain_enumeration.py
- tests/test_11_stage02_enumeration_hardening_followups.py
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
# Source section 1/3: test_stage2_enumeration_hardening.py
# ==========================================================================
import json  # noqa: E402
from types import SimpleNamespace as SimpleNamespace__11_stage02_enumeration_har  # noqa: E402

from security_analyzer.runtime.tool_schemas import default_tool_specs  # noqa: E402

from security_analyzer.discovery.domain_enumeration import (  # noqa: E402
    _REQUIRED_ENUMERATORS,
    _enumeration_tools_complete,
    _run_crtsh,
    _run_theharvester,
)

# ============================================================================
# Merged from legacy tests/test_10_stage01_preflight_stage02_domain_enumeration.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_01_preflight_scope_lock__02_domain_enumeration.py
# ==========================================================================
# ============================================================================
# merged from test_stage_01_preflight_scope_lock.py
# ============================================================================
"""Stage 01 - preflight_scope_lock: 35 tests (consolidated from the original per-topic test files)."""

import socket  # noqa: E402
import socket as src1_socket  # noqa: E402
import socket as src2_socket  # noqa: E402
import socket as src3_socket  # noqa: E402
import stat as src2_stat  # noqa: E402
import sys as src1_sys  # noqa: E402
import sys as src6_sys  # noqa: E402
import threading as src2_threading  # noqa: E402
from http.server import BaseHTTPRequestHandler as src2_BaseHTTPRequestHandler  # noqa: E402
from http.server import ThreadingHTTPServer as src2_ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest.mock import patch  # noqa: E402
from unittest.mock import patch as src1_patch  # noqa: E402
from unittest.mock import patch as src2_patch  # noqa: E402
from unittest.mock import patch as src3_patch  # noqa: E402

import pytest as src1_pytest  # noqa: E402
import pytest as src4_pytest  # noqa: E402
import pytest as src6_pytest  # noqa: E402
import requests as src2_requests  # noqa: E402
from security_analyzer.authentication.identity_context import IdentityContext as src1_IdentityContext  # noqa: E402
from security_analyzer.authentication.identity_context import IdentityProfile as src1_IdentityProfile  # noqa: E402
from security_analyzer.utils.http_client import ScopedHttpClient as src1_ScopedHttpClient  # noqa: E402

from security_analyzer.core.config_validation import validate_settings as src4_validate_settings  # noqa: E402
from security_analyzer.core.config_validation import validate_settings as src6_validate_settings  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src1_CoverageTracker  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src4_CoverageTracker  # noqa: E402
from security_analyzer.core.dependency_manager import DependencyManager as src2_DependencyManager  # noqa: E402
from security_analyzer.core.dependency_manager import DependencyManager as src6_DependencyManager  # noqa: E402
from security_analyzer.core.exceptions import ConfigurationError as src4_ConfigurationError  # noqa: E402
from security_analyzer.core.exceptions import ConfigurationError as src6_ConfigurationError  # noqa: E402
from security_analyzer.core.exceptions import ScopeViolationError as src1_ScopeViolationError  # noqa: E402
from security_analyzer.core.exceptions import WorkspaceBoundaryError as src1_WorkspaceBoundaryError  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src1_ExecutionContext  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src4_ExecutionContext  # noqa: E402
from security_analyzer.core.preflight import run_preflight_scope_lock  # noqa: E402
from security_analyzer.core.resource_governor import ResourceGovernor as src1_ResourceGovernor  # noqa: E402
from security_analyzer.core.resource_governor import ResourceGovernor as src6_ResourceGovernor  # noqa: E402
from security_analyzer.core.resource_governor import ResourceLimitExceeded as src6_ResourceLimitExceeded  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src1_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src2_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src3_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src4_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src1_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src2_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src3_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src4_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import DEFAULT_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src1_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src4_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src1_StageStatus  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src4_StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src1_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src4_WorkspaceManager  # noqa: E402
from security_analyzer.discovery.domain_enumeration import run_domain_enumeration as src1_run_domain_enumeration  # noqa: E402
from security_analyzer.egress_proxy import ScopedProxyHandler as src2_ScopedProxyHandler  # noqa: E402
from security_analyzer.egress_proxy import ScopedProxyServer as src2_ScopedProxyServer  # noqa: E402
from security_analyzer.scanners.nuclei_runner import run_nuclei_assessment as src1_run_nuclei_assessment  # noqa: E402
from security_analyzer.scanners.nuclei_runner import run_nuclei_assessment as src4_run_nuclei_assessment  # noqa: E402
from security_analyzer.scanners.tls_posture_scanner import _inspect_tls_endpoint as src1__inspect_tls_endpoint  # noqa: E402
from security_analyzer.utils.redaction import scrub_text  # noqa: E402


class src2__OriginHandler(src2_BaseHTTPRequestHandler):
    request_count = 0

    def do_GET(self):
        type(self).request_count += 1
        body = b'origin-ok'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass

def src2__start_servers():
    origin = src2_ThreadingHTTPServer(('127.0.0.1', 0), src2__OriginHandler)
    src2__OriginHandler.request_count = 0
    origin_thread = src2_threading.Thread(target=origin.serve_forever, daemon=True)
    origin_thread.start()
    port = origin.server_address[1]
    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['authorized.test'], allowed_ports=[port], excluded_paths=['/private'], allow_private_ips=True))
    handler = type('TestScopedProxyHandler', (src2_ScopedProxyHandler,), {'scope_engine': engine})
    proxy = src2_ScopedProxyServer(('127.0.0.1', 0), handler)
    proxy_thread = src2_threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()
    return (origin, proxy, port)

def src2__close_servers(origin, proxy):
    proxy.shutdown()
    proxy.server_close()
    origin.shutdown()
    origin.server_close()

def src3__resolve_to(ip: str):
    return [(src3_socket.AF_INET, src3_socket.SOCK_STREAM, 6, '', (ip, 443))]

def src4__ctx(tmp_path: Path, *, governor=None, target='https://example.com/'):
    workspace = src4_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan(target)
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['example.com'], allowed_ports=[80, 443]))
    coverage = src4_CoverageTracker(workspace)
    return src4_ExecutionContext(target=target, workspace=workspace, scope_engine=engine, coverage=coverage, config={'timeouts': {'nuclei_sec': 3, 'tls_sec': 2, 'dns_sec': 2, 'http_connect_sec': 2, 'http_read_sec': 2, 'max_redirects': 2}, 'limits': {'max_urls_per_stage': 10, 'max_header_review_endpoints': 5, 'requests_per_host_per_sec': 5}, 'nuclei': {'max_targets': 5, 'rate_limit': 5, 'concurrency': 2, 'bulk_size': 2, 'severities': 'low,medium,high,critical'}, 'scope': {'check_dns': True}}, resource_governor=governor)

def src4__stage(stage_id: str) -> src4_StageDefinition:
    return src4_StageDefinition(stage_id, stage_id, 'analysis')

ROOT = Path(__file__).resolve().parents[1]

def _engine() -> ScopeEngine:
    return ScopeEngine(ScopePolicy(allowed_domains=["target.example"]))

def _no_dns(*_args, **_kwargs):
    raise socket.gaierror(-2, "Name or service not known")


def test_scope_hardening_credentials_and_path_boundaries() -> None:
    policy = src1_ScopePolicy(allowed_domains=['authorized.example'], excluded_paths=['/admin'], allow_private_ips=False)
    engine = src1_ScopeEngine(policy)
    assert engine.evaluate_url('https://authorized.example/').allowed is True
    assert engine.evaluate_url('https://sub.authorized.example/api').allowed is True
    assert engine.evaluate_url('https://evil-authorized.example/').allowed is False
    cred_decision = engine.evaluate_url('https://user:pass@authorized.example/private')
    assert cred_decision.allowed is False
    assert 'credentials' in cred_decision.reason.lower()
    assert engine.evaluate_url('https://authorized.example/admin').allowed is False
    assert engine.evaluate_url('https://authorized.example/admin/users').allowed is False
    assert engine.evaluate_url('https://authorized.example/administrator').allowed is True
    spoof = engine.evaluate_url('https://evil.example/api', headers={'Host': 'authorized.example'})
    assert spoof.allowed is False


def test_private_multicast_reserved_and_dns_blocking_across_all_paths(tmp_path: Path) -> None:
    private_ok_engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['lab.example'], allow_private_ips=True))
    for bad_ip in ('224.0.0.1', '0.0.0.0', '240.0.0.1'):  # noqa: S104
        with src1_patch('socket.getaddrinfo', return_value=[(src1_socket.AF_INET, src1_socket.SOCK_STREAM, 6, '', (bad_ip, 443))]):
            dec = private_ok_engine.evaluate_url('https://lab.example/', check_dns=True)
            assert dec.allowed is False
    strict_engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['target.example'], allow_private_ips=False))
    ws = src1_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://target.example')
    cov = src1_CoverageTracker(ws)
    with src1_patch('socket.getaddrinfo', return_value=[(src1_socket.AF_INET, src1_socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))]):
        anon_client = src1_ScopedHttpClient(strict_engine, cov)
        with src1_pytest.raises(src1_ScopeViolationError):
            anon_client.get('https://target.example/api')
        auth_ctx = src1_IdentityContext(src1_IdentityProfile(identity_id='user_a', role='user', auth_method='bearer_token', token='tok_123'))
        auth_client = auth_ctx.create_http_client(strict_engine, cov)
        with src1_pytest.raises(src1_ScopeViolationError):
            auth_client.get('https://target.example/api')
        with src1_pytest.raises(src1_ScopeViolationError):
            src1__inspect_tls_endpoint('https://target.example/', strict_engine)
        ctx = src1_ExecutionContext(target='https://target.example/', workspace=ws, scope_engine=strict_engine, coverage=cov, config={})
        with src1_pytest.raises(src1_ScopeViolationError):
            src1_run_domain_enumeration(ctx, src1_StageDefinition('domain_enumeration', 'Domain Enum', 'discovery'))
        with src1_patch('security_analyzer.scanners.nuclei_runner.scanner_binary', return_value='/usr/bin/nuclei'):
            res = src1_run_nuclei_assessment(ctx, src1_StageDefinition('nuclei_assessment', 'Nuclei', 'analysis'))
            assert res.status == src1_StageStatus.PARTIAL
            assert ws.read_json('analysis/nuclei_findings.json')['targets_scanned'] == []


def test_workspace_enforces_single_output_folder(tmp_path: Path) -> None:
    ws = src1_WorkspaceManager(project_root=tmp_path)
    scan_dir = ws.init_scan('https://authorized.example')
    assert scan_dir.parent == (tmp_path / 'output').resolve()
    with src1_pytest.raises(src1_WorkspaceBoundaryError):
        ws.resolve_path('../escape.json')


def test_enforce_url_requires_dns_and_blocks_ipv4_mapped_loopback() -> None:
    engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['target.example'], allow_private_ips=False))
    assert engine.evaluate_url('https://target.example/').allowed is True
    with src1_patch('socket.getaddrinfo', return_value=[(src1_socket.AF_INET, src1_socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))]):  # noqa: SIM117
        with src1_pytest.raises(src1_ScopeViolationError):
            engine.enforce_url('https://target.example/')
    mapped = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['::ffff:127.0.0.1'], allow_private_ips=False))
    decision = mapped.evaluate_url('https://[::ffff:127.0.0.1]/', check_dns=True)
    assert decision.allowed is False


def test_proxy_uses_scope_validated_ip_for_authorized_hostname():
    origin, proxy, origin_port = src2__start_servers()
    original_getaddrinfo = src2_socket.getaddrinfo

    def resolve(host, port, *args, **kwargs):
        if host == 'authorized.test':
            return original_getaddrinfo('127.0.0.1', port, *args, **kwargs)
        return original_getaddrinfo(host, port, *args, **kwargs)
    try:
        with src2_patch('socket.getaddrinfo', side_effect=resolve):
            session = src2_requests.Session()
            session.trust_env = False
            response = session.get(f'http://authorized.test:{origin_port}/ok', proxies={'http': f'http://127.0.0.1:{proxy.server_address[1]}'}, timeout=3)
        assert response.status_code == 200
        assert response.content == b'origin-ok'
        assert src2__OriginHandler.request_count == 1
    finally:
        src2__close_servers(origin, proxy)


def test_proxy_denies_out_of_scope_host_and_excluded_path_before_origin_request():
    origin, proxy, origin_port = src2__start_servers()
    proxy_url = f'http://127.0.0.1:{proxy.server_address[1]}'
    try:
        for url in (f'http://outside.test:{origin_port}/ok', f'http://authorized.test:{origin_port}/private/secret'):
            session = src2_requests.Session()
            session.trust_env = False
            response = session.get(url, proxies={'http': proxy_url}, timeout=3)
            assert response.status_code == 403
        assert src2__OriginHandler.request_count == 0
    finally:
        src2__close_servers(origin, proxy)


def test_hostname_resolving_to_private_ip_is_blocked_when_dns_check_on():
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['target.example'], allow_private_ips=False))
    for ip in ('127.0.0.1', '10.0.0.5', '192.168.1.10'):
        with src3_patch('socket.getaddrinfo', return_value=src3__resolve_to(ip)):
            assert engine.evaluate_url('https://target.example/', check_dns=True).allowed is False


def test_special_addresses_blocked_even_when_private_ips_allowed():
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['lab.example'], allow_private_ips=True))
    for ip in ('0.0.0.0', '224.0.0.1', '240.0.0.1'):  # noqa: S104
        with src3_patch('socket.getaddrinfo', return_value=src3__resolve_to(ip)):
            assert engine.evaluate_url('https://lab.example/', check_dns=True).allowed is False


def test_out_of_scope_domain_is_blocked():
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['target.example']))
    assert engine.evaluate_url('https://evil.example/').allowed is False


def test_governor_cancel_kills_child_process():
    import threading
    import time
    governor = src1_ResourceGovernor({})
    threading.Timer(0.3, governor.cancel).start()
    started = time.monotonic()
    result = governor.run_process(['sleep', '20'], timeout_sec=30)
    assert time.monotonic() - started < 20 and result.returncode != 0


def test_settings_merge_step3_resource_defaults():
    cfg = src6_validate_settings({'limits': {'max_total_requests': 50}})
    assert cfg['limits']['max_total_requests'] == 50
    assert cfg['limits']['max_concurrent_requests'] == 10
    assert cfg['timeouts']['nuclei_sec'] == 300


@src6_pytest.mark.parametrize('settings', [{'limits': {'max_total_requests': 0}}, {'limits': {'requests_per_host_per_sec': -1}}, {'limits': {'max_concurrent_processes': 0}}, {'timeouts': {'nuclei_sec': -1}}, {'nuclei': {'concurrency': 30, 'rate_limit': 10}}])
def test_invalid_resource_settings_are_rejected(settings):
    with src6_pytest.raises(src6_ConfigurationError):
        src6_validate_settings(settings)


def test_dependency_profiles_reject_unknown_profile():
    with src6_pytest.raises(ValueError):
        src6_DependencyManager().inspect_all('unrecognized')


def test_request_budget_is_scan_wide():
    governor = src6_ResourceGovernor({'max_total_requests': 1, 'requests_per_host_per_sec': 1000, 'max_concurrent_requests': 1})
    governor.acquire_request('https://example.test/')
    governor.release_request()
    with src6_pytest.raises(src6_ResourceLimitExceeded):
        governor.acquire_request('https://example.test/')


def test_process_output_is_bounded():
    governor = src6_ResourceGovernor({'max_concurrent_processes': 1, 'max_process_output_bytes': 128})
    result = governor.run_process(['/bin/sh', '-c', "printf '%1000s' x"], timeout_sec=5)
    assert result.output_truncated is True
    assert len(result.stdout.encode()) <= 128
    assert result.returncode == 125


def test_process_timeout_terminates_process():
    governor = src6_ResourceGovernor({'max_concurrent_processes': 1})
    result = governor.run_process([src6_sys.executable, '-c', 'import time; time.sleep(5)'], timeout_sec=0.2)
    assert result.timed_out is True
    assert result.returncode == 124


def test_resource_governor_rejects_non_finite_limits():
    for value in (float('nan'), float('inf'), float('-inf')):
        with src1_pytest.raises(ValueError):
            src1_ResourceGovernor({'requests_per_host_per_sec': value})


def test_resource_governor_streams_stdout_lines_before_exit():
    governor = src1_ResourceGovernor({'max_concurrent_processes': 1})
    lines: list[str] = []
    result = governor.run_process(['/bin/sh', '-c', "printf 'first\\n'; sleep 0.1; printf 'second\\n'"], timeout_sec=3, inactivity_timeout_sec=2, stdout_line_callback=lines.append)
    assert result.returncode == 0
    assert lines == ['first', 'second']
    assert result.cancelled is False
    assert result.inactivity_timed_out is False


def test_resource_governor_inactivity_watchdog_terminates_quiet_process():
    governor = src1_ResourceGovernor({'max_concurrent_processes': 1})
    result = governor.run_process(['/bin/sh', '-c', 'sleep 2'], timeout_sec=4, inactivity_timeout_sec=0.15)
    assert result.inactivity_timed_out is True
    assert result.returncode == 126


def test_resource_governor_caps_combined_stdout_and_stderr():
    governor = src1_ResourceGovernor({'max_concurrent_processes': 1, 'max_process_output_bytes': 128})
    result = governor.run_process(['/bin/sh', '-c', "printf '%1000s' x; printf '%1000s' y >&2"], timeout_sec=3)
    assert result.output_truncated is True
    assert len(result.stdout.encode()) + len(result.stderr.encode()) <= 128
    assert result.returncode == 125


def test_dependency_doctor_requires_actual_chromium_launch(monkeypatch, tmp_path):
    import types

    from security_analyzer.core.dependency_manager import DependencyManager
    executable = tmp_path / 'chromium'
    executable.write_text('#!/bin/sh\\nexit 0\\n', encoding='utf-8')

    class Browser:
        version = 'Chromium test'

        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True
    browser = Browser()

    class Chromium:
        executable_path = str(executable)

        def launch(self, *, headless):
            assert headless is True
            return browser

    class PlaywrightContext:
        chromium = Chromium()

        def __enter__(self):
            return types.SimpleNamespace(chromium=self.chromium)

        def __exit__(self, *_args):
            return False
    sync_api = types.ModuleType('playwright.sync_api')
    sync_api.sync_playwright = lambda: PlaywrightContext()
    monkeypatch.setitem(src1_sys.modules, 'playwright', types.ModuleType('playwright'))
    monkeypatch.setitem(src1_sys.modules, 'playwright.sync_api', sync_api)
    status = DependencyManager().check_browser_runtime(required=True)
    assert status.available is True
    assert status.version == 'Chromium test'
    assert browser.closed is True


def test_doctor_lists_only_used_tools_and_rejects_impostor(tmp_path, monkeypatch):
    assert set(src2_DependencyManager.CLI_COMMANDS) == {'subfinder', 'nuclei', 'ffuf', 'dig', 'curl'}
    assert 'pytest' not in src2_DependencyManager.MODULES
    fake_nuclei = tmp_path / 'nuclei'
    fake_nuclei.write_text("#!/bin/sh\necho 'totally-different-program 1.0'\n", encoding='utf-8')
    fake_nuclei.chmod(fake_nuclei.stat().st_mode | src2_stat.S_IEXEC)
    monkeypatch.setenv('PATH', str(tmp_path))
    status = src2_DependencyManager().check_cli_tool('nuclei', True, ['-version'])
    assert status.available is False and status.version.startswith('identity_mismatch')
    fake_ffuf = tmp_path / 'ffuf'
    fake_ffuf.write_text("#!/bin/sh\necho 'ffuf version 2.1.0'\n", encoding='utf-8')
    fake_ffuf.chmod(fake_ffuf.stat().st_mode | src2_stat.S_IEXEC)
    assert src2_DependencyManager().check_cli_tool('ffuf', True, ['-V']).available is True


def test_nuclei_requires_shared_resource_governor(tmp_path, monkeypatch):
    ctx = src4__ctx(tmp_path, governor=None)
    monkeypatch.setattr('security_analyzer.scanners.nuclei_runner.scanner_binary', lambda _: '/usr/bin/nuclei')
    monkeypatch.setenv('SECURITY_ANALYZER_PROXY', 'http://127.0.0.1:3128')
    monkeypatch.setenv('SECURITY_ANALYZER_EGRESS_ENFORCED', '1')
    result = src4_run_nuclei_assessment(ctx, src4__stage('nuclei_assessment'))
    assert result.status == src4_StageStatus.PARTIAL
    assert 'ResourceGovernor' in result.summary
    assert ctx.workspace.read_json('analysis/nuclei_findings.json')['targets_scanned'] == []


@src4_pytest.mark.parametrize('settings', [{'nuclei': {'severities': 'high;--unsafe'}}, {'nuclei': {'templates_dir': 123}}])
def test_step8_rejects_unsafe_or_inconsistent_scanner_settings(settings):
    with src4_pytest.raises(src4_ConfigurationError):
        src4_validate_settings(settings)


def test_redaction_headers_and_ids():
    assert "abcdefghijklmnop12345" not in scrub_text("Authorization: Bearer abcdefghijklmnop12345")
    assert "xyz789" not in scrub_text("Cookie: sid=abc123; csrf=xyz789secret")
    assert scrub_text("order id 1700000000123") == "order id 1700000000123"


def test_excluded_paths_case_and_params():
    engine = ScopeEngine(ScopePolicy(["example.com"], excluded_paths=["/logout", "/admin"]))
    for path in ("/LOGOUT", "/Admin/x", "/logout;x=1", "/%2e%2e/logout"):
        assert not engine.evaluate_url("http://example.com" + path).allowed
    assert engine.evaluate_url("http://example.com/ok").allowed


def test_cgnat_blocked():
    engine = ScopeEngine(
        ScopePolicy(["example.com"], allowed_cidrs=["203.0.113.0/24"])
    )
    assert not engine.evaluate_url("http://100.64.0.1/").allowed


def test_dns_failure_blocks_by_default(monkeypatch):
    for name in ("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY", "SECURITY_ANALYZER_EGRESS_ENFORCED",
                 "SECURITY_ANALYZER_PROXY_TRANSPORT"):
        monkeypatch.delenv(name, raising=False)
    with patch("socket.getaddrinfo", side_effect=_no_dns):
        decision = _engine().evaluate_url("https://target.example/", check_dns=True)
    assert decision.allowed is False and "DNS resolution failed" in decision.reason


def test_dns_failure_is_delegated_only_when_all_three_docker_variables_are_set(monkeypatch):
    monkeypatch.setenv("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    with patch("socket.getaddrinfo", side_effect=_no_dns):
        assert _engine().evaluate_url("https://target.example/", check_dns=True).allowed is False
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY_TRANSPORT", "docker")
    with patch("socket.getaddrinfo", side_effect=_no_dns):
        assert _engine().evaluate_url("https://target.example/", check_dns=True).allowed is True


def test_delegation_never_allows_out_of_scope_or_private_ip_literals(monkeypatch):
    monkeypatch.setenv("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY_TRANSPORT", "docker")
    with patch("socket.getaddrinfo", side_effect=_no_dns):
        assert _engine().evaluate_url("https://evil.example/", check_dns=True).allowed is False
    permissive = ScopeEngine(ScopePolicy(allowed_domains=["10.0.0.5"], allow_private_ips=False))
    assert permissive.evaluate_url("https://10.0.0.5/", check_dns=True).allowed is False


def test_delegation_does_not_hide_a_hostname_that_resolves_to_a_private_ip(monkeypatch):
    monkeypatch.setenv("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY_TRANSPORT", "docker")
    private = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
    with patch("socket.getaddrinfo", return_value=private):
        assert _engine().evaluate_url("https://target.example/", check_dns=True).allowed is False


def test_compose_scanner_service_sets_dns_delegation():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert 'SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY: "1"' in text


def test_preflight_writes_scope_and_health_artifact(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "security_analyzer.core.preflight.DependencyManager.inspect_all",
        lambda self, profile: {"tools": [], "missing_required": [], "missing_optional": []},
    )
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", scan_id="preflight-test")
    scope = ScopeEngine(ScopePolicy(allowed_domains=["example.test"]))
    context = SimpleNamespace(
        target="https://example.test", workspace=workspace, scope_engine=scope, config={},
    )
    definition = DEFAULT_STAGE_DEFINITIONS[0]
    result = run_preflight_scope_lock(context, definition)
    artifact = workspace.read_json("analysis/preflight.json")
    assert result.status.value == "SUCCESS"
    assert artifact["stage_id"] == "assessment_preflight"
    assert artifact["target_fingerprint"] == scope.policy.fingerprint()
    assert artifact["health"]["tools"] == []


def test_optional_scanner_inventory_includes_step3_integrations():
    from security_analyzer.core.dependency_manager import DependencyManager

    names = set(DependencyManager.OPTIONAL_CLI_COMMANDS)
    assert {
        "trivy", "gitleaks", "dirsearch", "feroxbuster", "amass",
        "bbot", "findomain", "gau", "waybackurls", "sqlmap",
        "naabu", "arjun", "nmap", "whatweb",
    } <= names


# ============================================================================
# merged from test_stage_02_domain_enumeration.py
# ============================================================================
"""Stage 02 - domain_enumeration: 16 tests (consolidated from the original per-topic test files)."""



from security_analyzer.authentication import run_auth_session_lifecycle as src2_run_auth_session_lifecycle  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src5_CoverageTracker  # noqa: E402
from security_analyzer.core.exceptions import ArtifactValidationError as src4_ArtifactValidationError  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator as src2_PipelineOrchestrator  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src5_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src5_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src2_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src2_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src5_WorkspaceManager  # noqa: E402
from security_analyzer.discovery import EndpointNormalizer as src2_EndpointNormalizer  # noqa: E402
from security_analyzer.discovery import UnifiedEndpointInventory as src2_UnifiedEndpointInventory  # noqa: E402
from security_analyzer.discovery import run_directory_discovery as src2_run_directory_discovery  # noqa: E402
from security_analyzer.discovery import run_domain_enumeration as src2_run_domain_enumeration  # noqa: E402
from security_analyzer.discovery import run_http_probing as src2_run_http_probing  # noqa: E402
from security_analyzer.discovery import run_redirect_analysis as src2_run_redirect_analysis  # noqa: E402
from security_analyzer.discovery.domain_enumeration import _run_subfinder as src4__run_subfinder  # noqa: E402
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer as src4_EndpointNormalizer  # noqa: E402
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer as src5_EndpointNormalizer  # noqa: E402
from security_analyzer.discovery.endpoint_normalizer import normalize_endpoint as src4_normalize_endpoint  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src4_UnifiedEndpointInventory  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src5_UnifiedEndpointInventory  # noqa: E402
from security_analyzer.main import build_orchestrator as src2_build_orchestrator  # noqa: E402


class src2__LocalTestHandler(src2_BaseHTTPRequestHandler):

    def do_GET(self) -> None:
        if self.path == '/':
            self._reply(200, 'text/html', '<html><head><title>Test Portal</title></head><body>OK</body></html>')
        elif self.path == '/api':
            self._reply(302, 'text/plain', '', headers={'Location': '/api/v1'})
        elif self.path == '/api/v1':
            self._reply(200, 'application/json', '{"status":"ok"}')
        elif self.path == '/external-bounce':
            self._reply(302, 'text/plain', '', headers={'Location': 'https://evil.example/phish'})
        else:
            self._reply(404, 'text/plain', 'not found')

    def _reply(self, code: int, ctype: str, body: str, headers: dict[str, str] | None=None) -> None:
        raw = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return

def src4__workspace(tmp_path: Path) -> src4_WorkspaceManager:
    workspace = src4_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://api.example.com')
    return workspace

def src4__engine() -> src4_ScopeEngine:
    return src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['example.com']))

def src5__setup(tmp_path):
    workspace = src5_WorkspaceManager(project_root=tmp_path, output_root_name='output')
    workspace.init_scan('https://t.example/')
    engine = src5_ScopeEngine(src5_ScopePolicy(allowed_domains=['t.example']))
    coverage = src5_CoverageTracker(workspace)
    return (workspace, src5_EndpointNormalizer(engine, coverage), src5_UnifiedEndpointInventory(workspace))


def test_inventory_records_contributors(tmp_path):
    from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
    ws = src1_WorkspaceManager(project_root=tmp_path, output_root_name='output')
    ws.init_scan('https://t.example/')
    inventory = UnifiedEndpointInventory(ws)
    inventory.save(stage_id='domain_enumeration')
    inventory.save(stage_id='http_probing')
    data = ws.read_json('inventory/unified_endpoints.json')
    assert data['stage_id'] == 'http_probing'
    assert data['contributors'] == ['domain_enumeration', 'http_probing']


def test_normalizer_preserves_methods_paths_and_redacts_secrets(tmp_path: Path) -> None:
    ws = src2_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://api.example.com')
    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['example.com']))
    norm = src2_EndpointNormalizer(engine)
    inv = src2_UnifiedEndpointInventory(ws)
    ep_get = norm.normalize('https://api.example.com/v1/orders?status=open&token=secret123', method='GET', source='browser_capture')
    ep_post = norm.normalize('https://api.example.com/v1/orders?status=open&token=secret123', method='POST', source='openapi')
    assert ep_get is not None and ep_post is not None
    assert ep_get.endpoint_id != ep_post.endpoint_id
    assert ep_get.path == '/v1/orders'
    assert ep_get.query_param_names == ['status', 'token']
    assert ep_get.sample_query_params['token'] == '[REDACTED]'
    assert ep_get.sample_query_params['status'] == 'open'
    ep_get_dup = norm.normalize('https://api.example.com/v1/orders?token=other&status=closed', method='GET', source='javascript_intel', status_code=200, reachable=True)
    assert ep_get_dup is not None
    assert ep_get_dup.endpoint_id == ep_get.endpoint_id
    inv.upsert_endpoint(ep_get)
    inv.upsert_endpoint(ep_get_dup)
    inv.upsert_endpoint(ep_post)
    saved = inv.save(stage_id='test')
    assert saved['summary']['total_endpoints'] == 2
    merged = [e for e in saved['endpoints'] if e['method'] == 'GET'][0]
    assert sorted(merged['discovery_sources']) == ['browser_capture', 'javascript_intel']
    assert merged['reachable'] is True


def test_normalizer_records_out_of_scope_redirect_host(tmp_path: Path) -> None:
    workspace = src5_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com")
    engine = src5_ScopeEngine(src5_ScopePolicy(allowed_domains=["example.com"]))
    coverage = src5_CoverageTracker(workspace)
    normalizer = src5_EndpointNormalizer(engine, coverage)

    assert normalizer.normalize(
        "https://redirect.evil.example/login",
        stage_id="redirect_analysis",
    ) is None

    summary = workspace.read_json("coverage_summary.json")
    assert summary["out_of_scope"][0]["stage_id"] == "redirect_analysis"
    assert summary["out_of_scope"][0]["url"] == "https://redirect.evil.example/login"
    assert summary["skipped_checks"] == []


def test_end_to_end_discovery_pipeline_in_output_folder(tmp_path: Path, monkeypatch) -> None:
    _lab_target_context(monkeypatch)
    server = src2_ThreadingHTTPServer(('127.0.0.1', 0), src2__LocalTestHandler)
    port = server.server_address[1]
    thread = src2_threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f'http://127.0.0.1:{port}'
        scope_file = tmp_path / 'scope.yaml'
        scope_file.write_text(f"allowed_domains: ['127.0.0.1']\nallowed_ports: [{port}]\nallow_private_ips: true\n", encoding='utf-8')
        settings_file = tmp_path / 'settings.yaml'
        settings_file.write_text('scope:\n  check_dns: false\nlimits:\n  max_directory_words: 15\n  max_urls_per_stage: 50\n  max_concurrent_requests: 2\ntimeouts:\n  http_connect_sec: 3\n  http_read_sec: 5\n  max_redirects: 3\n', encoding='utf-8')
        project_config = tmp_path / 'config'
        project_config.mkdir(exist_ok=True)
        (project_config / 'settings.yaml').write_text(
            'assessment:\n  mode: inactive\nbrowser:\n  proxy:\n    enabled: false\n',
            encoding='utf-8',
        )
        orch = src2_build_orchestrator(target=base_url, settings_path=settings_file, project_root=tmp_path)
        ws = orch.workspace
        engine = orch.scope_engine
        cov = orch.coverage
        scan_dir = ws.scan_dir
        seeded_inventory = src2_UnifiedEndpointInventory(ws)
        external_redirect = src2_EndpointNormalizer(engine, cov).normalize(f'{base_url}/external-bounce', source='test_seed', stage_id='test')
        assert external_redirect is not None
        seeded_inventory.upsert_endpoint(external_redirect)
        seeded_inventory.save(stage_id='test')
        selected_ids = {'assessment_preflight', 'domain_enumeration', 'dns_intelligence_validation', 'network_service_mapping', 'auth_session_lifecycle', 'browser_capture', 'directory_discovery', 'http_probing', 'redirect_analysis'}
        orch = src2_PipelineOrchestrator(target=base_url, workspace=ws, scope_engine=engine, coverage=cov, config={'scope': {'check_dns': False}, 'limits': {'max_directory_words': 15, 'max_urls_per_stage': 50}, 'timeouts': {'http_connect_sec': 3, 'http_read_sec': 5, 'max_redirects': 3}}, definitions=tuple(definition for definition in src2_STAGE_DEFINITIONS if definition.stage_id in selected_ids))
        from security_analyzer.core.preflight import run_preflight_scope_lock
        orch.register_runner('assessment_preflight', run_preflight_scope_lock)
        orch.register_runner('domain_enumeration', src2_run_domain_enumeration)
        from security_analyzer.integrations.cloud import run_dns_intelligence_validation as _run_dns_val
        from security_analyzer.integrations.cloud import run_network_service_mapping as _run_net_map
        orch.register_runner('dns_intelligence_validation', _run_dns_val)
        orch.register_runner('network_service_mapping', _run_net_map)
        orch.register_runner('auth_session_lifecycle', src2_run_auth_session_lifecycle)
        from security_analyzer.tools.factory import build_stage_adapters
        orch.register_runner('browser_capture', build_stage_adapters()['browser_capture'].run)
        orch.register_runner('directory_discovery', src2_run_directory_discovery)
        orch.register_runner('http_probing', src2_run_http_probing)
        orch.register_runner('redirect_analysis', src2_run_redirect_analysis)
        orch.run(resume=False)
        assert (scan_dir / 'discovery/subdomains.json').exists()
        assert (scan_dir / 'discovery/directories.json').exists()
        assert (scan_dir / 'discovery/http_probes.json').exists()
        assert (scan_dir / 'discovery/redirects.json').exists()
        inv_data = ws.read_json('inventory/unified_endpoints.json')
        paths = {ep['path'] for ep in inv_data['endpoints']}
        assert '/' in paths
        assert '/api' in paths
        assert '/api/v1' in paths
        redirects = ws.read_json('discovery/redirects.json')['chains']
        blocked = next(chain for chain in redirects if chain['start_url'].endswith('/external-bounce'))
        assert 'blocked_out_of_scope' in blocked['terminated_reason']
        assert blocked['hops'][-1]['in_scope'] is False
    finally:
        server.shutdown()
        server.server_close()


def _lab_target_context(monkeypatch):
    """Test-only: let the orchestrator build for loopback lab servers."""
    import security_analyzer.main as main_module
    from security_analyzer.core.target_context import TargetContext, TargetPolicy

    class LabTargetContext(TargetContext):
        def __init__(self, target):
            super().__init__(target)
            self.policy = TargetPolicy(root_host=self.policy.root_host, allow_private_ips=True)

    monkeypatch.setattr(main_module, "TargetContext", LabTargetContext)


def test_main_registers_discovery_runners(tmp_path: Path, monkeypatch) -> None:
    _lab_target_context(monkeypatch)
    scope_file = tmp_path / 'scope.yaml'
    scope_file.write_text("allowed_domains: ['127.0.0.1']\nallowed_ports: [8080]\nallow_private_ips: true\n", encoding='utf-8')
    orch = src2_build_orchestrator(target='http://127.0.0.1:8080', project_root=tmp_path)
    assert {'domain_enumeration', 'auth_session_lifecycle', 'browser_capture', 'directory_discovery', 'http_probing', 'redirect_analysis', 'security_review', 'online_security_checks', 'nuclei_assessment', 'dns_intelligence_validation', 'network_service_mapping', 'network_packet_analysis', 'api_js_intelligence', 'authorization_idor', 'business_logic_checks'} <= set(orch._runners)


def test_inventory_writes_independent_stage_contribution_snapshots(tmp_path: Path) -> None:
    ws = src2_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://api.example.com')
    inventory = src2_UnifiedEndpointInventory(ws)
    inventory.save(stage_id='domain_enumeration')
    domain_snapshot_before = ws.read_json('inventory/contributions/domain_enumeration.json')
    endpoint = src2_EndpointNormalizer(src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['example.com']))).normalize('https://api.example.com/v1', method='GET', source='http_probing')
    assert endpoint is not None
    inventory.upsert_endpoint(endpoint)
    inventory.save(stage_id='http_probing')
    domain_snapshot_after = ws.read_json('inventory/contributions/domain_enumeration.json')
    http_snapshot = ws.read_json('inventory/contributions/http_probing.json')
    aggregate = ws.read_json('inventory/unified_endpoints.json')
    assert domain_snapshot_after == domain_snapshot_before
    assert domain_snapshot_after['stage_id'] == 'domain_enumeration'
    assert http_snapshot['stage_id'] == 'http_probing'
    assert len(http_snapshot['endpoints']) == 1
    assert len(aggregate['endpoints']) == 1


def test_endpoint_contract_keeps_safe_request_metadata_without_values() -> None:
    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['example.com']))
    normalizer = src2_EndpointNormalizer(engine)
    endpoint = normalizer.normalize('https://api.example.com/v1/profile', method='POST', source='playwright_network', auth_context='user_a', request_content_type='application/json', request_headers={'content-type': 'application/json', 'accept': 'application/json', 'authorization': 'Bearer should-never-be-stored', 'cookie': 'session=should-never-be-stored'}, request_body_schema={'format': 'json', 'schema': {'email': 'string', 'age': 'number'}})
    assert endpoint is not None
    serialized = endpoint.to_dict()
    assert serialized['method'] == 'POST'
    assert serialized['auth_contexts'] == ['user_a']
    assert serialized['request_content_type'] == 'application/json'
    assert serialized['request_headers'] == {'content-type': 'application/json', 'accept': 'application/json'}
    assert serialized['request_body_schema']['schema'] == {'email': 'string', 'age': 'number'}
    assert 'should-never-be-stored' not in str(serialized)


def test_endpoint_normalizer_preserves_query_fields_beyond_legacy_cap() -> None:
    engine = src4__engine()
    query = "&".join(f"parameter_{index}=value" for index in range(300))
    endpoint = src4_normalize_endpoint(
        f"https://api.example.com/items?{query}", scope_engine=engine,
    )
    assert endpoint is not None
    assert len(endpoint.query_param_names) == 300
    assert "parameter_299" in endpoint.query_param_names


def test_normalizer_rejects_malformed_and_invalid_methods() -> None:
    engine = src4__engine()
    assert src4_normalize_endpoint('https://api.example.com:bad/x', scope_engine=engine) is None
    assert src4_normalize_endpoint('https://api.example.com/x', scope_engine=engine, method='GET\r\nX: y') is None
    assert src4_normalize_endpoint('https://api.example.com/' + 'x' * 9000, scope_engine=engine) is None
    assert src4_normalize_endpoint('https://evil.example/x', scope_engine=engine) is None


def test_normalizer_redacts_secrets_without_over_redacting_harmless_names() -> None:
    endpoint = src4_normalize_endpoint('https://api.example.com/items?access_token=secret&email=a%40b.com&jwt=abcdefghijk.abcdefghijk.abcdefghijk&monkey=banana&page=2', scope_engine=src4__engine())
    assert endpoint is not None
    assert 'secret' not in endpoint.canonical_url
    assert 'a%40b.com' not in endpoint.canonical_url
    assert 'abcdefghijk' not in endpoint.canonical_url
    assert endpoint.sample_query_params['access_token'] == '[REDACTED]'
    assert endpoint.sample_query_params['email'] == '[REDACTED]'
    assert endpoint.sample_query_params['jwt'] == '[REDACTED]'
    assert endpoint.sample_query_params['monkey'] == 'banana'
    assert 'page=2' in endpoint.canonical_url


def test_normalizer_redacts_pii_and_bearer_tokens_in_path_segments() -> None:
    endpoint = src4_normalize_endpoint('https://api.example.com/users/alice%40example.com/abcdefghijk.abcdefghijk.abcdefghijk', scope_engine=src4__engine())
    assert endpoint is not None
    assert 'alice' not in endpoint.path
    assert 'abcdefghijk' not in endpoint.path
    assert '%5BREDACTED%5D' in endpoint.path


def test_endpoint_identity_is_stable_across_query_values_and_order() -> None:
    first = src4_normalize_endpoint('https://api.example.com/v1/orders?status=open&page=1', scope_engine=src4__engine())
    second = src4_normalize_endpoint('https://api.example.com/v1/orders?page=2&status=closed', scope_engine=src4__engine(), source='javascript')
    assert first is not None
    assert second is not None
    assert first.endpoint_id == second.endpoint_id


def test_inventory_merges_sources_and_returns_defensive_copies(tmp_path: Path) -> None:
    workspace = src4__workspace(tmp_path)
    normalizer = src4_EndpointNormalizer(src4__engine())
    inventory = src4_UnifiedEndpointInventory(workspace)
    first = normalizer.normalize('https://api.example.com/v1/orders?status=open', source='browser_capture', status_code=200)
    second = normalizer.normalize('https://api.example.com/v1/orders?status=closed', source='javascript_intel', status_code=204)
    assert first is not None
    assert second is not None
    inventory.upsert_endpoint(first)
    inventory.upsert_endpoint(second)
    returned = inventory.all_endpoints()[0]
    returned.discovery_sources.clear()
    saved = inventory.save(stage_id='test_inventory')
    assert saved['summary']['total_endpoints'] == 1
    assert saved['endpoints'][0]['discovery_sources'] == ['browser_capture', 'javascript_intel']
    assert saved['endpoints'][0]['status_codes'] == [200, 204]
    reloaded = src4_UnifiedEndpointInventory(workspace)
    assert len(reloaded.all_endpoints()) == 1
    assert reloaded.all_endpoints()[0].discovery_sources == ['browser_capture', 'javascript_intel']


def test_inventory_rejects_cross_scan_data(tmp_path: Path) -> None:
    workspace = src4__workspace(tmp_path)
    inventory = src4_UnifiedEndpointInventory(workspace)
    inventory.save(stage_id='test')
    payload = workspace.read_json(src4_UnifiedEndpointInventory.RELATIVE_PATH)
    payload['scan_id'] = 'another-scan'
    workspace.write_json_atomic(src4_UnifiedEndpointInventory.RELATIVE_PATH, payload)
    with src4_pytest.raises(src4_ArtifactValidationError, match='different scan'):
        src4_UnifiedEndpointInventory(workspace)


def test_methods_stay_separate_and_identity_is_recorded(tmp_path):
    _, normalizer, inventory = src5__setup(tmp_path)
    get = normalizer.normalize('https://t.example/api/p', method='GET', source='browser', stage_id='s', auth_context='user_a')
    post = normalizer.normalize('https://t.example/api/p', method='POST', source='browser', stage_id='s')
    inventory.upsert_endpoint(get)
    inventory.upsert_endpoint(post)
    assert len(inventory.get_endpoints()) == 2
    assert get.auth_contexts == ['user_a'] and get.authenticated is True
    assert post.auth_contexts == ['anonymous']


def test_inventory_summary_and_versioned_export(tmp_path):
    workspace, normalizer, inventory = src5__setup(tmp_path)
    inventory.upsert_endpoint(normalizer.normalize('https://t.example/a', source='s', stage_id='s'))
    inventory.upsert_endpoint(normalizer.normalize('https://t.example/a', method='POST', source='s', stage_id='s'))
    data = inventory.save(stage_id='http_probing')
    assert data['summary']['total_endpoints'] == 2
    assert data['summary']['unique_urls'] == 1
    assert data['summary']['unprobed_endpoints'] == 2
    exports = list((workspace.scan_dir / 'inventory' / 'export').glob('unified_endpoints.v*.json'))
    assert len(exports) == 1


def test_inventory_is_stable_for_same_inputs(tmp_path):
    _, normalizer, inventory = src5__setup(tmp_path)
    for url in ('https://t.example/b', 'https://t.example/a'):
        inventory.upsert_endpoint(normalizer.normalize(url, source='s', stage_id='s'))
    first = [endpoint['endpoint_id'] for endpoint in inventory.save(stage_id='x')['endpoints']]
    second = [endpoint['endpoint_id'] for endpoint in inventory.save(stage_id='x')['endpoints']]
    assert first == second


def test_subfinder_refuses_to_run_without_the_scanner_gateway():
    ok, hosts, reason = src4__run_subfinder('example.com', 5, governor=None)
    assert not ok
    assert hosts == []
    assert 'gateway' in reason


# ============================================================================
# Merged from legacy tests/test_11_stage02_enumeration_hardening_followups.py
# ============================================================================
class FakeClient:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def run(self, tool, target, options, **kwargs):
        self.calls.append((tool, target, options))
        return self.result


def test_step2_requires_six_baseline_tools_but_amass_is_optional():
    attempted = set(_REQUIRED_ENUMERATORS)
    assert len(_REQUIRED_ENUMERATORS) == 6
    assert _enumeration_tools_complete(attempted, set(), set()) is True
    # Optional Amass failures stay visible but do not invalidate baseline coverage.
    assert _enumeration_tools_complete(attempted, {"amass"}, set()) is True
    assert _enumeration_tools_complete(attempted, set(), {"bbot"}) is False
    assert _enumeration_tools_complete(attempted - {"crtsh"}, set(), set()) is False


def test_crtsh_uses_gateway_and_parses_certificate_names():
    result = SimpleNamespace__11_stage02_enumeration_har(
        ok=True,
        stdout=json.dumps([
            {"name_value": "*.api.example.com\napi.example.com"},
            {"name_value": "www.example.com"},
            {"name_value": "not a hostname"},
        ]),
        reason="",
    )
    client = FakeClient(result)
    ok, hosts, reason = _run_crtsh("example.com", 30, client=client)
    assert ok is True
    assert hosts == ["api.example.com", "www.example.com"]
    assert reason == ""
    assert client.calls[0][0] == "crtsh"
    assert client.calls[0][1] == "https://example.com/"
    assert client.calls[0][2]["timeout_sec"] == 30


def test_crtsh_gateway_failure_with_output_is_explicitly_partial():
    result = SimpleNamespace__11_stage02_enumeration_har(
        ok=False,
        stdout=json.dumps([{"name_value": "api.example.com"}]),
        reason="curl exited with status 22",
    )
    ok, hosts, reason = _run_crtsh("example.com", 30, client=FakeClient(result))
    assert ok is True
    assert hosts == ["api.example.com"]
    assert "partial results kept" in reason


def test_crtsh_empty_or_invalid_response_fails_closed():
    empty = SimpleNamespace__11_stage02_enumeration_har(ok=True, stdout="", reason="")
    invalid = SimpleNamespace__11_stage02_enumeration_har(ok=True, stdout="not-json", reason="")
    assert _run_crtsh("example.com", 30, client=FakeClient(empty))[0] is False
    ok, _hosts, reason = _run_crtsh("example.com", 30, client=FakeClient(invalid))
    assert ok is False
    assert "invalid JSON" in reason


def test_theharvester_uses_supported_passive_sources():
    client = FakeClient(SimpleNamespace__11_stage02_enumeration_har(ok=True, stdout="", reason=""))
    _run_theharvester("example.com", 60, client=client)
    assert client.calls[0][0] == "theharvester"
    sources = ["certspotter", "hackertarget", "rapiddns", "subdomaincenter", "thc"]
    assert client.calls[0][2]["sources"] == sources
    spec = next(spec for spec in default_tool_specs() if spec.name == "theharvester")
    command = spec.command_builder(
        "theHarvester", "https://example.com/",
        {"sources": sources}, None, {},
    )
    assert command == ["theHarvester", "-d", "example.com", "-b", ",".join(sources)]


def test_crtsh_is_registered_as_a_gateway_managed_passive_tool():
    specs = {spec.name: spec for spec in default_tool_specs()}
    spec = specs["crtsh"]
    argv = spec.command_builder(
        "curl", "https://example.com/", {"timeout_sec": 30}, None, {},
    )
    assert spec.passive_source is True
    assert spec.requires_proxy is False
    assert argv[0] == "curl"
    assert "https://crt.sh/" in argv
    assert "q=%.example.com" in argv
    assert "--max-time" in argv


def test_stage2_failure_and_target_metrics_are_not_masked(tmp_path, monkeypatch):
    from urllib.parse import urlsplit

    import security_analyzer.discovery.domain_enumeration as module
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.core.stage_registry import StageDefinition, StageStatus
    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com/")
    engine = ScopeEngine(ScopePolicy(allowed_domains=["example.com"]))
    coverage = CoverageTracker(workspace)

    def enforce_url(url, *, check_dns=True):
        return "https://example.com/"

    def evaluate_url(url, *, check_dns=True):
        host = urlsplit(url).hostname or ""
        if host == "evil.test":
            return SimpleNamespace__11_stage02_enumeration_har(allowed=False, normalized_url=url,
                                   reason="Hostname 'evil.test' is outside allowed_domains",
                                   resolved_ips=())
        if host == "dnsfail.example.com":
            return SimpleNamespace__11_stage02_enumeration_har(allowed=False, normalized_url=url,
                                   reason="DNS resolution failed for dnsfail.example.com: timeout",
                                   resolved_ips=())
        return SimpleNamespace__11_stage02_enumeration_har(allowed=True, normalized_url=url, reason="In scope",
                               resolved_ips=("93.184.216.34",))

    monkeypatch.setattr(engine, "enforce_url", enforce_url)
    monkeypatch.setattr(engine, "evaluate_url", evaluate_url)
    monkeypatch.setattr(module.StageToolClient, "from_context", lambda *_a, **_k: object())
    monkeypatch.setattr(module.CommandPlanner, "from_context", lambda *_a, **_k: object())

    def success(_root, _timeout, _governor=None, client=None):
        return True, [], ""

    monkeypatch.setattr(module, "_run_subfinder", success)
    monkeypatch.setattr(module, "_run_amass", lambda *_a, **_k: (False, [], "resolver pool unavailable"))
    monkeypatch.setattr(module, "_run_assetfinder", lambda *_a, **_k: (True, ["www.example.com"], ""))
    monkeypatch.setattr(module, "_run_bbot", lambda *_a, **_k: (True, ["dnsfail.example.com"], "partial DNS results"))
    monkeypatch.setattr(module, "_run_findomain", success)
    monkeypatch.setattr(module, "_run_crtsh", lambda *_a, **_k: (True, ["evil.test"], ""))
    monkeypatch.setattr(module, "_run_theharvester", success)

    ctx = SimpleNamespace__11_stage02_enumeration_har(
        target="https://example.com/", workspace=workspace, scope_engine=engine,
        coverage=coverage, config={"timeouts": {}, "limits": {"max_urls_per_stage": 100},
                                   "convergence": {"enabled": False}},
        resource_governor=None,
    )
    result = module.run_domain_enumeration(
        ctx, StageDefinition("domain_enumeration", "Domain Enumeration", "discovery"),
    )

    assert result.status == StageStatus.PARTIAL
    assert result.metrics["enumeration_tools_attempted"] == 7
    assert result.metrics["enumeration_tools_failed_names"] == []
    assert result.metrics["enumeration_tools_optional"] == ["amass"]
    assert result.metrics["enumeration_tools_optional_failed"] == ["amass"]
    assert result.metrics["enumeration_tools_partial_names"] == ["bbot"]
    assert result.metrics["targets_discovered"] == 4
    assert result.metrics["targets_in_scope"] == 2
    assert result.metrics["targets_tested"] == 2
    assert result.metrics["targets_dns_unresolved"] == 1
    assert result.metrics["targets_skipped"] == 0

    workspace.read_json("discovery/subdomains.json")

    inventory = workspace.read_json("inventory/unified_endpoints.json")
    assert all(
        asset["hostname"] != "evil.test"
        for asset in inventory["assets"]
    )
    assert all(
        endpoint["hostname"] != "evil.test"
        for endpoint in inventory["endpoints"]
    )


def test_crtsh_runner_rejects_non_array_json_and_preserves_partial_valid_hosts():
    wrong_shape = SimpleNamespace__11_stage02_enumeration_har(ok=True, stdout='{"name_value":"api.example.com"}', reason="")
    ok, hosts, reason = _run_crtsh("example.com", 30, client=FakeClient(wrong_shape))
    assert ok is False and hosts == []
    assert "expected an array" in reason

    partial = SimpleNamespace__11_stage02_enumeration_har(
        ok=False,
        stdout=json.dumps([{"name_value": "*.api.example.com\napi.example.com\ninvalid host"}]),
        reason="gateway timeout after response body",
    )
    ok, hosts, reason = _run_crtsh("example.com", 30, client=FakeClient(partial))
    assert ok is True
    assert hosts == ["api.example.com"]
    assert "partial results kept" in reason


def test_crtsh_result_parser_handles_json_array_wildcards_and_invalid_names():
    from security_analyzer.runtime.result_merge import parse_tool_output

    parsed = parse_tool_output(
        "crtsh",
        json.dumps([
            {"name_value": "*.api.example.com\napi.example.com"},
            {"name_value": "www.example.com"},
            {"name_value": "not a hostname"},
        ]),
    )
    assert sorted(item.data["host"] for item in parsed.items) == [
        "api.example.com", "www.example.com",
    ]
    assert len(parsed.malformed) == 1


def test_crtsh_parser_coverage_and_root_permissions_are_consistent():
    from pathlib import Path

    import yaml

    from security_analyzer.runtime.result_merge import validate_parser_coverage

    assert validate_parser_coverage() == []
    root = yaml.safe_load(Path("config/permissions.yaml").read_text(encoding="utf-8"))
    assert root["tools"]["crtsh"] == {"risk": "read_only"}


def test_amass_builder_uses_passive_mode_and_scoped_dns_resolver():
    spec = {item.name: item for item in default_tool_specs()}["amass"]
    resolver_file = "/app/config/wordlists/riftavyr-resolvers.txt"
    argv = spec.command_builder(
        "amass", "https://example.com/", {"max_time_min": 5}, None,
        {"resolvers_path": resolver_file},
    )
    assert "-passive" in argv
    assert "-rf" in argv
    assert argv[argv.index("-rf") + 1] == resolver_file


def test_bbot_builder_uses_native_proxy_and_configured_dns_resolver(tmp_path):
    spec = {item.name: item for item in default_tool_specs()}["bbot"]
    resolver_file = tmp_path / "resolvers.txt"
    resolver_file.write_text("172.29.250.2\n", encoding="utf-8")
    argv = spec.command_builder("bbot", "https://example.com/", {},
                                "http://172.29.250.3:3129",
                                {"resolvers_path": str(resolver_file)})
    assert "--proxy" in argv
    assert argv[argv.index("--proxy") + 1] == "http://172.29.250.3:3129"
    assert "--custom-nameservers" in argv
    assert argv[argv.index("--custom-nameservers") + 1] == "172.29.250.2"
    assert "dns.minimal=true" in argv
    assert "--no-deps" in argv
    assert not any(value.startswith("http_proxy=") for value in argv)
    assert not any(value.startswith("web.http_proxy=") for value in argv)


def test_bbot_uses_maximum_gateway_timeout_and_keeps_partial_events():
    from security_analyzer.discovery.domain_enumeration import _GATEWAY_MAX_TIMEOUT, _run_bbot

    result = SimpleNamespace__11_stage02_enumeration_har(
        ok=False,
        stdout='{"type":"DNS_NAME","data":"api.example.com"}',
        reason="bbot exceeded its execution timeout; partial output retained",
    )
    client = FakeClient(result)
    ok, hosts, reason = _run_bbot("example.com", _GATEWAY_MAX_TIMEOUT, client=client)
    assert ok is True
    assert hosts == ["api.example.com"]
    assert "partial results kept" in reason
    assert client.calls[0][2]["execution_timeout_sec"] == 86400

    spec = {item.name: item for item in default_tool_specs()}["bbot"]
    assert spec.timeout_sec == 3600



def test_amass_timeout_is_capped_and_keeps_a_flush_margin():
    from security_analyzer.discovery.domain_enumeration import _run_amass

    client = FakeClient(SimpleNamespace__11_stage02_enumeration_har(ok=True, stdout="", reason=""))
    ok, hosts, reason = _run_amass("example.com", 500, client=client)

    assert ok is False
    assert hosts == []
    assert "no parseable names" in reason
    tool, target, options = client.calls[0]
    assert tool == "amass"
    assert target == "https://example.com/"
    # The newer timeout policy honours the configured 500s budget, reserving
    # 120s after Amass's internal minute-based timeout for output flushing.
    assert options["max_time_min"] == 6
    assert options["execution_timeout_sec"] == 480


def test_bbot_builder_disables_slow_active_dns_bruteforce_and_bounds_resolvers():
    from security_analyzer.runtime.tool_schemas import _bbot

    argv = _bbot("bbot", "https://example.com/", {}, None, {})
    assert argv[argv.index("-ef") + 1] == "loud"
    assert argv[argv.index("-em") + 1] == "dnscommonsrv"
    assert "dns.brute_retries=2" in argv
    assert "dns.brute_timeout=0.5" in argv
    assert "dns.brute_max_resolvers=200" in argv
    assert "dns.brute_rate_limit=100" in argv


# ==========================================================================
# Source section 2/3: test_domain_enumeration_followups.py
# ==========================================================================

from security_analyzer.discovery.domain_enumeration import _followup_tasks  # noqa: E402


class FakeCatalog:
    def tools_for(self, stage):
        assert stage == "domain_enumeration"
        return ("subfinder", "assetfinder", "findomain")


class FakePlanner:
    catalog = FakeCatalog()

    def plan_tool(self, stage, tool, *, phase):
        assert stage == "domain_enumeration"
        assert phase == "followup"
        return [SimpleNamespace__11_stage02_enumeration_har(tool=tool, strategy_id=f"{tool}-followup")]


def test_followups_do_not_repeat_root_domain_only_enumerators():
    tasks = _followup_tasks(FakePlanner(), "domain_enumeration")
    assert [task.tool for task in tasks] == ["findomain"]


# ==========================================================================
# Source section 3/3: test_step2_step1_carryover.py
# ==========================================================================
from security_analyzer.intelligence.exploit_chains.contracts import ChainPlan, ChainStep  # noqa: E402
from security_analyzer.intelligence.exploit_chains.validation_engine import validate_chain  # noqa: E402


def test_chain_without_independent_impact_verifier_stays_unverified():
    chain = ChainPlan(
        chain_id="chain-carryover",
        rule="workflow_transition",
        scope_authorized=True,
        steps=[
            ChainStep("f1", "authentication", "https://lab.test/a", 2, False, ["e1"]),
            ChainStep("f2", "idor_bola", "https://lab.test/b", 2, True, ["e2"]),
        ],
    )
    result = validate_chain(chain)
    assert result.state == "partially_demonstrated"
    assert any("independent evidence-backed validation" in item for item in result.failures)


def test_production_exploitation_processor_keeps_proof_and_chain_hooks():
    from pathlib import Path

    import security_analyzer.exploitation.result_processor as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    assert "apply_proof(" in source
    assert "_integrate_exploit_chains(" in source


def test_domain_enumeration_processes_inventory_larger_than_legacy_url_cap(tmp_path, monkeypatch):
    import security_analyzer.discovery.domain_enumeration as module
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.stage_registry import StageDefinition
    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com/")
    hosts = [f"host-{index}.example.com" for index in range(5100)]

    class Policy:
        include_subdomains = True
        root_host = "example.com"
        allowed_domains = ["example.com"]

        @staticmethod
        def fingerprint():
            return "scope-fingerprint"

    class Scope:
        policy = Policy()

        @staticmethod
        def enforce_url(_url, *, check_dns=True):
            return "https://example.com/"

        @staticmethod
        def evaluate_url(url, *, check_dns=True):
            return SimpleNamespace__11_stage02_enumeration_har(allowed=True, normalized_url=url, reason="In scope", resolved_ips=())

    coverage = CoverageTracker(workspace)
    monkeypatch.setattr(module, "_dns_delegated_to_proxy", lambda: False)
    monkeypatch.setattr(module.StageToolClient, "from_context", lambda *_a, **_k: object())
    monkeypatch.setattr(module.CommandPlanner, "from_context", lambda *_a, **_k: object())
    for name in ("_run_subfinder", "_run_amass", "_run_assetfinder", "_run_bbot", "_run_findomain", "_run_crtsh", "_run_theharvester"):
        monkeypatch.setattr(module, name, lambda *_a, _hosts=hosts, **_k: (True, _hosts, ""))

    ctx = SimpleNamespace__11_stage02_enumeration_har(
        target="https://example.com/", workspace=workspace, scope_engine=Scope(),
        coverage=coverage,
        config={"scope": {"check_dns": False}, "timeouts": {}, "limits": {"max_urls_per_stage": 10}, "convergence": {"enabled": False}},
        resource_governor=None,
    )
    result = module.run_domain_enumeration(ctx, StageDefinition("domain_enumeration", "Domain Enumeration", "discovery"))
    assert result.metrics["targets_tested"] == 5101
    assert result.metrics["targets_limit_skipped"] == 0
    payload = workspace.read_json("discovery/subdomains.json")
    assert len(payload["hosts"]) == 5101
    progress = workspace.read_json("runtime/domain_enumeration_progress.json")
    assert len(progress["candidate_hosts"]) == 5101
    assert progress["tool_status"]["example.com:subfinder"]["status"] == "completed"


def test_dns_delegated_to_proxy_flag(monkeypatch):
    from security_analyzer.core.scope_engine import _dns_delegated_to_proxy

    monkeypatch.delenv("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY", raising=False)
    assert _dns_delegated_to_proxy() is False
    monkeypatch.setenv("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY", "1")
    assert _dns_delegated_to_proxy() is True
    monkeypatch.setenv("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY", "true")
    assert _dns_delegated_to_proxy() is False
