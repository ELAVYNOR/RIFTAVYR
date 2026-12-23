"""Security Analyzer step 7: browser capture and directory discovery.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_16_stage05_browser_capture_stage06_directory_discovery.py
- tests/test_step4_completion_driven.py
- tests/test_step4_completion_driven_assessments.py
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


import asyncio  # noqa: E402
import json  # noqa: E402
import threading  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.authentication.identity_context import load_auth_profiles  # noqa: E402

from security_analyzer.browser.application_crawler import _write_browser_frontier_checkpoint  # noqa: E402
from security_analyzer.browser.console_monitor import ConsoleMonitor  # noqa: E402
from security_analyzer.browser.network_capture import NetworkCapture  # noqa: E402
from security_analyzer.browser.screenshot_capture import ScreenshotCapture  # noqa: E402
from security_analyzer.core.config_validation import validate_settings  # noqa: E402
from security_analyzer.core.resource_governor import ResourceGovernor  # noqa: E402
from security_analyzer.core.stage_contracts import COMPLETION_DRIVEN_STAGE_IDS  # noqa: E402
from security_analyzer.discovery.http_probing import _probe_one  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_16_stage05_browser_capture_stage06_directory_discovery.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_05_browser_capture__06_directory_discovery.py
# ==========================================================================
# ============================================================================
# merged from test_stage_05_browser_capture.py
# ============================================================================
"""Stage 05 - browser_capture: 35 tests (consolidated from the original per-topic test files)."""

import threading as src1_threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402
from http.server import BaseHTTPRequestHandler as src1_BaseHTTPRequestHandler  # noqa: E402
from http.server import ThreadingHTTPServer as src1_ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest.mock import patch as src1_patch  # noqa: E402

import pytest  # noqa: E402
import pytest as src1_pytest  # noqa: E402

from security_analyzer.browser import RouteDiscovery as src1_RouteDiscovery  # noqa: E402
from security_analyzer.browser import is_playwright_installed as src1_is_playwright_installed  # noqa: E402
from security_analyzer.browser import run_browser_capture as src1_run_browser_capture  # noqa: E402
from security_analyzer.browser.browser_manager import ScopedBrowserManager as src3_ScopedBrowserManager  # noqa: E402
from security_analyzer.browser.har_recorder import HarRecorder as src1_HarRecorder  # noqa: E402
from security_analyzer.browser.network_capture import sanitize_headers as src3_sanitize_headers  # noqa: E402
from security_analyzer.browser.route_discovery import RouteDiscovery as src2_RouteDiscovery  # noqa: E402
from security_analyzer.core.config_validation import validate_settings as src2_validate_settings  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src1_CoverageTracker  # noqa: E402
from security_analyzer.core.egress import policy_is_lab_only as src2_policy_is_lab_only  # noqa: E402
from security_analyzer.core.egress import resolve_browser_egress as src2_resolve_browser_egress  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src1_ExecutionContext  # noqa: E402
from security_analyzer.core.resource_governor import ResourceGovernor as src3_ResourceGovernor  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src1_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src3_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src1_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src2_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src3_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src1_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src4_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src1_StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src1_WorkspaceManager  # noqa: E402
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer as src3_EndpointNormalizer  # noqa: E402
from security_analyzer.integrations.proxy.backend import ProxyUnavailable  # noqa: E402
from security_analyzer.integrations.proxy.burp_client import BurpBackend  # noqa: E402
from security_analyzer.integrations.proxy.service import ProxyService, redact_headers  # noqa: E402


class src1__SpaTestHandler(src1_BaseHTTPRequestHandler):

    def do_GET(self) -> None:
        if self.path == '/':
            html = '<!doctype html>\n            <html>\n              <head><title>SPA Home</title></head>\n              <body>\n                <a href="/orders">View Orders</a>\n                <a href="/logout">Logout</a>\n                <a href="https://evil.example/phish">External Link</a>\n                <form action="/api/orders/search" method="GET">\n                  <input name="status" />\n                </form>\n                <script src="https://evil.example/tracker.js"></script>\n                <script>\n                  console.error("Auth failed with Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig");\n                  fetch(\'/api/orders?status=open&token=my_secret_token\');\n                </script>\n              </body>\n            </html>'
            self._reply(200, 'text/html', html)
        elif self.path == '/orders':
            self._reply(200, 'text/html', '<html><head><title>Orders</title></head><body>Orders Page</body></html>')
        elif self.path.startswith('/api/orders'):
            self._reply(200, 'application/json', '{"orders":[{"id":101}]}')
        elif self.path == '/logout':
            self._reply(200, 'text/plain', 'SHOULD_NEVER_BE_VISITED')
        else:
            self._reply(404, 'text/plain', 'not found')

    def _reply(self, code: int, ctype: str, body: str) -> None:
        raw = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return

def src2__env(monkeypatch, proxy='', enforced=''):
    monkeypatch.delenv('SECURITY_ANALYZER_PROXY', raising=False)
    monkeypatch.delenv('SECURITY_ANALYZER_EGRESS_ENFORCED', raising=False)
    if proxy:
        monkeypatch.setenv('SECURITY_ANALYZER_PROXY', proxy)
    if enforced:
        monkeypatch.setenv('SECURITY_ANALYZER_EGRESS_ENFORCED', enforced)

class src3__Request:

    def __init__(self, url: str, headers: dict[str, str] | None=None) -> None:
        self.url = url
        self.headers = headers or {}

class src3__Route:

    def __init__(self, url: str, headers: dict[str, str] | None=None) -> None:
        self.request = src3__Request(url, headers)
        self.continued_headers = None
        self.aborted = False

    def continue_(self, headers=None) -> None:
        self.continued_headers = headers

    def abort(self, reason: str='') -> None:
        self.aborted = True


def test_har_json_body_and_url_credentials_are_redacted(tmp_path: Path) -> None:
    from security_analyzer.browser.har_recorder import HarRecorder
    ws = src1_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://authorized.example')
    (tmp_path / 'config').mkdir(exist_ok=True)
    (tmp_path / 'config' / 'settings.yaml').write_text('assessment:\n  mode: inactive\nbrowser:\n  proxy:\n    enabled: false\n')
    recorder = HarRecorder(ws)
    har = recorder.prepare_path()
    har.write_text('{"log":{"entries":[{"request":{"url":"https://alice:secret@authorized.example/api?email=alice@example.com","postData":{"mimeType":"application/json","text":"{\\"access_token\\":\\"abc123\\",\\"page\\":2}"}},"response":{"headers":[],"content":{"mimeType":"application/octet-stream","text":"raw-binary-secret"}}}]}}', encoding='utf-8')
    recorder.redact_sensitive_data()
    saved = har.read_text(encoding='utf-8')
    assert 'alice:secret' not in saved
    assert 'alice@example.com' not in saved
    assert 'abc123' not in saved
    assert 'raw-binary-secret' not in saved
    assert '[REDACTED]' in saved


def test_screenshot_capture_fails_closed_when_masking_fails(tmp_path: Path) -> None:
    from security_analyzer.browser.screenshot_capture import ScreenshotCapture
    ws = src1_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://authorized.example')

    class BrokenPage:

        def evaluate(self, script):
            raise RuntimeError('masking unavailable')

        def screenshot(self, **kwargs):
            raise AssertionError('screenshot must not be taken after masking failure')
    capture = ScreenshotCapture(ws)
    with src1_pytest.raises(RuntimeError):
        capture.capture(BrokenPage(), 'https://authorized.example/profile?token=secret')
    assert capture.records == []
    assert not ws.resolve_path('browser/screenshots/page_001.png').exists()


def test_browser_popup_request_is_checked_by_scope_gate():

    class Request:
        url = 'https://evil.example/popup'
        headers = {}

    class Route:
        request = Request()
        aborted = False

        def abort(self, _reason):
            self.aborted = True

        def continue_(self, **_kwargs):
            raise AssertionError('Out-of-scope popup request must not continue')
    manager = object.__new__(src3_ScopedBrowserManager)
    manager.scope_engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['target.example']))
    manager.check_dns = False
    manager.blocked_requests = []
    manager.out_of_scope_requests = []
    manager.coverage = None
    route = Route()
    manager._intercept_route(route)
    assert route.aborted
    assert manager.blocked_requests[0]['url'] == Request.url
    assert manager.out_of_scope_requests == [{
        'host': 'evil.example',
        'url': Request.url,
        'reason': "Host 'evil.example' is outside the assessment target",
        'check': 'browser_websocket_url',
    }]


def test_browser_capture_declares_stage_owned_inventory_snapshot() -> None:
    browser = next(item for item in src4_STAGE_DEFINITIONS if item.stage_id == 'browser_capture')
    paths = {artifact.relative_path for artifact in browser.artifacts}
    assert 'inventory/unified_endpoints.json' not in paths
    assert 'inventory/contributions/browser_capture.json' in paths
    assert 'browser/out_of_scope_observed.json' in paths


def test_no_synthetic_routes_when_playwright_unavailable(tmp_path: Path) -> None:
    ws = src1_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://authorized.example')
    engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['authorized.example']))
    cov = src1_CoverageTracker(ws)
    stage_def = next(s for s in src1_STAGE_DEFINITIONS if s.stage_id == 'browser_capture')
    ctx = src1_ExecutionContext(target='https://authorized.example', workspace=ws, scope_engine=engine, coverage=cov, config={'assessment': {'mode': 'inactive'}}, upstream_artifacts={'domain_enumeration': {'discovery/subdomains.json': {'hosts': [{'hostname': 'authorized.example', 'url': 'https://authorized.example/'}]}}})
    with src1_patch('security_analyzer.browser.application_crawler.is_playwright_installed', return_value=False):
        result = src1_run_browser_capture(ctx, stage_def)
    assert result.status == src1_StageStatus.SKIPPED
    assert not ws.resolve_path('inventory/unified_endpoints.json').exists()
    assert not ws.resolve_path('browser/crawl_routes.json').exists()


def test_route_discovery_blocks_mutating_actions() -> None:
    assert src1_RouteDiscovery.is_safe_navigation_target('https://example.com/orders', 'View Orders') is True
    assert src1_RouteDiscovery.is_safe_navigation_target('https://example.com/logout', 'Logout') is False
    assert src1_RouteDiscovery.is_safe_navigation_target('https://example.com/items/1', 'Delete Item') is False
    assert src1_RouteDiscovery.is_safe_navigation_target('https://example.com/account', 'Delete Account') is False


def test_native_har_sensitive_values_are_redacted(tmp_path: Path) -> None:
    ws = src1_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://authorized.example')
    recorder = src1_HarRecorder(ws)
    target = recorder.prepare_path()
    target.write_text('{"log":{"entries":[{"request":{"url":"https://authorized.example/api?token=secret123","headers":[{"name":"Authorization","value":"Bearer secret"}],"queryString":[{"name":"token","value":"secret123"}],"postData":{"text":"password=secret"}},"response":{"headers":[]}}]}}', encoding='utf-8')
    recorder.redact_sensitive_data()
    saved = target.read_text(encoding='utf-8')
    assert 'secret123' not in saved
    assert 'Bearer secret' not in saved
    assert 'password=secret' not in saved
    assert '[REDACTED]' in saved


@src1_pytest.mark.skipif(not src1_is_playwright_installed(), reason='Playwright not installed')
def test_live_playwright_spa_crawl_har_and_inventory(tmp_path: Path) -> None:
    server = src1_ThreadingHTTPServer(('127.0.0.1', 0), src1__SpaTestHandler)
    port = server.server_address[1]
    thread = src1_threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f'http://127.0.0.1:{port}'
        ws = src1_WorkspaceManager(project_root=tmp_path)
        scan_dir = ws.init_scan(base_url)
        (tmp_path / 'config').mkdir(exist_ok=True)
        (tmp_path / 'config' / 'settings.yaml').write_text('assessment:\n  mode: inactive\nbrowser:\n  proxy:\n    enabled: false\n')
        policy = src1_ScopePolicy(allowed_domains=['127.0.0.1'], allowed_ports=[port], allow_private_ips=True)
        engine = src1_ScopeEngine(policy)
        cov = src1_CoverageTracker(ws)
        stage_def = next(s for s in src1_STAGE_DEFINITIONS if s.stage_id == 'browser_capture')
        ctx = src1_ExecutionContext(target=base_url, workspace=ws, scope_engine=engine, coverage=cov, config={'assessment': {'mode': 'inactive'}, 'scope': {'check_dns': False}, 'browser': {'headless': True, 'max_pages': 10, 'max_depth': 1, 'settle_wait_ms': 500, 'capture_screenshots': True, 'record_har': True}}, upstream_artifacts={'domain_enumeration': {'discovery/subdomains.json': {'hosts': [{'hostname': '127.0.0.1', 'url': f'{base_url}/'}]}}})
        result = src1_run_browser_capture(ctx, stage_def)
        if result.status == src1_StageStatus.SKIPPED:
            src1_pytest.skip(result.summary)
        assert result.status == src1_StageStatus.SUCCESS
        assert (scan_dir / 'browser/traffic.har').exists()
        assert (scan_dir / 'browser/console_events.json').exists()
        assert (scan_dir / 'browser/screenshots/page_001.png').exists()
        crawl = ws.read_json('browser/crawl_routes.json')
        visited_urls = {p['url'] for p in crawl['visited_pages']}
        assert f'{base_url}/' in visited_urls
        assert f'{base_url}/orders' in visited_urls
        assert f'{base_url}/logout' not in visited_urls
        assert crawl['blocked_out_of_scope_requests_count'] >= 1
        out_of_scope = ws.read_json('browser/out_of_scope_observed.json')
        assert out_of_scope['count'] >= 1
        assert 'evil.example' in out_of_scope['hosts']
        assert any(
            item['host'] == 'evil.example'
            and item['check'] in {
                'browser_target_url', 'browser_redirect_url',
                'browser_websocket_url', 'browser_ws_message_url',
            }
            and item['identity']
            for item in out_of_scope['items']
        )
        console_data = ws.read_json('browser/console_events.json')
        assert any('[REDACTED_SECRET]' in ev['message'] for ev in console_data['events'])
        inv = ws.read_json('inventory/unified_endpoints.json')
        paths = {ep['path'] for ep in inv['endpoints']}
        assert '/api/orders' in paths
        assert '/api/orders/search' in paths
    finally:
        server.shutdown()


def test_network_capture_records_body_schema_without_body_values():
    from security_analyzer.browser.network_capture import _body_schema
    schema = _body_schema('{"email":"person@example.com","password":"not-to-store","profile":{"age":31}}', 'application/json')
    assert schema == {'format': 'json', 'schema': {'email': 'string', 'password': 'string', 'profile': {'age': 'number'}}}
    assert 'person@example.com' not in str(schema)
    assert 'not-to-store' not in str(schema)


def test_default_blocks_without_proxy(monkeypatch):
    src2__env(monkeypatch)
    policy = src2_ScopePolicy(allowed_domains=['localhost'], allow_private_ips=True)
    assert src2_resolve_browser_egress(src2_validate_settings({}), policy).mode == 'blocked'


def test_proxy_mode_wins(monkeypatch):
    from security_analyzer.core import egress as egress_module

    src2__env(monkeypatch, 'http://127.0.0.1:3128', '1')
    monkeypatch.delenv('SECURITY_ANALYZER_PROXY_TRANSPORT', raising=False)
    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda _url: True)
    policy = src2_ScopePolicy(allowed_domains=['app.example'])
    assert src2_resolve_browser_egress(src2_validate_settings({}), policy).mode == 'proxy'


def test_native_run_auto_detects_verified_configured_scope_proxy(monkeypatch):
    from security_analyzer.core import egress as egress_module

    src2__env(monkeypatch)
    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda _url: True)
    config = src2_validate_settings({
        "browser": {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    })
    policy = src2_ScopePolicy(allowed_domains=["app.example"])
    result = src2_resolve_browser_egress(config, policy)
    assert result.mode == "proxy"
    assert result.proxy_url == "http://127.0.0.1:3128"


def test_native_run_does_not_trust_unverified_configured_proxy(monkeypatch):
    from security_analyzer.core import egress as egress_module

    src2__env(monkeypatch)
    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda _url: False)
    config = src2_validate_settings({
        "browser": {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    })
    policy = src2_ScopePolicy(allowed_domains=["app.example"])
    assert src2_resolve_browser_egress(config, policy).mode == "blocked"


def test_lab_mode_allowed_only_for_private_scope(monkeypatch):
    src2__env(monkeypatch)
    config = src2_validate_settings({'browser': {'lab_mode': True}})
    lab = src2_ScopePolicy(allowed_domains=['localhost', '127.0.0.1'], allow_private_ips=True)
    assert src2_resolve_browser_egress(config, lab).mode == 'lab'
    public = src2_ScopePolicy(allowed_domains=['app.example'], allow_private_ips=True)
    assert src2_resolve_browser_egress(config, public).mode == 'blocked'
    no_private = src2_ScopePolicy(allowed_domains=['localhost'], allow_private_ips=False)
    assert src2_resolve_browser_egress(config, no_private).mode == 'blocked'
    assert src2_policy_is_lab_only(lab) is True


def test_lab_mode_must_be_boolean():
    import pytest

    from security_analyzer.core.exceptions import ConfigurationError
    with pytest.raises(ConfigurationError):
        src2_validate_settings({'browser': {'lab_mode': 'yes'}})


def test_crawler_skips_logout_pay_delete_actions():
    safe = src2_RouteDiscovery.is_safe_navigation_target
    assert safe('https://t.example/dashboard')
    for bad in ('/logout', '/checkout', '/account/delete', '/api/transfer'):
        assert not safe(f'https://t.example{bad}')
    assert not safe('https://t.example/profile', label_hint='Delete account')


def test_shared_proxy_policy_accepts_host_and_compose_proxy(monkeypatch):
    from security_analyzer.core.egress import is_trusted_scope_proxy
    assert is_trusted_scope_proxy('http://127.0.0.1:3128')
    assert is_trusted_scope_proxy('http://[::1]:3128')
    monkeypatch.setenv('SECURITY_ANALYZER_PROXY_TRANSPORT', 'docker')
    assert is_trusted_scope_proxy('http://egress-proxy:3128')
    monkeypatch.delenv('SECURITY_ANALYZER_PROXY_TRANSPORT', raising=False)
    assert not is_trusted_scope_proxy('http://egress-proxy:3128')
    assert not is_trusted_scope_proxy('http://egress-proxy:8080')
    assert not is_trusted_scope_proxy('http://proxy.example:3128')
    assert not is_trusted_scope_proxy('http://user:pass@127.0.0.1:3128')
    assert not is_trusted_scope_proxy('https://127.0.0.1:3128')
    assert not is_trusted_scope_proxy('http://127.0.0.1:3128/proxy.pac')
    assert not is_trusted_scope_proxy('http://egress-proxy:3128/extra')


def test_proxy_mode_rejects_untrusted_proxy_endpoint(monkeypatch):
    src2__env(monkeypatch, 'http://proxy.example:3128', '1')
    policy = src2_ScopePolicy(allowed_domains=['app.example'])
    result = src2_resolve_browser_egress(src2_validate_settings({}), policy)
    assert result.mode == 'blocked'
    assert 'not an approved loopback or Docker scope-aware proxy endpoint' in result.reason


def test_enforced_host_proxy_must_pass_scope_proxy_healthcheck(monkeypatch):
    from security_analyzer.core import egress as egress_module

    src2__env(monkeypatch, 'http://127.0.0.1:3128', '1')
    monkeypatch.delenv('SECURITY_ANALYZER_PROXY_TRANSPORT', raising=False)
    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda _url: False)
    policy = src2_ScopePolicy(allowed_domains=['app.example'])

    result = src2_resolve_browser_egress(src2_validate_settings({}), policy)

    assert result.mode == 'blocked'
    assert 'not a verified RIFTAVYR scope-aware proxy' in result.reason


def test_proxy_mode_accepts_docker_compose_scope_proxy(monkeypatch):
    src2__env(monkeypatch, 'http://egress-proxy:3128', '1')
    monkeypatch.setenv('SECURITY_ANALYZER_PROXY_TRANSPORT', 'docker')
    policy = src2_ScopePolicy(allowed_domains=['app.example'])
    result = src2_resolve_browser_egress(src2_validate_settings({}), policy)
    assert result.mode == 'proxy'
    assert result.proxy_url == 'http://egress-proxy:3128'


def test_browser_manager_honors_dns_setting() -> None:

    class _Engine:
        called_with = None

        def evaluate_url(self, url: str, *, check_dns: bool=False):
            self.called_with = check_dns

            class _Decision:
                allowed = True
                normalized_url = url
                reason = ''
            return _Decision()
    engine = _Engine()
    manager = src3_ScopedBrowserManager(engine, check_dns=False)
    route = src3__Route('https://example.com/')
    manager._intercept_route(route)
    assert engine.called_with is False


def test_browser_manager_accepts_only_trusted_scope_proxy():
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=["target.example"]))
    manager = src3_ScopedBrowserManager(
        engine, scope_proxy_server="http://127.0.0.1:3128"
    )
    assert manager.scope_proxy_server == "http://127.0.0.1:3128"
    with pytest.raises(ValueError, match="trusted local RIFTAVYR proxy"):
        src3_ScopedBrowserManager(
            engine, scope_proxy_server="http://proxy.example:3128"
        )


def test_endpoint_normalizer_accepts_and_persists_page_title() -> None:
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['example.com']))
    normalizer = src3_EndpointNormalizer(engine)
    endpoint = normalizer.normalize('https://example.com/account', title='Account Overview', source='playwright_navigation')
    assert endpoint is not None
    assert endpoint.title == 'Account Overview'


def test_network_capture_redacts_custom_session_and_secret_headers() -> None:
    safe = src3_sanitize_headers({'Authorization': 'Bearer token', 'X-Session-ID': 'session-secret', 'X-Client-Secret': 'client-secret', 'X-Request-ID': 'req-123', 'Accept': 'application/json'})
    assert safe['Authorization'] == '[REDACTED]'
    assert safe['X-Session-ID'] == '[REDACTED]'
    assert safe['X-Client-Secret'] == '[REDACTED]'
    assert safe['X-Request-ID'] == 'req-123'
    assert safe['Accept'] == 'application/json'


def test_browser_requests_obey_scan_wide_request_budget() -> None:
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['example.com']))
    governor = src3_ResourceGovernor({'max_total_requests': 1, 'max_external_processes': 2, 'max_concurrent_processes': 1, 'max_response_bytes': 1024, 'max_process_output_bytes': 1024, 'max_scan_duration_sec': 30, 'requests_per_host_per_sec': 100, 'max_concurrent_requests': 1})
    manager = src3_ScopedBrowserManager(engine, resource_governor=governor, check_dns=False)
    first = src3__Route('https://example.com/')
    manager._intercept_route(first)
    assert not first.aborted
    second = src3__Route('https://example.com/second')
    manager._intercept_route(second)
    assert second.aborted
    assert manager.budget_blocked_requests == 1
    assert governor.requests_used == 1


def test_har_redacts_sensitive_values_in_absolute_and_relative_location_headers(tmp_path: Path) -> None:
    import json

    from security_analyzer.browser.har_recorder import HarRecorder
    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example")
    har_path = workspace.resolve_path("browser/traffic.har")
    har_path.parent.mkdir(parents=True, exist_ok=True)
    har_path.write_text(
        json.dumps({
            "log": {"entries": [{
                "request": {
                    "url": "https://authorized.example/start?token=request-secret",
                    "headers": [],
                },
                "response": {
                    "headers": [
                        {"name": "Location", "value": "https://authorized.example/next?access_token=redirect-secret"},
                        {"name": "Location", "value": "/login?session_id=relative-secret"},
                        {"name": "Location", "value": "/continue/eyJhbGciOiJIUzI1NiJ9.payloadSegment123.signatureSegment456"},
                        {"name": "Location", "value": "/redirect?next=https%3A%2F%2Fauthorized.example%2Fcallback%3Ftoken%3Dnested-secret"},
                    ],
                    "redirectURL": "https://authorized.example/final?password=redirect-password",
                },
            }]},
        }),
        encoding="utf-8",
    )

    HarRecorder(workspace).sanitize_and_summarize()
    saved = har_path.read_text(encoding="utf-8")
    for secret in (
        "request-secret",
        "redirect-secret",
        "relative-secret",
        "redirect-password",
        "eyJhbGciOiJIUzI1NiJ9.payloadSegment123.signatureSegment456",
        "nested-secret",
    ):
        assert secret not in saved
    assert "[REDACTED]" in saved


def test_route_discovery_uses_shared_destructive_request_policy() -> None:
    from types import SimpleNamespace

    from security_analyzer.browser.route_discovery import RouteDiscovery

    snapshot = {
        "links": [
            {"href": "/account/profile", "text": "Profile"},
            {"href": "/account/unsubscribe", "text": "Unsubscribe"},
            {"href": "/api/orders/submit", "text": "Continue"},
            {"href": "/account/preferences", "text": "Delete account"},
        ],
        "forms": [
            {"action": "/api/search", "method": "GET", "inputs": ["q"]},
            {"action": "/api/orders/submit", "method": "GET", "inputs": ["id"]},
            {"action": "/api/orders", "method": "POST", "inputs": ["id"]},
        ],
        "inlineScripts": "const a='/api/profile'; const b='/api/submit';",
        "locationHref": "https://authorized.example/",
    }
    page = SimpleNamespace(evaluate=lambda _script: snapshot)
    result = RouteDiscovery().extract_from_page(page, "https://authorized.example/")

    assert "https://authorized.example/account/profile" in result["links"]
    assert "https://authorized.example/account/unsubscribe" not in result["links"]
    assert "https://authorized.example/api/orders/submit" not in result["links"]
    assert "https://authorized.example/account/preferences" not in result["links"]

    forms = result["forms"]
    assert forms[0].is_potentially_mutating is False
    assert forms[1].is_potentially_mutating is True
    assert forms[2].is_potentially_mutating is True
    assert "https://authorized.example/api/profile" in result["spa_routes"]
    assert "https://authorized.example/api/submit" not in result["spa_routes"]


def test_proxy_header_redaction_and_http_parser():
    headers = redact_headers({
        "Authorization": "Bearer very-secret",
        "Cookie": "session=secret",
        "Accept": "application/json",
    })
    assert headers["Authorization"] == "[REDACTED]"
    assert headers["Cookie"] == "[REDACTED]"
    assert headers["Accept"] == "application/json"
    method, path, parsed, body = ProxyService._parse_request(
        b"POST /api HTTP/1.1\r\nHost: authorized.example\r\nContent-Type: application/json\r\n\r\n{}"
    )
    assert (method, path) == ("POST", "/api")
    assert parsed["Host"] == "authorized.example"
    assert body == b"{}"


def test_proxy_parser_rejects_malformed_and_oversized_requests():
    with pytest.raises(ValueError, match="Malformed"):
        ProxyService._parse_request(b"not an HTTP request")
    with pytest.raises(ValueError, match="exceeds"):
        ProxyService._parse_request(b"x" * (1024 * 1024 + 1))


def test_burp_backend_rejects_unsafe_endpoints_and_inputs():
    with pytest.raises(ValueError):
        BurpBackend(base_url="http://burp.remote", token="x")
    with pytest.raises(ValueError):
        BurpBackend(base_url="http://user:pass@127.0.0.1:1337", token="x")
    backend = BurpBackend(base_url="http://127.0.0.1:1337", token="x")
    for limit in (0, 101):
        with pytest.raises(ValueError):
            asyncio.run(backend.list_requests(limit=limit))
    with pytest.raises(ValueError):
        asyncio.run(backend.list_requests(filter_query="x\nInjected: yes"))
    with pytest.raises(ValueError):
        asyncio.run(backend.get_request("x" * 129))


def test_burp_backend_exposes_paginated_history():
    assert callable(getattr(BurpBackend, "list_requests_page", None))


def test_burp_backend_connects_without_token():
    backend = BurpBackend(base_url="http://127.0.0.1:1337")
    assert backend.status()["state"] == "disconnected"


def test_burp_backend_local_fake_bridge_auth_and_operations():
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, payload):
            raw = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            assert self.headers.get("Authorization") is None
            if self.path == "/health":
                return self._reply({"ok": True})
            if self.path.startswith("/history/"):
                return self._reply({"id": "req1", "url": "http://127.0.0.1/", "request_raw_b64": "R0VUIC8gSFRUUC8xLjENCg0K"})
            if self.path.startswith("/history?"):
                return self._reply({"requests": [{"id": "req1", "method": "GET", "url": "http://127.0.0.1/", "status": 200, "length": 0}]})
            if self.path.startswith("/sitemap?"):
                return self._reply({"entries": []})
            return self._reply({})

        def do_POST(self):
            assert self.headers.get("Authorization") is None
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            return self._reply({"status": 200, "response_raw_b64": "SFRUUC8xLjEgMjAwIE9LDQoNCg=="})

        def log_message(self, *_args):
            pass

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except OSError as exc:
        pytest.skip(f"sandbox disallows local socket binding: {type(exc).__name__}")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        backend = BurpBackend(base_url=f"http://127.0.0.1:{server.server_port}")
        async def exercise():
            await backend.connect()
            assert (await backend.list_requests())[0]["id"] == "req1"
            assert (await backend.get_request("req1"))["id"] == "req1"
            assert (await backend.send_raw(host="127.0.0.1", port=80, tls=False, raw=b"GET / HTTP/1.1\r\n\r\n"))["status"] == 200
        asyncio.run(exercise())
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_proxy_config_separates_burp_rest_api_from_riftavyr_bridge(monkeypatch):
    from security_analyzer.integrations.proxy.config import ProxyConfig

    monkeypatch.delenv("RIFTAVYR_BURP_URL", raising=False)
    monkeypatch.delenv("RIFTAVYR_PROXY_PROVIDER", raising=False)
    config = ProxyConfig.from_env()
    assert config.burp_url == "http://127.0.0.1:1338"
    assert config.provider == "auto"


def test_native_backend_reads_only_riftavyr_metadata(tmp_path):
    from security_analyzer.integrations.proxy.native_backend import NativeBrowserBackend

    class Workspace:
        def resolve_path(self, relative):
            return tmp_path / relative

    path = tmp_path / "logs" / "proxy_history.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "event": "browser_capture",
        "request_id_hash": "a" * 64,
        "url": "https://authorized.example/api/profile?token=secret",
        "method": "GET",
        "status": 200,
    }) + "\n", encoding="utf-8")
    backend = NativeBrowserBackend(Workspace())

    async def exercise():
        rows = await backend.list_requests()
        assert len(rows) == 1
        assert rows[0]["method"] == "GET"
        item = await backend.get_request("a" * 64)
        # Native backend returns a minimal, flagged-synthesized request (no headers/bodies).
        assert item["synthesized"] is True
        assert item["request_raw_available"] is True
        assert b"Cookie" not in item["request"]["raw"]
        with pytest.raises(ProxyUnavailable, match="native replay refused"):
            await backend.send_raw(host="authorized.example", port=443, tls=True, raw=b"GET / HTTP/1.1\r\n\r\n")

    asyncio.run(exercise())


def test_proxy_factory_auto_selects_burp_without_token_when_enabled(monkeypatch, tmp_path):
    from security_analyzer.integrations.factory import build_proxy_service
    from security_analyzer.integrations.proxy.burp_client import BurpBackend

    monkeypatch.setenv("RIFTAVYR_PROXY_PROVIDER", "auto")
    monkeypatch.setenv("RIFTAVYR_BURP_ENABLED", "true")
    monkeypatch.delenv("RIFTAVYR_BURP_TOKEN", raising=False)
    monkeypatch.setenv("RIFTAVYR_BURP_URL", "http://127.0.0.1:1338")

    class Workspace:
        pass

    service = build_proxy_service(Workspace())
    assert isinstance(service.client, BurpBackend)


def test_proxy_lifecycle_uses_bounded_retries_and_classifies_auth():
    from security_analyzer.integrations.proxy.lifecycle import connect_bounded

    class Unavailable:
        def __init__(self):
            self.calls = 0
        async def connect(self):
            self.calls += 1
            raise ProxyUnavailable("Burp bridge HTTP 401")

    backend = Unavailable()
    health = asyncio.run(connect_bounded(backend, attempts=3))
    assert health.state == "AUTH_FAILED"
    assert health.attempts == 1
    assert backend.calls == 1


def test_proxy_lifecycle_caps_transient_retries():
    from security_analyzer.integrations.proxy.lifecycle import connect_bounded

    class Flaky:
        def __init__(self):
            self.calls = 0
        async def connect(self):
            self.calls += 1
            raise ProxyUnavailable("connection refused")

    backend = Flaky()
    health = asyncio.run(connect_bounded(backend, attempts=3))
    assert health.state == "UNAVAILABLE"
    assert health.attempts == 3
    assert backend.calls == 3


def test_proxy_service_native_health_is_available(tmp_path):
    from security_analyzer.integrations.factory import build_proxy_service

    class Workspace:
        def resolve_path(self, relative):
            return tmp_path / relative

    async def exercise():
        service = build_proxy_service(Workspace(), provider="native")
        health = await service.connect()
        assert health["state"] == "AVAILABLE"
        assert health["provider"] == "native"
        await service.close()

    asyncio.run(exercise())


def test_proxy_service_honors_bounded_reconnect_configuration(tmp_path):
    from security_analyzer.integrations.proxy.service import ProxyService

    class Backend:
        async def connect(self):
            raise RuntimeError("bridge offline")
        async def close(self):
            return None

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", "scan-proxy")
    service = ProxyService(Backend(), workspace)
    service.configured_provider = "burp"
    service.reconnect_enabled = False
    health = asyncio.run(service.connect())
    assert health["state"] == "UNAVAILABLE"
    assert health["attempts"] == 1

    service.provider_enabled = False
    health = asyncio.run(service.connect())
    assert health["state"] == "DISABLED"
    assert health["attempts"] == 0


# ============================================================================
# merged from test_stage_06_directory_discovery.py
# ============================================================================
"""Stage 06 - directory_discovery: 3 tests (consolidated from the original per-topic test files)."""


from security_analyzer.core.coverage_tracker import CoverageTracker as src3_CoverageTracker  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src3_StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src3_WorkspaceManager  # noqa: E402
from security_analyzer.discovery.directory_discovery import _run_ffuf as src4__run_ffuf  # noqa: E402


def test_ffuf_requires_runtime_proxy(monkeypatch):
    from security_analyzer.discovery.directory_discovery import _run_ffuf
    monkeypatch.delenv('SECURITY_ANALYZER_PROXY', raising=False)
    monkeypatch.setattr('security_analyzer.discovery.directory_discovery.scanner_binary', lambda _: '/usr/bin/ffuf')
    hits, skipped, reason = _run_ffuf('https://authorized.test', [], workspace=None, scope_engine=None, coverage=None, stage_id='directory_discovery', check_dns=False, max_threads=1)
    assert hits == []
    assert skipped == 0
    assert 'proxy is unavailable' in reason


def test_ffuf_refuses_unbounded_execution_without_governor(monkeypatch):
    monkeypatch.setattr('security_analyzer.discovery.directory_discovery.scanner_binary', lambda _: '/usr/bin/ffuf')
    monkeypatch.setenv('SECURITY_ANALYZER_PROXY', 'http://127.0.0.1:3128')
    monkeypatch.setenv('SECURITY_ANALYZER_EGRESS_ENFORCED', '1')
    hits, skipped, reason = src4__run_ffuf('https://example.com/', ['admin'], workspace=None, scope_engine=None, coverage=None, stage_id='directory_discovery', check_dns=False, max_threads=2, governor=None)
    assert hits == []
    assert skipped == 0
    assert 'ResourceGovernor' in reason


def test_directory_discovery_is_partial_when_ffuf_is_missing(tmp_path: Path, monkeypatch) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS
    from security_analyzer.discovery import directory_discovery

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_address[1]}/"
        workspace = src3_WorkspaceManager(project_root=tmp_path)
        workspace.init_scan(base_url)
        engine = src3_ScopeEngine(src3_ScopePolicy(
            allowed_domains=["127.0.0.1"],
            allowed_ports=[server.server_address[1]],
            allow_private_ips=True,
        ))
        coverage = src3_CoverageTracker(workspace)
        monkeypatch.setattr(directory_discovery, "scanner_binary", lambda _name: None)
        monkeypatch.setattr(directory_discovery, "_load_wordlist", lambda *_args, **_kwargs: ["robots.txt"])
        progress_events = []
        context = ExecutionContext(
            target=base_url,
            workspace=workspace,
            scope_engine=engine,
            coverage=coverage,
            config={
                "scope": {"check_dns": False},
                "limits": {"max_directory_words": 1, "max_urls_per_stage": 5, "max_concurrent_requests": 1},
                "timeouts": {"http_connect_sec": 2, "http_read_sec": 2, "directory_scan_sec": 5},
            },
            upstream_artifacts={
                "domain_enumeration": {
                    "discovery/subdomains.json": {
                        "hosts": [{"hostname": "127.0.0.1", "url": base_url}]
                    }
                }
            },
            progress_callback=progress_events.append,
        )
        stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "directory_discovery")
        result = directory_discovery.run_directory_discovery(context, stage)
        assert result.status == src3_StageStatus.SUCCESS
        progress_messages = [event["message"] for event in progress_events]
        assert any("Directory discovery initialized" in message for message in progress_messages)
        assert any("probing path 1/1" in message for message in progress_messages)
        assert result.metrics["targets_tested"] == 1
        skipped = coverage.snapshot().get("skipped_checks", [])
        assert any(row.get("check_name") == "ffuf" for row in skipped)
        assert not any("ffuf not installed" in note for note in workspace.read_json("discovery/directories.json")["notes"])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_capture_declares_domain_enumeration_as_direct_dependency() -> None:
    browser = next(
        item for item in src1_STAGE_DEFINITIONS
        if item.stage_id == "browser_capture"
    )
    assert "domain_enumeration" in browser.dependencies
    assert "domain_enumeration" not in browser.optional_dependencies



def test_directory_discovery_opens_host_circuit_and_continues_other_hosts(tmp_path: Path, monkeypatch) -> None:
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS
    from security_analyzer.discovery import directory_discovery

    class _SlowHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(3.0)
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_args):
            return

    class _FastHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_args):
            return

    servers = [
        ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler),
        ThreadingHTTPServer(("127.0.0.1", 0), _FastHandler),
    ]
    threads = [Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()
    try:
        urls = [f"http://127.0.0.1:{server.server_address[1]}/" for server in servers]
        workspace = src1_WorkspaceManager(project_root=tmp_path)
        workspace.init_scan(urls[0])
        engine = src3_ScopeEngine(src3_ScopePolicy(
            allowed_domains=["127.0.0.1"],
            allowed_ports=[server.server_address[1] for server in servers],
            allow_private_ips=True,
        ))
        coverage = src1_CoverageTracker(workspace)
        monkeypatch.setattr(directory_discovery, "scanner_binary", lambda _name: None)
        monkeypatch.setattr(directory_discovery, "_load_wordlist", lambda *_args, **_kwargs: ["robots.txt", "sitemap.xml", "openapi.json"])
        context = ExecutionContext(
            target=urls[0],
            workspace=workspace,
            scope_engine=engine,
            coverage=coverage,
            config={
                "scope": {"check_dns": False},
                "limits": {
                    "max_directory_words": 3,
                    "max_urls_per_stage": 6,
                    "max_concurrent_requests": 1,
                    "directory_host_failure_threshold": 2,
                },
                "timeouts": {
                    "http_connect_sec": 2,
                    "http_read_sec": 2,
                    "directory_connect_sec": 2,
                    "directory_read_sec": 2,
                    "directory_stage_sec": 60,
                    "directory_host_budget_sec": 30,
                },
            },
            upstream_artifacts={
                "domain_enumeration": {
                    "discovery/subdomains.json": {
                        "hosts": [
                            {"hostname": "slow.local", "url": urls[0]},
                            {"hostname": "fast.local", "url": urls[1]},
                        ]
                    }
                }
            },
        )
        stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "directory_discovery")
        result = directory_discovery.run_directory_discovery(context, stage)
        payload = workspace.read_json("discovery/directories.json")
        assert result.status == src1_StageStatus.PARTIAL
        assert result.reusable_partial is True
        assert result.metrics["host_failures"] == 1
        assert result.metrics["request_failures"] == 2
        assert payload["bounded_partial"] is True
        assert payload["host_failures"][0]["reason"] == "consecutive_transport_failures"
        assert payload["targets_tested"] >= 4
        assert payload["targets_skipped"] == 0
        assert payload["pending_tasks"]
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2)


def test_graphql_operation_metadata_is_not_truncated_at_8192_characters() -> None:
    import json

    from security_analyzer.browser.network_capture import _graphql_metadata

    query = (" " * 8200) + "query CompleteOperation { account { id } }"
    result = _graphql_metadata(json.dumps({"query": query}), "application/json")
    assert result["operations"][0]["operation_type"] == "query"
    assert result["operations"][0]["operation_name"] == "CompleteOperation"


# ============================================================================
# Merged from legacy tests/test_step4_completion_driven.py
# ============================================================================
class _Workspace:
    scan_id = "step4-test"
    def __init__(self, root: Path):
        self.root = root
        self.events = []
    def resolve_path(self, rel):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
    def append_jsonl(self, rel, row):
        self.events.append((rel, row))
    def write_json_atomic(self, rel, payload):
        import json
        path = self.resolve_path(rel)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path
    def file_sha256(self, rel):
        import hashlib
        return hashlib.sha256(self.resolve_path(rel).read_bytes()).hexdigest()


def test_browser_config_no_longer_requires_workload_caps():
    cfg = validate_settings({"browser": {"navigation_timeout_ms": 45000, "navigation_retries": 1, "settle_wait_ms": 100}})
    assert "max_pages" not in cfg["browser"]
    assert "max_identities" not in cfg["browser"]
    assert "max_screenshots" not in cfg["browser"]


def test_network_capture_ignores_legacy_exchange_count(tmp_path):
    workspace = _Workspace(tmp_path)
    capture = NetworkCapture(max_exchanges=1, workspace=workspace)
    assert not hasattr(capture, "max_exchanges")
    assert capture.exchanges() == []


def test_console_monitor_accepts_legacy_max_events_without_enforcing_it(tmp_path):
    monitor = ConsoleMonitor(_Workspace(tmp_path), max_events=1)
    assert not hasattr(monitor, "max_events")


def test_screenshot_capture_accepts_legacy_count_without_enforcing_it(tmp_path):
    capture = ScreenshotCapture(_Workspace(tmp_path), max_screenshots=1)
    assert not hasattr(capture, "max_screenshots")


class _Request:
    def __init__(self, index: int):
        self.url = f"https://app.example.test/api/{index}?token=secret"
        self.method = "GET"
        self.headers = {"content-type": "application/json"}
        self.resource_type = "xhr"
        self.post_data = None
        self._impl_obj = type("Impl", (), {"_guid": f"request-{index}"})()


class _Message:
    type = "error"
    text = "failure"
    location = {"url": "https://app.example.test/app.js", "lineNumber": 1}


class _Page:
    url = "https://app.example.test/"
    def evaluate(self, _script):
        return None
    def screenshot(self, path, full_page=False):
        Path(path).write_bytes(b"png")


def test_network_capture_records_more_than_legacy_limit_and_streams(tmp_path):
    workspace = _Workspace(tmp_path)
    capture = NetworkCapture(max_exchanges=1, workspace=workspace)
    for index in range(3):
        capture._on_request(_Request(index))
    assert len(capture.exchanges()) == 3
    request_rows = [row for rel, row in workspace.events if rel.endswith("network_exchanges.jsonl")]
    assert len(request_rows) == 3
    assert all("secret" not in row["url"] for row in request_rows)


def test_console_capture_records_more_than_legacy_limit(tmp_path):
    workspace = _Workspace(tmp_path)
    monitor = ConsoleMonitor(workspace, max_events=1)
    page = _Page()
    for _ in range(3):
        monitor._on_console(page, _Message())
    result = monitor.save()
    assert result["total_events"] == 3
    assert len([row for rel, row in workspace.events if rel.endswith("console_events.jsonl")]) == 3


def test_screenshot_capture_records_more_than_legacy_limit(tmp_path):
    workspace = _Workspace(tmp_path)
    capture = ScreenshotCapture(workspace, max_screenshots=1)
    page = _Page()
    for index in range(3):
        assert capture.capture(page, f"https://app.example.test/page/{index}") is not None
    assert len(capture.records) == 3
    assert len([row for rel, row in workspace.events if rel.endswith("manifest.jsonl")]) == 3


def test_auth_profile_loader_has_no_fixed_identity_count(tmp_path):
    profile_file = tmp_path / "auth_profiles.yaml"
    identities = "\n".join(
        f"  user_{index}:\n    auth_method: bearer_token\n    token: token-{index}"
        for index in range(8)
    )
    profile_file.write_text("identities:\n" + identities + "\n", encoding="utf-8")
    profiles, _ = load_auth_profiles(profile_file)
    assert len(profiles) == 9  # anonymous plus all eight configured identities


def test_browser_frontier_checkpoint_is_private_and_atomic(tmp_path):
    path = tmp_path / "secrets" / "browser_frontier" / "identity.json"
    path.parent.mkdir(parents=True)
    _write_browser_frontier_checkpoint(path, {"state": "pending", "pending_frontier": [{"url": "https://app.example.test/"}]})
    assert json.loads(path.read_text(encoding="utf-8"))["state"] == "pending"
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_browser_capture_bypasses_cumulative_request_quota_but_keeps_slots():
    governor = ResourceGovernor({
        "max_total_requests": 1, "max_concurrent_requests": 1,
        "requests_per_host_per_sec": 1000000, "max_concurrent_processes": 1,
        "max_response_bytes": 1024, "max_process_output_bytes": 1024,
    })
    with governor.stage_execution("browser_capture"):
        for _ in range(2):
            governor.acquire_request("https://app.example.test/", timeout=1)
            governor.release_request()
    assert governor.snapshot()["quota_requests_used"] == 0
    assert governor.snapshot()["requests_used"] == 2


def test_http_probe_streams_full_body_to_private_durable_evidence(tmp_path):
    class Client:
        def request(self, method, url, *, stage_id, allow_redirects, response_chunk_callback):
            response_chunk_callback(b"large-")
            response_chunk_callback(b"response-body")
            return SimpleNamespace(content=b"preview", status_code=200)
    workspace = _Workspace(tmp_path)
    endpoint = SimpleNamespace(url="https://app.example.test/", endpoint_id="ep1")
    kind, response, _elapsed = _probe_one(
        Client(), endpoint, "GET", "http_probing", float("inf"), threading.Event(), workspace
    )
    assert kind == "ok"
    evidence_ref = response._riftavyr_body_evidence_ref
    evidence_path = workspace.resolve_path(evidence_ref)
    assert evidence_path.read_bytes() == b"large-response-body"
    assert os.stat(evidence_path).st_mode & 0o777 == 0o600


# ============================================================================
# Merged from legacy tests/test_step4_completion_driven_assessments.py
# ============================================================================
def test_assessment_stages_16_to_18_use_completion_driven_contract():
    assert {"sqlmap_assessment", "zap_assessment", "nuclei_assessment"} <= COMPLETION_DRIVEN_STAGE_IDS


def test_streamed_scanner_stdout_is_not_lost_to_preview_capture_limit():
    from security_analyzer.runtime.tool_executor import _read_bounded

    async def run():
        stream = asyncio.StreamReader()
        stream.feed_data(b"line-one\nline-two\nline-three\n")
        stream.feed_eof()
        received = []
        captured, truncated = await _read_bounded(stream, 5, on_line=received.append)
        return captured, truncated, received

    captured, truncated, received = asyncio.run(run())
    assert captured == b"line-"
    assert truncated is False
    assert received == ["line-one", "line-two", "line-three"]


def test_zap_task_ledger_skips_completed_origin_on_resume(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import security_analyzer.tools.adapters.zap as module

    class Workspace:
        scan_id = "zap-resume-test"
        def resolve_path(self, relative):
            path = tmp_path / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            return path
        def append_jsonl(self, relative, row):
            with self.resolve_path(relative).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(row) + "\n")
        def write_json_atomic(self, relative, payload):
            self.resolve_path(relative).write_text(json.dumps(payload), encoding="utf-8")

    class FakeClient:
        def __init__(self, calls):
            self.calls = calls
            self._gateway = SimpleNamespace(proxy_url="http://127.0.0.1:3128")
        def run(self, tool, target, options, *, strategy_id=None):
            self.calls.append((tool, target, options, strategy_id))
            return SimpleNamespace(
                ok=True, stdout='{"site":[{"alerts":[]}]}', reason="", category="ok",
                invocation_id=f"inv-{len(self.calls)}", exit_code=0, duration_sec=1.0,
                output_refs=(), output_truncated=False,
            )

    candidate = {
        "candidate_id": "zap-candidate", "origin": "https://app.example.test/",
        "url": "https://app.example.test/", "method": "GET",
        "source_stages": ["browser_capture"], "evidence_refs": ["browser/crawl_routes.json"],
    }
    monkeypatch.setattr(module, "_collect_candidates", lambda _ctx: ([dict(candidate)], 0, 0, [], "not_configured"))
    calls = []
    monkeypatch.setattr(module.StageToolClient, "from_context", lambda *a, **k: FakeClient(calls))
    ctx = SimpleNamespace(
        config={"zap_assessment": {"enabled": True, "baseline_enabled": True,
                                   "active_scan_enabled": False, "active_scan_authorized": False},
                "timeouts": {"zap_assessment_sec": 120}},
        workspace=Workspace(), upstream_artifacts={},
    )
    stage = SimpleNamespace(stage_id="zap_assessment")
    first = module.run_zap_assessment(ctx, stage)
    assert first.status.value == "PARTIAL"  # active scan explicitly disabled
    first_call_count = len(calls)
    module.run_zap_assessment(ctx, stage)
    assert len(calls) == first_call_count
    rows = [json.loads(line) for line in ctx.workspace.resolve_path("analysis/zap_tasks.jsonl").read_text().splitlines()]
    assert any(row["state"] == "completed" and row["task_type"] == "zap_baseline_origin" for row in rows)


def test_nuclei_processes_inventory_beyond_legacy_target_and_url_caps(tmp_path, monkeypatch):
    import security_analyzer.scanners.nuclei_runner as module

    class Workspace:
        scan_id = "nuclei-scale-test"
        project_root = tmp_path

        def resolve_path(self, relative):
            path = tmp_path / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            return path

        def write_text_atomic(self, relative, content):
            path = self.resolve_path(relative)
            path.write_text(content, encoding="utf-8")
            return path

        def write_json_atomic(self, relative, payload):
            self.resolve_path(relative).write_text(json.dumps(payload), encoding="utf-8")

        def append_jsonl(self, relative, payload):
            with self.resolve_path(relative).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload) + "\n")

    class Inventory:
        def __init__(self, _workspace):
            self.rows = [
                SimpleNamespace(
                    canonical_url=f"https://app.example.test/path/{index}",
                    url=f"https://app.example.test/path/{index}",
                    reachable=True, excluded=False, endpoint_id=f"ep-{index}",
                )
                for index in range(2605)
            ]

        def all_endpoints(self):
            return self.rows

    class Scope:
        policy = SimpleNamespace(excluded_paths=())

        def evaluate_url(self, url, check_dns=True):
            return SimpleNamespace(allowed=True, normalized_url=url, reason="")

    class Coverage:
        def record_target_tested(self, *_args):
            return None

        def record_out_of_scope(self, *_args):
            raise AssertionError("all fixture targets are in scope")

        def record_skipped_check(self, *_args):
            return None

    class Governor:
        def __init__(self):
            self.calls = 0
            self.target_count = 0

        def run_process(self, command, **kwargs):
            self.calls += 1
            target_file = Path(command[command.index("-l") + 1])
            self.target_count = len(target_file.read_text(encoding="utf-8").splitlines())
            return SimpleNamespace(
                returncode=0, stdout="", stderr="", timed_out=False,
                inactivity_timed_out=False, cancelled=False,
                output_truncated=False, callback_error="",
            )

    governor = Governor()
    (tmp_path / "exposure-template.yaml").write_text(
        "id: exposure-template\ninfo:\n  name: Exposure\n  severity: medium\n  tags: exposure\nhttp: []\n",
        encoding="utf-8",
    )
    (tmp_path / "sqli-template.yaml").write_text(
        "id: sqli-template\ninfo:\n  name: SQLi\n  severity: high\n  tags: sqli\nhttp: []\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(module, "scanner_binary", lambda _name: "/usr/bin/nuclei")
    monkeypatch.setattr(module, "UnifiedEndpointInventory", Inventory)
    monkeypatch.setattr(module, "resolve_nuclei_templates", lambda *_a, **_k: tmp_path)
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setattr(module, "_validated_local_proxy", lambda _url: True)

    ctx = SimpleNamespace(
        config={
            "assessment": {"mode": "inactive"},
            "nuclei": {
                "enabled": True, "tags": "exposure,misconfig",
                "severities": "low,medium,high,critical",
                "rate_limit": 25, "concurrency": 10, "bulk_size": 10,
                "per_host_timeout_sec": 10, "inactivity_timeout_sec": 30,
                "templates_dir": "", "automatic_scan": False,
                "max_targets": 1,
            },
            "limits": {"max_urls_per_stage": 1, "requests_per_host_per_sec": 5},
            "timeouts": {"nuclei_sec": 0},
            "scope": {"check_dns": False},
        },
        target="https://app.example.test/", workspace=Workspace(),
        scope_engine=Scope(), coverage=Coverage(), resource_governor=governor,
        progress_callback=None,
    )
    first = module.run_nuclei_assessment(ctx, SimpleNamespace(stage_id="nuclei_assessment"))
    assert first.status.value == "SUCCESS"
    assert governor.calls == 1
    assert governor.target_count == 2606  # root plus all 2,605 discovered routes
    assessment = json.loads(_workspace_path := (tmp_path / "analysis/nuclei_findings.json").read_text())
    assert assessment["template_inventory"]["eligible_templates"] == 1
    assert assessment["template_inventory"]["profile_excluded_templates"] == 1
    task_rows = [json.loads(line) for line in (tmp_path / "analysis/nuclei_tasks.jsonl").read_text().splitlines()]
    assert sum(row["task_type"] == "nuclei_target_template" and row["state"] == "completed" for row in task_rows) == 2606
    assert sum(row["task_type"] == "nuclei_target_template" and row["state"] == "excluded" for row in task_rows) == 2606
    second = module.run_nuclei_assessment(ctx, SimpleNamespace(stage_id="nuclei_assessment"))
    assert second.status.value == "SUCCESS"
    assert governor.calls == 1  # completed target/profile tasks are resumed without rerun


def test_testssl_json_array_is_incrementally_decoded_without_record_loss(tmp_path):
    from security_analyzer.scanners.tls_posture_scanner import (
        _iter_testssl_report,
        _map_testssl_findings,
        _testssl_report_usable,
    )

    report = tmp_path / "testssl.json"
    items = [
        {"id": "cert_expirationStatus", "severity": "HIGH", "finding": "certificate valid"},
        *[
            {"id": f"check_{index}", "severity": "MEDIUM", "finding": f"evidence-{index}"}
            for index in range(1400)
        ],
    ]
    report.write_text(json.dumps(items), encoding="utf-8")
    usable, reason = _testssl_report_usable(_iter_testssl_report(report))
    assert usable is True and reason == ""
    findings = _map_testssl_findings(_iter_testssl_report(report), "https://app.example.test/", set())
    assert len(findings) == 1401
    assert findings[-1]["evidence"] == "evidence-1399"
