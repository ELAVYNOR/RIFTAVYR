"""Security Analyzer step 5: authentication sessions, source intake and network mapping.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_13_stage03_auth_session_stage04_source_intake.py
- tests/test_14_stage03_dns_stage04_network_mapping.py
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
# Source section 1/2: test_stage_03_dns__04_network.py
# ==========================================================================
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest as pytest__14_stage03_dns_stage04_net  # noqa: E402
from security_analyzer.runtime.stage_tool_client import StageToolResult  # noqa: E402

from security_analyzer.core.coverage_tracker import CoverageTracker  # noqa: E402
from security_analyzer.core.exceptions import ArtifactValidationError  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import (  # noqa: E402
    STAGE_DEFINITIONS,
    StageResult,
    StageStatus,
    definition_by_id,
    validate_stage_artifacts,
)
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.integrations.cloud import (  # noqa: E402
    run_dns_intelligence_validation,
    run_network_service_mapping,
)

# ============================================================================
# Merged from legacy tests/test_13_stage03_auth_session_stage04_source_intake.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_03_auth_session_lifecycle__04_source_intake_analysis.py
# ==========================================================================
# ============================================================================
# merged from test_stage_03_auth_session_lifecycle.py
# ============================================================================
"""Stage 03 - auth_session_lifecycle: 10 tests (consolidated from the original per-topic test files)."""

import os as src4_os  # noqa: E402
import stat as src4_stat  # noqa: E402
import threading as src4_threading  # noqa: E402
from http.server import BaseHTTPRequestHandler as src4_BaseHTTPRequestHandler  # noqa: E402
from http.server import ThreadingHTTPServer as src4_ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace as src1_SimpleNamespace  # noqa: E402
from types import SimpleNamespace as src3_SimpleNamespace  # noqa: E402

from security_analyzer.authentication import AuthManager as src4_AuthManager  # noqa: E402
from security_analyzer.authentication import run_auth_session_lifecycle as src4_run_auth_session_lifecycle  # noqa: E402
from security_analyzer.authentication.session_storage_bridge import SessionStorageBridge as src2_SessionStorageBridge  # noqa: E402
from security_analyzer.authentication.session_storage_bridge import SessionStorageBridge as src4_SessionStorageBridge  # noqa: E402
from security_analyzer.browser.application_crawler import _identity_browser_settings as src3__identity_browser_settings  # noqa: E402
from security_analyzer.browser.browser_manager import ScopedBrowserManager as src3_ScopedBrowserManager  # noqa: E402
from security_analyzer.core.config_validation import validate_settings as src3_validate_settings  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src4_CoverageTracker  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src4_ExecutionContext  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src3_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src4_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src3_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src4_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src3_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src4_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src4_StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src3_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src4_WorkspaceManager  # noqa: E402


class src2__FakePage:

    def evaluate(self, _script):
        return {'origin': 'http://localhost:3000', 'entries': {'k': 'v'}}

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

class src4__AuthTestHandler(src4_BaseHTTPRequestHandler):
    active_tokens = {'token_a_v1', 'token_a_v2', 'token_b'}
    expired_tokens = {'token_a_expired'}

    def do_POST(self) -> None:
        if self.path == '/api/login':
            self._reply(200, '{"access_token":"token_a_v1","refresh_token":"refresh_a_1"}', headers={'Set-Cookie': 'sid=cookie_a; Path=/; HttpOnly'})
        elif self.path == '/api/refresh':
            self._reply(200, '{"access_token":"token_a_v2","refresh_token":"refresh_a_2"}')
        elif self.path == '/api/logout':
            auth = self.headers.get('Authorization', '')
            tok = auth.replace('Bearer ', '').strip()
            self.active_tokens.discard(tok)
            self._reply(200, '{"logged_out":true}')
        else:
            self._reply(404, '{"error":"not_found"}')

    def do_GET(self) -> None:
        auth = self.headers.get('Authorization', '')
        tok = auth.replace('Bearer ', '').strip()
        if self.path == '/api/me':
            if tok in self.expired_tokens:
                self._reply(401, '{"error":"token_expired"}')
            elif tok in self.active_tokens:
                self._reply(200, f'{{"user":"{tok}"}}')
            else:
                self._reply(401, '{"error":"unauthenticated"}')
        elif self.path == '/api/admin':
            if tok in self.active_tokens:
                self._reply(403, '{"error":"forbidden_role"}')
            else:
                self._reply(401, '{"error":"unauthenticated"}')
        else:
            self._reply(404, '{"error":"not_found"}')

    def _reply(self, code: int, body: str, headers: dict[str, str] | None=None) -> None:
        raw = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return


def test_authenticated_discovery_context_does_not_prove_endpoint_is_protected():
    from security_analyzer.deep_checks.authorization_idor import _endpoint_declared_protected
    endpoint = src1_SimpleNamespace(method='GET', path='/api/profile', authenticated=True)
    assert _endpoint_declared_protected([], endpoint) is False
    assert _endpoint_declared_protected([{'method': 'GET', 'path': '/api/profile', 'requires_auth': True}], endpoint) is True


def test_capture_from_page_reads_session_storage():
    origin, entries = src2_SessionStorageBridge.capture_from_page(src2__FakePage())
    assert origin == 'http://localhost:3000' and entries == {'k': 'v'}


def test_browser_auth_headers_are_bound_to_exact_origins() -> None:
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['example.com', 'cdn.example.com']))
    manager = src3_ScopedBrowserManager(engine, auth_headers={'Authorization': 'Bearer identity-token'}, auth_origins={'https://app.example.com'}, check_dns=False)
    same_origin = src3__Route('https://app.example.com/api/me', {'accept': 'application/json'})
    manager._intercept_route(same_origin)
    assert same_origin.continued_headers['Authorization'] == 'Bearer identity-token'
    other_in_scope_origin = src3__Route('https://cdn.example.com/assets/app.js', {'accept': '*/*', 'Authorization': 'Bearer identity-token', 'cookie': 'sid=identity-cookie'})
    manager._intercept_route(other_in_scope_origin)
    assert other_in_scope_origin.continued_headers is not None
    assert 'Authorization' not in other_in_scope_origin.continued_headers
    assert 'cookie' not in other_in_scope_origin.continued_headers
    assert not other_in_scope_origin.aborted


def test_browser_capture_does_not_require_authentication_lifecycle() -> None:
    definition = next(stage for stage in src3_STAGE_DEFINITIONS if stage.stage_id == 'browser_capture')
    assert 'auth_session_lifecycle' not in definition.dependencies


def test_browser_settings_validate_identity_and_capture_limits() -> None:
    cfg = src3_validate_settings({'browser': {'max_pages': 12, 'max_identities': 3, 'max_depth': 2, 'navigation_timeout_ms': 10000, 'settle_wait_ms': 100, 'max_screenshots': 4, 'max_console_events': 100, 'viewport': {'width': 1280, 'height': 720}}})
    assert cfg['browser']['max_identities'] == 3
    try:
        src3_validate_settings({'browser': {'max_identities': 0}})
    except Exception as exc:
        assert 'browser.max_identities' in str(exc)
    else:
        raise AssertionError('Invalid max_identities value was accepted')


def test_identity_browser_settings_filter_auth_and_session_storage_origins(tmp_path: Path) -> None:
    state_file = tmp_path / 'state.json'
    state_file.write_text('{"cookies": [], "origins": []}', encoding='utf-8')
    context = src3_SimpleNamespace(authenticated=True, session_valid=True, headers={'Authorization': 'Bearer identity-token'}, session_storage_by_origin={'https://app.example.com': {'tab': 'user-a'}, 'https://evil.test': {'tab': 'must-not-be-injected'}}, storage_state_path=state_file, to_playwright_storage_state=lambda default_origin: {'cookies': [{'name': 'sid', 'value': 'cookie-value', 'domain': '.example.com'}], 'origins': [{'origin': 'https://app.example.com', 'localStorage': [{'name': 'role', 'value': 'user'}]}, {'origin': 'https://evil.test', 'localStorage': [{'name': 'role', 'value': 'attacker'}]}]})
    profile = src3_SimpleNamespace(browser_auth_origins=['https://app.example.com', 'https://evil.test'])
    execution = src3_SimpleNamespace(target='https://app.example.com/', scope_engine=src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['example.com'])))
    headers, origins, session_storage, storage_path = src3__identity_browser_settings(execution, 'user_a', context, profile, check_dns=False)
    assert headers == {'Authorization': 'Bearer identity-token'}
    assert origins == {'https://app.example.com'}
    assert session_storage == {'https://app.example.com': {'tab': 'user-a'}}
    assert storage_path == {'cookies': [{'name': 'sid', 'value': 'cookie-value', 'domain': '.example.com'}], 'origins': [{'origin': 'https://app.example.com', 'localStorage': [{'name': 'role', 'value': 'user'}]}]}


def test_browser_capture_uses_separate_authenticated_identity_contexts(tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace as src3_SimpleNamespace

    from security_analyzer.browser import application_crawler
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.stage_registry import StageStatus

    class _FakePage:

        def __init__(self, url: str) -> None:
            self.url = url
            self.listeners = {}

        def on(self, event, callback) -> None:
            self.listeners[event] = callback

        def set_default_navigation_timeout(self, timeout) -> None:
            pass

        def set_default_timeout(self, timeout) -> None:
            pass

        def goto(self, url, **kwargs):
            self.url = url
            return src3_SimpleNamespace(status=200)

        def wait_for_timeout(self, timeout) -> None:
            pass

        def title(self) -> str:
            return 'Identity-aware test page'

        def evaluate(self, script):
            return {'links': [], 'forms': [], 'inlineScripts': '', 'locationHref': self.url}
    manager_calls = []

    class _FakeBrowserManager:

        def __init__(self, scope_engine, **kwargs) -> None:
            self.kwargs = kwargs
            self.blocked_requests = []
            self.budget_blocked_requests = 0
            self.page = _FakePage('about:blank')
            manager_calls.append(kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def new_page(self, timeout_ms=15000):
            return self.page
    monkeypatch.setattr(application_crawler, 'is_playwright_installed', lambda: True)
    monkeypatch.setattr(application_crawler, 'ScopedBrowserManager', _FakeBrowserManager)
    # This unit test covers identity separation; the proxy lifecycle is tested separately.
    monkeypatch.setattr(
        application_crawler,
        '_start_native_scope_proxy',
        lambda *args, **kwargs: (None, 'http://127.0.0.1:3128', None, ''),
    )
    monkeypatch.setenv('SECURITY_ANALYZER_PROXY', 'http://127.0.0.1:8080')
    monkeypatch.setenv('SECURITY_ANALYZER_EGRESS_ENFORCED', '1')
    workspace = src3_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://app.example.com')
    (tmp_path / 'config').mkdir(exist_ok=True)
    (tmp_path / 'config' / 'settings.yaml').write_text(
        'assessment:\n  mode: inactive\nbrowser:\n  proxy:\n    enabled: false\n',
        encoding='utf-8',
    )
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['example.com']))
    coverage = CoverageTracker(workspace)
    storage_state = tmp_path / 'identity-storage.json'
    storage_state.write_text('{"cookies": [], "origins": []}', encoding='utf-8')
    anonymous = src3_SimpleNamespace(identity_id='anonymous', role='anonymous', authenticated=False, session_valid=True, headers={}, session_storage_by_origin={}, storage_state_path=None)
    user_a = src3_SimpleNamespace(identity_id='user_a', role='standard_user', authenticated=True, session_valid=True, headers={'Authorization': 'Bearer user-a-token'}, session_storage_by_origin={'https://app.example.com': {'role': 'user'}}, storage_state_path=storage_state, to_playwright_storage_state=lambda default_origin: {'cookies': [{'name': 'sid', 'value': 'cookie-value', 'domain': '.example.com'}], 'origins': [{'origin': 'https://app.example.com', 'localStorage': [{'name': 'role', 'value': 'user'}]}]})

    class _AuthManager:
        profiles = {'anonymous': None, 'user_a': src3_SimpleNamespace(browser_auth_origins=['https://app.example.com'])}

        def list_identities(self):
            return ['anonymous', 'user_a']

        def get_context(self, identity_id):
            return {'anonymous': anonymous, 'user_a': user_a}[identity_id]
    context = ExecutionContext(target='https://app.example.com/', workspace=workspace, scope_engine=engine, coverage=coverage, config={'scope': {'check_dns': False}, 'browser': {'headless': True, 'max_pages': 2, 'max_depth': 0, 'navigation_timeout_ms': 3000, 'settle_wait_ms': 0, 'capture_screenshots': False, 'record_har': False, 'max_identities': 5}}, upstream_artifacts={
        'domain_enumeration': {'discovery/subdomains.json': {'hosts': [{'hostname': 'app.example.com', 'url': 'https://app.example.com/'}]}},
        'http_probing': {'discovery/http_probes.json': {'probes': [{'url': 'https://app.example.com/', 'reachable': True, 'status_code': 200}]}},
    }, auth_manager=_AuthManager())
    stage = next(item for item in src3_STAGE_DEFINITIONS if item.stage_id == 'browser_capture')
    result = application_crawler.run_browser_capture(context, stage)
    assert result.status == StageStatus.SUCCESS
    assert len(manager_calls) == 2
    user_call = next(call for call in manager_calls if call['auth_headers'])
    assert user_call['auth_headers'] == {'Authorization': 'Bearer user-a-token'}
    assert user_call['auth_origins'] == {'https://app.example.com'}
    assert user_call['storage_state'] == {'cookies': [{'name': 'sid', 'value': 'cookie-value', 'domain': '.example.com'}], 'origins': [{'origin': 'https://app.example.com', 'localStorage': [{'name': 'role', 'value': 'user'}]}]}
    assert user_call['session_storage_by_origin'] == {'https://app.example.com': {'role': 'user'}}
    crawl = workspace.read_json('browser/crawl_routes.json')
    assert [item['identity_id'] for item in crawl['identity_captures']] == ['anonymous', 'user_a']
    assert len(crawl['visited_pages']) == 2
    assert all(item['identity_id'] in {'anonymous', 'user_a'} for item in crawl['visited_pages'])
    for capture in crawl['identity_captures']:
        assert workspace.resolve_path(capture['artifacts']['console']).is_file()


def test_session_storage_is_scoped_to_origin() -> None:

    class _FakeBrowserContext:
        script = ''

        def add_init_script(self, script: str) -> None:
            self.script = script
    context = _FakeBrowserContext()
    src4_SessionStorageBridge.apply_to_browser_context(context, {'https://Example.com/': {'role_hint': 'user_a'}})
    assert 'https://example.com' in context.script
    assert '"role_hint": "user_a"' in context.script


def test_isolated_identities_refresh_and_secret_permissions(tmp_path: Path, monkeypatch) -> None:
    server = src4_ThreadingHTTPServer(('127.0.0.1', 0), src4__AuthTestHandler)
    port = server.server_address[1]
    thread = src4_threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f'http://127.0.0.1:{port}'
        monkeypatch.setenv('TEST_USER_B_TOK', 'token_b')
        profiles_yaml = tmp_path / 'auth_profiles.yaml'
        profiles_yaml.write_text(f'\nverify_logout_invalidation: true\nidentities:\n  user_a:\n    role: "user"\n    auth_method: "api_login"\n    login_url: "{base_url}/api/login"\n    whoami_url: "{base_url}/api/me"\n    refresh_url: "{base_url}/api/refresh"\n    logout_url: "{base_url}/api/logout"\n    credentials:\n      username: "alice@example.com"\n      password: "Password123!"\n    extra_headers:\n      X-Tenant-ID: "tenant-a"\n    session_storage:\n      "{base_url}":\n        tab_role: "alice"\n  user_b:\n    role: "user"\n    auth_method: "bearer_token"\n    whoami_url: "{base_url}/api/me"\n    token: "${{TEST_USER_B_TOK}}"\n', encoding='utf-8')
        ws = src4_WorkspaceManager(project_root=tmp_path)
        ws.init_scan(base_url)
        engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['127.0.0.1'], allowed_ports=[port], allow_private_ips=True))
        cov = src4_CoverageTracker(ws)
        stage_def = next(s for s in src4_STAGE_DEFINITIONS if s.stage_id == 'auth_session_lifecycle')
        ctx = src4_ExecutionContext(target=base_url, workspace=ws, scope_engine=engine, coverage=cov, config={'assessment': {'mode': 'inactive'}, 'auth_profiles_path': str(profiles_yaml)})
        result = src4_run_auth_session_lifecycle(ctx, stage_def)
        assert result.status == src4_StageStatus.SUCCESS
        audit = ws.read_json('analysis/auth_sessions.json')
        assert next(r for r in audit['records'] if r['identity']['identity_id'] == 'user_a')['logout_invalidation']['server_invalidated_session'] is True
        mgr: src4_AuthManager = ctx.auth_manager
        ctx_a = mgr.get_context('user_a')
        ctx_b = mgr.get_context('user_b')
        ctx_anon = mgr.get_context('anonymous')
        assert ctx_a.headers['Authorization'] == 'Bearer token_a_v1'
        assert ctx_a.headers['X-Tenant-ID'] == 'tenant-a'
        assert ctx_b.headers['Authorization'] == 'Bearer token_b'
        assert 'Authorization' not in ctx_anon.headers
        client_a = ctx_a.create_http_client(engine, check_dns=False)
        client_b = ctx_b.create_http_client(engine, check_dns=False)
        client_anon = ctx_anon.create_http_client(engine, check_dns=False)
        try:
            assert client_a.session.headers['Authorization'] == 'Bearer token_a_v1'
            assert client_a.session.headers['X-Tenant-ID'] == 'tenant-a'
            assert client_b.session.headers['Authorization'] == 'Bearer token_b'
            assert 'Authorization' not in client_anon.session.headers
            assert client_a.session.cookies.get('sid') == 'cookie_a'
            assert client_b.session.cookies.get('sid') is None
            assert client_anon.session.cookies.get('sid') is None
        finally:
            client_a.session.close()
            client_b.session.close()
            client_anon.session.close()
        assert ctx_a.storage_state_path is not None and ctx_a.storage_state_path.exists()
        assert ctx_a.session_storage_path is not None and ctx_a.session_storage_path.exists()
        if src4_os.name == 'posix':
            mode = src4_stat.S_IMODE(ctx_a.storage_state_path.stat().st_mode)
            assert mode == 384
        report_text = ws.resolve_path('analysis/auth_sessions.json').read_text(encoding='utf-8')
        assert 'token_a_v1' not in report_text
        assert 'token_b' not in report_text
        assert 'cookie_a' not in report_text
        ctx_a.access_token = 'token_a_expired'
        ctx_a.headers['Authorization'] = 'Bearer token_a_expired'
        val_outcome = mgr.session_manager.validate_session(mgr.profiles['user_a'], ctx_a, auto_refresh=True)
        assert val_outcome['state'] == 'expired_recovered'
        assert val_outcome['refresh']['token_rotated'] is True
        assert ctx_a.access_token == 'token_a_v2'
        admin_profile = mgr.profiles['user_a']
        admin_profile.whoami_url = f'{base_url}/api/admin'
        forbid_outcome = mgr.session_manager.validate_session(admin_profile, ctx_a, auto_refresh=False)
        assert forbid_outcome['state'] == 'authenticated_forbidden'
        assert ctx_a.session_valid is True
        assert ctx_a.expired_detected is False
    finally:
        server.shutdown()
        server.server_close()


def test_missing_auth_profiles_runs_anonymous_only_without_blocking_stage(tmp_path: Path) -> None:
    from security_analyzer.authentication.auth_manager import run_auth_session_lifecycle

    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageStatus

    workspace = src4_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "settings.yaml").write_text(
        "assessment:\n  mode: inactive\n", encoding="utf-8"
    )
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=["example.test"]))
    coverage = src4_CoverageTracker(workspace)
    context = ExecutionContext(
        target="https://example.test/",
        workspace=workspace,
        scope_engine=engine,
        coverage=coverage,
        config={},
    )
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "auth_session_lifecycle")

    result = run_auth_session_lifecycle(context, stage)

    assert result.status == StageStatus.SKIPPED
    assert result.metrics["targets_total"] == 0
    assert result.metrics["targets_skipped"] == 0
    assert any(
        item["stage_id"] == stage.stage_id
        and item["check_name"] == "authenticated_identities"
        for item in coverage._data["skipped_checks"]
    )
    audit = workspace.read_json("analysis/auth_sessions.json")
    assert audit["authenticated_identities"] == 0
    assert [row["identity"]["identity_id"] for row in audit["records"]] == ["anonymous"]


def test_expired_authenticated_identity_makes_auth_stage_partial(tmp_path: Path, monkeypatch) -> None:
    from security_analyzer.authentication.auth_manager import run_auth_session_lifecycle

    from security_analyzer.authentication import auth_manager as auth_module
    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageStatus

    class _ExpiredAuthManager:
        def __init__(self, **_kwargs):
            pass

        def initialize_all(self, *, stage_id: str):
            return {
                "total_identities": 1,
                "authenticated_identities": 1,
                "records": [{
                    "identity": {
                        "identity_id": "user_a",
                        "auth_method": "bearer_token",
                        "authenticated": True,
                        "session_valid": False,
                    },
                    "validation": {"state": "expired", "session_valid": False},
                }],
            }

    monkeypatch.setattr(auth_module, "AuthManager", _ExpiredAuthManager)
    workspace = src4_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "settings.yaml").write_text(
        "assessment:\n  mode: inactive\n", encoding="utf-8"
    )
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=["example.test"]))
    context = ExecutionContext(
        target="https://example.test/",
        workspace=workspace,
        scope_engine=engine,
        coverage=src4_CoverageTracker(workspace),
        config={},
    )
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "auth_session_lifecycle")
    result = run_auth_session_lifecycle(context, stage)
    assert result.status == StageStatus.PARTIAL
    assert result.metrics["targets_skipped"] == 1


# ============================================================================
# merged from test_stage_04_source_intake_analysis.py
# ============================================================================
"""Stage 04 - source_intake_analysis: 7 tests (consolidated from the original per-topic test files)."""

import json  # noqa: E402

import pytest  # noqa: E402

from security_analyzer.core.stage_registry import DEFAULT_STAGE_DEFINITIONS, definitions_for_config  # noqa: E402
from security_analyzer.integrations.sast.engine import SourceAnalysisEngine  # noqa: E402
from security_analyzer.integrations.sast.models import SourceFinding, SourceScanResult  # noqa: E402
from security_analyzer.integrations.sast.routes import extract_routes, normalize_route  # noqa: E402
from security_analyzer.integrations.sast.runner import SafeCommandRunner  # noqa: E402


def _workspace(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example", scan_id="scan-int-001")
    return workspace


def test_sast_normalization_rejects_paths_outside_source_root(tmp_path):
    workspace = _workspace(tmp_path)
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("print('safe')", encoding="utf-8")
    engine = SourceAnalysisEngine(workspace, source)
    raw = json.dumps({"results": [
        {"path": "app.py", "check_id": "python.test", "start": {"line": 4},
         "extra": {"message": "Potential issue", "severity": "WARNING"}},
        {"path": "../../outside.py", "check_id": "escape", "start": {"line": 1},
         "extra": {"message": "outside", "severity": "ERROR"}},
    ]})
    findings = engine._normalize("semgrep", raw)
    assert len(findings) == 1
    assert findings[0].path == "app.py"
    assert findings[0].verified is False


def test_sast_runner_rejects_non_allowlisted_executable(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    runner = SafeCommandRunner(timeout_sec=10)
    with pytest.raises(ValueError, match="not allowlisted"):
        runner.run("bash", ["-c", "echo unsafe"], cwd=source)


def test_source_stages_only_with_source():
    base = len(definitions_for_config({}))
    assert base == len(DEFAULT_STAGE_DEFINITIONS) >= 21
    assert len(definitions_for_config({"source": {"path": "/x"}})) == base + 2
    assert len(definitions_for_config({"agents": {"enabled": True}})) == base + 1
    assert len(definitions_for_config({"source": {"path": "/x"}, "agents": {"enabled": True}})) == base + 3
    assert "ai_agent_investigation" not in {d.stage_id for d in definitions_for_config({})}
    assert "ai_agent_investigation" in {
        d.stage_id for d in definitions_for_config({"agents": {"enabled": True}})
    }
    assert {"source_intake_analysis", "source_runtime_correlation"} <= {
        definition.stage_id for definition in STAGE_DEFINITIONS
    }


def test_route_extraction_stores_no_source_text(tmp_path: Path):
    (tmp_path / "app.py").write_text(
        'from flask import Flask\napp = Flask(__name__)\n'
        '@app.route("/users/<int:id>")\ndef get_user(id):\n    return "SECRET_BODY"\n'
    )
    routes = extract_routes(tmp_path)
    assert routes[0]["route"] == "/users/{}" and routes[0]["line"] == 3
    assert "SECRET_BODY" not in str(routes)


def test_normalize_route_variants():
    assert normalize_route("/a/:id") == normalize_route("/a/{id}") == normalize_route("/a/<int:id>")


def test_merge_dedupes_and_keeps_highest_severity(tmp_path: Path):
    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", "scan1")
    source_root = tmp_path / "src"
    source_root.mkdir()
    engine = SourceAnalysisEngine(workspace, source_root)
    first = SourceFinding("python.sql-injection", "SQL", "MEDIUM", "a.py", 10, "m", "opengrep", "f1")
    second = SourceFinding("B608", "SQL injection", "HIGH", "a.py", 10, "m", "bandit", "f2")
    merged = engine.merge_findings([
        SourceScanResult("opengrep", "findings", (first,)),
        SourceScanResult("bandit", "findings", (second,)),
    ])
    assert len(merged) == 1
    assert merged[0].severity == "HIGH" and merged[0].category == "sql_injection"
    assert set(merged[0].scanner.split(",")) == {"opengrep", "bandit"}
    assert merged[0].verified is False


def test_secret_and_bandit_normalizers_never_persist_raw_values(tmp_path: Path):
    workspace = type("Workspace", (), {"write_json_atomic": lambda *args: None})()
    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "app.py").write_text("print('safe')")
    engine = SourceAnalysisEngine(workspace, source_root)
    secret = engine._normalize_extra("trufflehog", '{"DetectorName":"AWS","Raw":"TOP_SECRET",'
                                     '"SourceMetadata":{"Data":{"Filesystem":{"file":"app.py","line":2}}}}')
    bandit = engine._normalize_extra("bandit", '{"results":[{"filename":"app.py","line_number":1,'
                                     '"test_id":"B101","test_name":"assert_used",'
                                     '"issue_severity":"LOW","issue_text":"assert used",'
                                     '"code":"TOP_SECRET"}]}')
    serialized = str([finding.to_dict() for finding in (*secret, *bandit)])
    assert "TOP_SECRET" not in serialized
    assert "app.py" in serialized and "unverified_source_observation" in serialized


# ============================================================================
# Merged from legacy tests/test_14_stage03_dns_stage04_network_mapping.py
# ============================================================================
def _ctx(tmp_path: Path, config: dict | None = None) -> ExecutionContext:
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com")
    engine = ScopeEngine(ScopePolicy(allowed_domains=["example.com"]))
    return ExecutionContext(
        target="https://example.com",
        workspace=workspace,
        scope_engine=engine,
        coverage=CoverageTracker(workspace),
        config=config or {"scope": {"check_dns": False}},
    )


def _definition(stage_id: str):
    return next(item for item in STAGE_DEFINITIONS if item.stage_id == stage_id)


def test_stage_definitions_have_expected_order_dependencies_and_artifacts():
    dns = _definition("dns_intelligence_validation")
    assert dns is definition_by_id("dns_intelligence_validation")
    assert dns.logical_order == 3
    assert dns.dependencies == ("domain_enumeration",)
    assert dns.final_output_dir == "stages/03_dns_intelligence_validation"
    assert [(spec.relative_path, spec.required_keys) for spec in dns.artifacts] == [
        (
            "analysis/dns_infrastructure.json",
            ("schema_version", "scan_id", "stage_id", "records"),
        )
    ]

    network = _definition("network_service_mapping")
    assert network.logical_order == 4
    assert network.dependencies == ("domain_enumeration", "dns_intelligence_validation")
    assert network.final_output_dir == "stages/04_network_service_mapping"
    assert {spec.relative_path for spec in network.artifacts} == {
        "analysis/network_service_map.json",
        "analysis/cloud_assessment.json",
    }
    network_spec = next(
        spec for spec in network.artifacts if spec.relative_path.endswith("network_service_map.json")
    )
    assert network_spec.required_keys == ("schema_version", "scan_id", "stage_id", "services")


def test_stage4_invokes_all_direct_scanners_for_scope_validated_hostnames(tmp_path, monkeypatch):
    import socket

    ctx = _ctx(tmp_path, {"scanner_tools": {
        "allow_direct_network_tools": True,
        "max_calls_per_tool": 100,
        "max_rate": 10,
    }})
    definition = _definition("network_service_mapping")
    asset = SimpleNamespace(
        hostname="example.com", in_scope=True,
        ip_addresses=["93.184.216.34"], ports=[], sources=["domain_enumeration"],
    )

    class FakeInventory:
        def __init__(self, workspace):
            self.workspace = workspace

        def all_assets(self):
            return [asset]

    calls = []

    class FakeClient:
        def run(self, tool, target, options=None):
            calls.append((tool, target, options or {}))
            stdout = (
                '{"host":"93.184.216.34","ip":"93.184.216.34","port":443,"protocol":"tcp"}'
                if tool == "naabu" else ""
            )
            return StageToolResult(True, stdout, invocation_id=f"inv-{tool}", executed_tool=tool)

    monkeypatch.setattr(
        "security_analyzer.discovery.inventory_store.UnifiedEndpointInventory", FakeInventory,
    )
    monkeypatch.setattr(
        "security_analyzer.runtime.stage_tool_client.StageToolClient.from_context",
        classmethod(lambda cls, context, stage_id, **kwargs: FakeClient()),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda host, port, type=None: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )

    result = run_network_service_mapping(ctx, definition)

    assert result.status == StageStatus.SUCCESS
    assert [item[0] for item in calls] == ["nmap", "naabu", "tcptraceroute"]
    assert all(item[1] == "https://example.com/" for item in calls)
    assert calls[0][2]["ports"] == [80, 443]
    assert calls[1][2]["ports"] == [80, 443]
    assert calls[1][2]["target_ips"] == ["93.184.216.34"]
    assert calls[2][2]["port"] == 443
    assert calls[2][2]["max_hops"] == 255
    assert calls[2][2]["queries"] == 1
    assert calls[2][2]["wait_seconds"] == 1
    payload = ctx.workspace.read_json("analysis/network_service_map.json")
    assert payload["scanner_targets_attempted"] == 1
    assert all(row["status"] == "SUCCESS" for row in payload["scanner_outcomes"])


def test_stage4_treats_bounded_unreachable_traceroute_as_completed_observation(tmp_path, monkeypatch):
    import socket

    ctx = _ctx(tmp_path, {"scanner_tools": {
        "allow_direct_network_tools": True,
        "max_calls_per_tool": 100,
        "max_rate": 10,
    }})
    definition = _definition("network_service_mapping")
    asset = SimpleNamespace(
        hostname="example.com", in_scope=True,
        ip_addresses=["93.184.216.34"], ports=[], sources=["domain_enumeration"],
    )

    class FakeInventory:
        def __init__(self, workspace):
            self.workspace = workspace

        def all_assets(self):
            return [asset]

    calls = []

    class FakeClient:
        def run(self, tool, target, options=None):
            calls.append((tool, target, options or {}))
            if tool == "tcptraceroute":
                return StageToolResult(
                    False, "  1  *\n  2  *\n  3  *",
                    "tcptraceroute exited with status 1", "partial",
                    exit_code=1, invocation_id=f"inv-{tool}", executed_tool=tool,
                )
            stdout = (
                '{"host":"93.184.216.34","ip":"93.184.216.34","port":443,"protocol":"tcp"}'
                if tool == "naabu" else ""
            )
            return StageToolResult(True, stdout, invocation_id=f"inv-{tool}", executed_tool=tool)

    monkeypatch.setattr(
        "security_analyzer.discovery.inventory_store.UnifiedEndpointInventory", FakeInventory,
    )
    monkeypatch.setattr(
        "security_analyzer.runtime.stage_tool_client.StageToolClient.from_context",
        classmethod(lambda cls, context, stage_id, **kwargs: FakeClient()),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda host, port, type=None: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )

    result = run_network_service_mapping(ctx, definition)

    assert result.status == StageStatus.SUCCESS
    assert result.metrics["scanner_failures"] == 0
    assert [item[0] for item in calls] == ["nmap", "naabu", "tcptraceroute"]
    assert all(item[1] == "https://example.com/" for item in calls)
    assert calls[0][2]["ports"] == [80, 443]
    assert calls[1][2]["ports"] == [80, 443]
    assert calls[1][2]["target_ips"] == ["93.184.216.34"]
    assert calls[2][2]["port"] == 443
    assert calls[2][2]["max_hops"] == 255
    assert calls[2][2]["queries"] == 1
    assert calls[2][2]["wait_seconds"] == 1
    payload = ctx.workspace.read_json("analysis/network_service_map.json")
    assert payload["scanner_targets_attempted"] == 1
    assert all(row["status"] == "SUCCESS" for row in payload["scanner_outcomes"])
    traceroute = next(row for row in payload["scanner_outcomes"] if row["tool"] == "tcptraceroute")
    assert traceroute["status"] == "SUCCESS"
    assert traceroute["result_kind"] == "destination_unreachable"
    assert traceroute["exit_code"] == 1


def test_stage4_skips_traceroute_when_no_open_port_is_discovered(tmp_path, monkeypatch):
    import socket

    ctx = _ctx(tmp_path, {"scanner_tools": {
        "allow_direct_network_tools": True,
        "max_calls_per_tool": 100,
        "max_rate": 10,
    }})
    definition = _definition("network_service_mapping")
    asset = SimpleNamespace(
        hostname="example.com", in_scope=True,
        ip_addresses=["93.184.216.34"], ports=[], sources=["domain_enumeration"],
    )

    class FakeInventory:
        def __init__(self, workspace):
            self.workspace = workspace

        def all_assets(self):
            return [asset]

    calls = []

    class FakeClient:
        def run(self, tool, target, options=None):
            calls.append(tool)
            return StageToolResult(True, "", invocation_id=f"inv-{tool}", executed_tool=tool)

    monkeypatch.setattr(
        "security_analyzer.discovery.inventory_store.UnifiedEndpointInventory", FakeInventory,
    )
    monkeypatch.setattr(
        "security_analyzer.runtime.stage_tool_client.StageToolClient.from_context",
        classmethod(lambda cls, context, stage_id, **kwargs: FakeClient()),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda host, port, type=None: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )

    result = run_network_service_mapping(ctx, definition)

    assert result.status == StageStatus.SUCCESS
    assert result.metrics["scanner_failures"] == 0
    assert calls == ["nmap", "naabu"]
    payload = ctx.workspace.read_json("analysis/network_service_map.json")
    traceroute = next(row for row in payload["scanner_outcomes"] if row["tool"] == "tcptraceroute")
    assert traceroute["status"] == "SKIPPED"
    assert traceroute["result_kind"] == "no_open_port"


def test_dns_intelligence_validation_merges_dnsrecon_into_dns_artifact(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    definition = _definition("dns_intelligence_validation")

    def fake_base(context, stage_def):
        context.workspace.write_json_atomic(
            "analysis/dns_infrastructure.json",
            {
                "schema_version": "1.0",
                "scan_id": context.workspace.scan_id,
                "stage_id": stage_def.stage_id,
                "records": [{"domain": "example.com", "type": "A"}],
            },
        )
        return StageResult(
            stage_def.stage_id,
            StageStatus.SUCCESS,
            "DNS checks completed",
            artifacts=["analysis/dns_infrastructure.json"],
            metrics={"records_total": 1},
        )

    fake_client = SimpleNamespace(
        run=lambda tool, target, options=None: StageToolResult(
            True, "dnsrecon output", invocation_id="inv-dnsrecon", executed_tool=tool
        )
    )
    monkeypatch.setattr(
        "security_analyzer.integrations.cloud.stage.run_server_dns_checks", fake_base
    )
    monkeypatch.setattr(
        "security_analyzer.runtime.stage_tool_client.StageToolClient.from_context",
        classmethod(lambda cls, context, stage_id, **kwargs: fake_client),
    )

    result = run_dns_intelligence_validation(ctx, definition)

    assert result.stage_id == "dns_intelligence_validation"
    assert result.status == StageStatus.SUCCESS
    assert result.metrics["dnsrecon_succeeded"] == 1
    payload = ctx.workspace.read_json("analysis/dns_infrastructure.json")
    assert payload["dnsrecon"]["status"] == "SUCCESS"
    assert payload["dnsrecon"]["invocation_id"] == "inv-dnsrecon"
    loaded = validate_stage_artifacts(ctx.workspace, definition)
    assert loaded["analysis/dns_infrastructure.json"]["records"]


def test_dns_intelligence_validation_downgrades_success_when_dnsrecon_fails(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    definition = _definition("dns_intelligence_validation")

    def fake_base(context, stage_def):
        context.workspace.write_json_atomic(
            "analysis/dns_infrastructure.json",
            {
                "schema_version": "1.0",
                "scan_id": context.workspace.scan_id,
                "stage_id": stage_def.stage_id,
                "records": [],
            },
        )
        return StageResult(
            stage_def.stage_id,
            StageStatus.SUCCESS,
            "DNS checks completed",
            artifacts=["analysis/dns_infrastructure.json"],
        )

    fake_client = SimpleNamespace(
        run=lambda tool, target, options=None: StageToolResult(
            False, "", "dnsrecon binary not installed", "not_installed"
        )
    )
    monkeypatch.setattr(
        "security_analyzer.integrations.cloud.stage.run_server_dns_checks", fake_base
    )
    monkeypatch.setattr(
        "security_analyzer.runtime.stage_tool_client.StageToolClient.from_context",
        classmethod(lambda cls, context, stage_id, **kwargs: fake_client),
    )

    result = run_dns_intelligence_validation(ctx, definition)

    assert result.status == StageStatus.PARTIAL
    assert result.metrics["dnsrecon_succeeded"] == 0
    payload = ctx.workspace.read_json("analysis/dns_infrastructure.json")
    assert payload["dnsrecon"]["status"] == "NOT_INSTALLED"


def test_network_service_mapping_publishes_both_artifacts_with_empty_inventory(tmp_path):
    ctx = _ctx(tmp_path)
    definition = _definition("network_service_mapping")

    result = run_network_service_mapping(ctx, definition)

    assert result.stage_id == "network_service_mapping"
    assert result.status == StageStatus.SUCCESS
    assert result.artifacts == ["analysis/network_service_map.json", "analysis/cloud_assessment.json"]
    loaded = validate_stage_artifacts(ctx.workspace, definition)
    assert loaded["analysis/network_service_map.json"]["services"] == []
    cloud = loaded["analysis/cloud_assessment.json"]
    assert cloud["assessment_status"] == "DISABLED"
    assert cloud["providers"] == {}
    assert cloud["assets"] == []
    assert cloud["findings"] == []


def test_stage_artifact_validation_rejects_wrong_stage_id(tmp_path):
    ctx = _ctx(tmp_path)
    definition = _definition("network_service_mapping")
    ctx.workspace.write_json_atomic(
        "analysis/network_service_map.json",
        {
            "schema_version": "1.0",
            "scan_id": ctx.workspace.scan_id,
            "stage_id": "dns_intelligence_validation",
            "services": [],
        },
    )
    ctx.workspace.write_json_atomic(
        "analysis/cloud_assessment.json",
        {
            "schema_version": "1.0",
            "scan_id": ctx.workspace.scan_id,
            "stage_id": "network_service_mapping",
            "assessment_status": "DISABLED",
            "providers": {},
            "assets": [],
            "findings": [],
        },
    )

    with pytest__14_stage03_dns_stage04_net.raises(ArtifactValidationError, match="stage_id mismatch"):
        validate_stage_artifacts(ctx.workspace, definition)


# ==========================================================================
# Source section 2/2: test_naabu_literal_ip_command.py
# ==========================================================================

from security_analyzer.runtime.tool_schemas import default_tool_specs  # noqa: E402


def _naabu_builder():
    return next(spec.command_builder for spec in default_tool_specs() if spec.name == "naabu")


def test_naabu_command_uses_literal_inventory_ips_without_hostname_resolution():
    command = _naabu_builder()(
        "naabu", "https://admin.example.test/",
        {"target_ips": ["15.252.112.242", "2001:db8::1"], "ports": [80, 443], "rate_limit": 5},
        None, {},
    )
    assert command[command.index("-host") + 1] == "15.252.112.242,2001:db8::1"
    assert "admin.example.test" not in command


def test_naabu_command_rejects_hostnames_in_target_ips():
    with pytest__14_stage03_dns_stage04_net.raises(ValueError, match="literal IP"):
        _naabu_builder()(
            "naabu", "https://admin.example.test/",
            {"target_ips": ["admin.example.test"], "ports": [80, 443]},
            None, {},
        )


def test_naabu_command_uses_only_policy_supplied_scope_snapshot_ips():
    command = _naabu_builder()(
        "naabu", "https://example.test/",
        {"target_ips": ["93.184.216.34"], "ports": [80, 443]}, None, {},
    )
    assert command[command.index("-host") + 1] == "93.184.216.34"
