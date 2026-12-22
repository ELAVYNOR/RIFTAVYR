"""Security Analyzer step 11: authorization, business logic and stage artifacts.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_23_stage15_authorization_stage16_business_logic.py
- tests/test_24_stage17_artifacts_and_engine.py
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
# Source section 1/1: test_stage_17_artifacts__engine.py
# ==========================================================================
# ============================================================================
# merged from test_stage_17_artifacts.py
# ============================================================================
import json  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.agents.stage import _stage17_artifacts  # noqa: E402
from security_analyzer.intelligence.adaptive_planner import AdaptiveInvestigationPlanner  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_23_stage15_authorization_stage16_business_logic.py
# ============================================================================
# ==========================================================================
# Source section 1/4: test_stage_15_authorization_idor__16_business_logic_checks.py
# ==========================================================================
# ============================================================================
# merged from test_stage_15_authorization_idor.py
# ============================================================================
"""Stage 15 - authorization_idor: 9 tests (consolidated from the original per-topic test files)."""

import json as src3_json  # noqa: E402
import json as src4_json  # noqa: E402
import threading as src3_threading  # noqa: E402
import threading as src4_threading  # noqa: E402
from http.server import BaseHTTPRequestHandler as src3_BaseHTTPRequestHandler  # noqa: E402
from http.server import BaseHTTPRequestHandler as src4_BaseHTTPRequestHandler  # noqa: E402
from http.server import ThreadingHTTPServer as src3_ThreadingHTTPServer  # noqa: E402
from http.server import ThreadingHTTPServer as src4_ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace as src1_SimpleNamespace  # noqa: E402

import pytest as src1_pytest  # noqa: E402
import pytest as src4_pytest  # noqa: E402

from security_analyzer.authentication import AuthManager as src3_AuthManager  # noqa: E402
from security_analyzer.core.config_validation import validate_settings as src1_validate_settings  # noqa: E402
from security_analyzer.core.config_validation import validate_settings as src4_validate_settings  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src3_CoverageTracker  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src4_CoverageTracker  # noqa: E402
from security_analyzer.core.exceptions import ConfigurationError as src1_ConfigurationError  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src3_ExecutionContext  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src4_ExecutionContext  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src3_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src4_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src3_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src4_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src3_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src4_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src3_StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src3_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src4_WorkspaceManager  # noqa: E402
from security_analyzer.deep_checks import run_authorization_idor as src3_run_authorization_idor  # noqa: E402
from security_analyzer.deep_checks import run_business_logic_checks as src3_run_business_logic_checks  # noqa: E402
from security_analyzer.deep_checks.authorization_idor import ADMIN_PATH_RE as src2_ADMIN_PATH_RE  # noqa: E402
from security_analyzer.deep_checks.authorization_idor import ADMIN_ROLES as src2_ADMIN_ROLES  # noqa: E402
from security_analyzer.deep_checks.authorization_idor import _extract_resource_ids as src1__extract_resource_ids  # noqa: E402
from security_analyzer.deep_checks.authorization_idor import _path_matches_template as src1__path_matches_template  # noqa: E402
from security_analyzer.deep_checks.authorization_idor import _resource_owner as src1__resource_owner  # noqa: E402
from security_analyzer.deep_checks.authorization_idor import run_authorization_idor as src4_run_authorization_idor  # noqa: E402
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer as src3_EndpointNormalizer  # noqa: E402
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer as src4_EndpointNormalizer  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src3_UnifiedEndpointInventory  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src4_UnifiedEndpointInventory  # noqa: E402


class src3__DeepChecksTestHandler(src3_BaseHTTPRequestHandler):

    def do_GET(self) -> None:
        auth = self.headers.get('Authorization', '')
        orig_url = self.headers.get('X-Original-URL', '')
        if self.path == '/api/public/catalog':
            self._reply(200, '{"items":["book","pen"]}')
            return
        if self.path in {'/api/orders/101', '/api/orders/102'}:
            if auth in {'Bearer tok_user_a', 'Bearer tok_user_b'}:
                oid = self.path.rsplit('/', 1)[-1]
                self._reply(200, src3_json.dumps({'order_id': oid, 'owner': 'alice', 'total': 499}))
            else:
                self._reply(401, '{"error":"login_required"}')
            return
        if self.path == '/api/admin/metrics':
            if auth == 'Bearer tok_user_a':
                self._reply(200, '{"revenue":99999,"users":420}')
            else:
                self._reply(403, '{"error":"admin_only"}')
            return
        if self.path == '/' and orig_url == '/api/admin/metrics':
            self._reply(200, '{"revenue":99999,"users":420}')
            return
        if self.path == '/':
            self._reply(200, '{"status":"home"}')
            return
        if self.path.startswith('/api/items'):
            if 'limit=-1' in self.path:
                self._reply(500, '{"error":"ValueError: negative limit"}')
            else:
                self._reply(200, '{"items":[1,2,3]}')
            return
        self._reply(404, '{"error":"not_found"}')

    def _reply(self, code: int, body: str) -> None:
        raw = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return

src4_TOKENS = {'tok-a': ('user_a', 'standard_user'), 'tok-b': ('user_b', 'standard_user'), 'tok-admin': ('root', 'admin')}

src4_OWNER = {'1': 'user_a', '2': 'user_b'}

class src4_Lab(src4_BaseHTTPRequestHandler):
    transient_seen: set[str] = set()
    transient_lock = src4_threading.Lock()

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = src4_json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        token = self.headers.get('Authorization', '').replace('Bearer ', '')
        identity = src4_TOKENS.get(token)
        path = self.path.split('?')[0]
        if path == '/api/public/info':
            return self._send(200, {'name': 'lab', 'version': '1.0', 'items': [1, 2, 3]})
        if not identity:
            return self._send(401, {'error': 'auth'})
        if path == '/api/profile/1':
            return self._send(200, {'id': '1', 'email': 'owner-a', 'plan': 'gold', 'notes': 'private-a'})
        if path == '/api/profile/3':
            if identity[0] == 'user_a':
                return self._send(200, {'id': '3', 'email': 'owner-a', 'plan': 'gold', 'notes': 'private-a'})
            if identity[0] == 'user_b':
                with self.transient_lock:
                    repeated = token in self.transient_seen
                    self.transient_seen.add(token)
                if not repeated:
                    return self._send(200, {'id': '3', 'email': 'owner-a', 'plan': 'gold', 'notes': 'private-a'})
            return self._send(403, {'error': 'forbidden'})
        if path == '/api/profile/2':
            if identity[0] != src4_OWNER['2']:
                return self._send(403, {'error': 'forbidden'})
            return self._send(200, {'id': '2', 'email': 'owner-b', 'plan': 'silver', 'notes': 'private-b'})
        if path == '/api/admin/users':
            return self._send(200, {'users': ['a', 'b', 'root'], 'count': 3})
        return self._send(404, {'error': 'nf'})

    def do_POST(self):
        token = self.headers.get('Authorization', '').replace('Bearer ', '')
        identity = src4_TOKENS.get(token)
        length = int(self.headers.get('Content-Length', '0') or 0)
        try:
            request = src4_json.loads(self.rfile.read(length) or b'{}')
        except ValueError:
            return self._send(400, {'errors': [{'message': 'invalid json'}]})
        query = str(request.get('query', ''))
        if self.path != '/graphql' or 'me' not in query:
            return self._send(400, {'errors': [{'message': 'unsupported query'}]})
        if identity and identity[0] in {'user_a', 'root'}:
            return self._send(200, {'data': {'me': {'__typename': 'Profile'}}})
        return self._send(200, {'data': {'me': None}, 'errors': [{'message': 'forbidden'}]})

@src4_pytest.fixture
def lab():
    src4_Lab.transient_seen.clear()
    server = src4_ThreadingHTTPServer(('127.0.0.1', 0), src4_Lab)
    thread = src4_threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_admin_route_pattern_and_roles():
    assert src2_ADMIN_PATH_RE.search('/api/admin/users')
    assert src2_ADMIN_PATH_RE.search('/admin')
    assert not src2_ADMIN_PATH_RE.search('/api/administrators-guide-not')
    assert 'admin' in src2_ADMIN_ROLES and 'user' not in src2_ADMIN_ROLES


def test_authorization_idor_and_business_logic_checks(tmp_path: Path, monkeypatch) -> None:
    server = src3_ThreadingHTTPServer(('127.0.0.1', 0), src3__DeepChecksTestHandler)
    port = server.server_address[1]
    thread = src3_threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f'http://127.0.0.1:{port}'
        monkeypatch.setenv('TOK_A', 'tok_user_a')
        monkeypatch.setenv('TOK_B', 'tok_user_b')
        profiles_yaml = tmp_path / 'auth_profiles.yaml'
        profiles_yaml.write_text('\nidentities:\n  user_a:\n    role: "user"\n    auth_method: "bearer_token"\n    token: "${TOK_A}"\n    owned_resource_ids:\n      - "101"\n  user_b:\n    role: "user"\n    auth_method: "bearer_token"\n    token: "${TOK_B}"\n', encoding='utf-8')
        ws = src3_WorkspaceManager(project_root=tmp_path)
        ws.init_scan(base_url)
        engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['127.0.0.1'], allowed_ports=[port], allow_private_ips=True))
        cov = src3_CoverageTracker(ws)
        inv = src3_UnifiedEndpointInventory(ws)
        norm = src3_EndpointNormalizer(engine)
        for u in (f'{base_url}/api/public/catalog', f'{base_url}/api/orders/101', f'{base_url}/api/admin/metrics', f'{base_url}/api/items?limit=10'):
            ep = norm.normalize(u, method='GET', source='http_probing', reachable=True)
            assert ep is not None
            inv.upsert_endpoint(ep)
        inv.save()
        auth_mgr = src3_AuthManager(scope_engine=engine, project_root=tmp_path, scan_id=ws.scan_id or 'test', default_target_url=base_url, coverage=cov, auth_profiles_path=profiles_yaml)
        auth_mgr.initialize_all()
        ctx = src3_ExecutionContext(target=base_url, workspace=ws, scope_engine=engine, coverage=cov, config={'auth_profiles_path': str(profiles_yaml), 'deep_checks': {'enable_rewrite_header_probes': True}}, upstream_artifacts={'api_js_intelligence': {'analysis/api_catalog.json': {'operations': [{'operation_id': 'updateUser', 'method': 'PATCH', 'url': f'{base_url}/api/users/1', 'path': '/api/users/1', 'body_fields': ['display_name', 'role', 'is_admin']}]}}}, auth_manager=auth_mgr)
        authz_def = next(s for s in src3_STAGE_DEFINITIONS if s.stage_id == 'authorization_idor')
        authz_res = src3_run_authorization_idor(ctx, authz_def)
        assert authz_res.status == src3_StageStatus.SUCCESS
        authz_data = ws.read_json('analysis/authorization_matrix.json')
        categories = {f['category'] for f in authz_data['findings']}
        assert 'idor_bola' in categories
        assert 'access_control_header_bypass' in categories
        assert 'broken_authentication_enforcement' not in categories
        logic_def = next(s for s in src3_STAGE_DEFINITIONS if s.stage_id == 'business_logic_checks')
        logic_res = src3_run_business_logic_checks(ctx, logic_def)
        assert logic_res.status == src3_StageStatus.SUCCESS
        logic_data = ws.read_json('analysis/business_logic.json')
        logic_categories = {f['category'] for f in logic_data['findings']}
        assert 'mass_assignment_surface' in logic_categories
        assert 'unhandled_boundary_exception' in logic_categories
    finally:
        server.shutdown()
        server.server_close()


def test_resource_id_extraction_does_not_generate_neighbor_ids() -> None:
    url = 'https://api.example.test/v1/orders/12345?order_id=abc-123&page=2'
    values = src1__extract_resource_ids(url)
    assert ('path_segment[3]', '12345') in values
    assert ('query_param:order_id', 'abc-123') in values
    assert all((value not in {'12346', 'abc-124'} for _, value in values))


def test_resource_id_extraction_ignores_unrelated_query_parameters() -> None:
    values = src1__extract_resource_ids('https://api.example.test/orders?search=12345&page=2&token=secret')
    assert values == []


def test_openapi_path_template_matching_is_segment_bounded() -> None:
    assert src1__path_matches_template('/api/orders/123', '/api/orders/{orderId}')
    assert not src1__path_matches_template('/api/orders/123/items', '/api/orders/{orderId}')
    assert not src1__path_matches_template('/api/orders', '/api/orders/{orderId}')


def test_idor_owner_requires_one_explicit_profile_claim() -> None:
    endpoint = src1_SimpleNamespace(url='https://api.example.test/api/orders/12345')
    owner_profile = src1_SimpleNamespace(owned_resource_ids=['12345'])
    other_profile = src1_SimpleNamespace(owned_resource_ids=[])
    manager = src1_SimpleNamespace(profiles={'owner': owner_profile, 'other': other_profile})
    assert src1__resource_owner(manager, ['owner', 'other'], endpoint) == ('owner', 'path_segment[3]', '12345')


def test_ambiguous_ownership_is_not_attributed() -> None:
    endpoint = src1_SimpleNamespace(url='https://api.example.test/api/orders/12345')
    manager = src1_SimpleNamespace(profiles={'owner_a': src1_SimpleNamespace(owned_resource_ids=['12345']), 'owner_b': src1_SimpleNamespace(owned_resource_ids=['12345'])})
    assert src1__resource_owner(manager, ['owner_a', 'owner_b'], endpoint) == (None, None, None)


def test_step7_settings_are_bounded_and_opt_in() -> None:
    config = src1_validate_settings({})
    assert config['deep_checks']['enable_rewrite_header_probes'] is False
    with src1_pytest.raises(src1_ConfigurationError):
        src1_validate_settings({'deep_checks': {'enable_rewrite_header_probes': 'yes'}})
    with src1_pytest.raises(src1_ConfigurationError):
        src1_validate_settings({'deep_checks': {'allow_state_changing_probes': True}})


def test_lab_finds_planted_idor_and_admin_flaw_without_false_positives(tmp_path, lab):
    base = f'http://127.0.0.1:{lab}'
    profiles = tmp_path / 'auth.yaml'
    profiles.write_text('\nidentities:\n  user_a:\n    role: standard_user\n    auth_method: bearer_token\n    token: tok-a\n    owned_resource_ids: ["1", "3"]\n  user_b:\n    role: standard_user\n    auth_method: bearer_token\n    token: tok-b\n    owned_resource_ids: ["2"]\n  root:\n    role: admin\n    auth_method: bearer_token\n    token: tok-admin\n', encoding='utf-8')
    workspace = src4_WorkspaceManager(project_root=tmp_path, output_root_name='output')
    workspace.init_scan(base)
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['127.0.0.1'], allowed_ports=[lab], allow_private_ips=True))
    coverage = src4_CoverageTracker(workspace)
    normalizer = src4_EndpointNormalizer(engine, coverage)
    inventory = src4_UnifiedEndpointInventory(workspace)
    for path in ('/api/profile/1', '/api/profile/2', '/api/profile/3', '/api/admin/users', '/api/public/info'):
        inventory.upsert_endpoint(normalizer.normalize(f'{base}{path}', source='api_spec', stage_id='api_js_intelligence'))
    inventory.upsert_endpoint(normalizer.normalize(f'{base}/graphql', method='POST', source='graphql', stage_id='api_js_intelligence', tags=['graphql', 'api_candidate']))
    inventory.save(stage_id='api_js_intelligence')
    config = src4_validate_settings({})
    config["assessment"] = {"mode": "inactive"}
    config['auth_profiles_path'] = str(profiles)
    context = src4_ExecutionContext(target=base, workspace=workspace, scope_engine=engine, coverage=coverage, config=config, upstream_artifacts={'api_js_intelligence': {'analysis/api_catalog.json': {'operations': [{'operation_id': 'graphql.query.me', 'method': 'POST', 'url': f'{base}/graphql', 'path': '/graphql', 'source': 'graphql', 'tags': ['graphql', 'query'], 'graphql_field': 'me', 'graphql_args': [], 'graphql_returns_object': True}]}}})
    stage = next(definition for definition in src4_STAGE_DEFINITIONS if definition.stage_id == 'authorization_idor')
    result = src4_run_authorization_idor(context, stage)
    assert result.status.value in {'SUCCESS', 'PARTIAL'}, result.summary
    payload = workspace.read_json('analysis/authorization_matrix.json')
    by_category = {}
    for finding in payload['findings']:
        by_category.setdefault(finding['category'], []).append(finding)
    idor = by_category.get('idor_bola', [])
    assert idor and all('/api/profile/1' in finding['title'] for finding in idor)
    assert {finding['identity_id'] for finding in idor} == {'user_b', 'root'}
    assert all(finding['metadata']['reproduced'] is True for finding in idor)
    vertical = by_category.get('vertical_privilege_escalation', [])
    assert {finding['identity_id'] for finding in vertical} == {'user_a', 'user_b'}
    assert all('/api/admin/users' in finding['title'] for finding in vertical)
    assert not any('/api/profile/2' in finding['title'] for finding in payload['findings'])
    assert not any('/api/public/info' in finding['title'] for finding in payload['findings'])
    graphql_checks = payload['graphql_field_access_checks']
    assert len(graphql_checks) == 1
    assert graphql_checks[0]['field'] == 'me'
    assert graphql_checks[0]['access_differs_by_identity'] is True
    assert graphql_checks[0]['finding_created'] is False
    flaky_test = next(test for test in payload['tests'] if test['path'] == '/api/profile/3')
    flaky_probe = next(probe for probe in flaky_test['idor_probes'] if probe['tested_identity'] == 'user_b')
    assert flaky_probe['same_object_response'] is True
    assert flaky_probe['reproduced'] is False
    assert flaky_probe['suspected_idor'] is False
    assert not any('/api/profile/3' in finding['title'] for finding in payload['findings'])


# ============================================================================
# merged from test_stage_16_business_logic_checks.py
# ============================================================================
"""Stage 16 - business_logic_checks: 2 tests (consolidated from the original per-topic test files)."""




def test_workflow_models_are_hypotheses_and_never_execute_transitions():
    from security_analyzer.deep_checks.business_logic import _build_workflow_models
    models = _build_workflow_models([{'operation_id': 'order.create', 'method': 'POST', 'path': '/api/orders', 'source': 'openapi'}, {'operation_id': 'order.validate', 'method': 'POST', 'path': '/api/orders/{id}/validate', 'source': 'openapi'}, {'operation_id': 'order.pay', 'method': 'POST', 'path': '/api/orders/{id}/pay', 'source': 'openapi'}, {'operation_id': 'order.refund', 'method': 'POST', 'path': '/api/orders/{id}/refund', 'source': 'openapi'}, {'operation_id': 'graphql.query', 'method': 'POST', 'path': '/graphql', 'source': 'graphql'}], [])
    assert len(models) == 1
    model = models[0]
    assert model['resource_path'] == '/api/orders'
    assert {item['action'] for item in model['actions']} == {'create', 'validate', 'pay', 'refund'}
    assert model['state_changing_requests_performed'] is False
    assert all(item['validated'] is False for item in model['candidate_transitions'])
    assert all(item['approval_required'] for item in model['candidate_transitions'])
    assert model['human_approval_gate']['execution_enabled'] is False
    assert 'graphql' not in str(models)


def test_authorization_idor_skips_cleanly_when_identity_credentials_are_missing(tmp_path: Path, monkeypatch) -> None:
    from riftavyr_audit.stage_watcher import evaluate_stage
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS

    workspace = src3_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com/")
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=["example.com"], allowed_ports=[443]))
    coverage = src3_CoverageTracker(workspace)
    auth_profiles = tmp_path / "auth_profiles.yaml"
    auth_profiles.write_text(
        "identities:\n"
        "  user_a:\n"
        "    auth_method: bearer_token\n"
        "    token: ${STAGE16_USER_A_TOKEN}\n"
        "  user_b:\n"
        "    auth_method: bearer_token\n"
        "    token: ${STAGE16_USER_B_TOKEN}\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("STAGE16_USER_A_TOKEN", raising=False)
    monkeypatch.delenv("STAGE16_USER_B_TOKEN", raising=False)
    auth_manager = src3_AuthManager(
        scope_engine=engine,
        project_root=tmp_path,
        scan_id=workspace.scan_id or "test",
        default_target_url="https://example.com/",
        coverage=coverage,
        auth_profiles_path=auth_profiles,
    )
    auth_manager.initialize_all()
    assert len(auth_manager.skipped_profiles) == 2
    context = src3_ExecutionContext(
        target="https://example.com/",
        workspace=workspace,
        scope_engine=engine,
        coverage=coverage,
        config={},
        auth_manager=auth_manager,
    )
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "authorization_idor")
    started = __import__("time").time()
    result = src3_run_authorization_idor(context, stage)

    assert result.status == src3_StageStatus.SKIPPED
    assert result.metrics["skip_reason_code"] == "AUTH_IDENTITIES_UNAVAILABLE"
    artifact = workspace.read_json("analysis/authorization_matrix.json")
    assert artifact["summary"]["horizontal_idor_coverage"] == "not_run"
    assert artifact["authenticated_identities"] == []
    assert artifact["summary"]["missing_environment_variables"] == [
        "STAGE16_USER_A_TOKEN",
        "STAGE16_USER_B_TOKEN",
    ]

    issues = evaluate_stage(
        workspace=workspace,
        stage_def=stage,
        result=result,
        started_wall=started,
        log_offset=0,
        coverage_before={},
        coverage_after={},
        project_root=tmp_path,
    )
    assert [issue.code for issue in issues] == ["STAGE_SKIPPED_MISSING_CREDENTIALS"]
    assert all(issue.severity == "NOTE" for issue in issues)

    evidence_stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "evidence_verification")
    assert "authorization_idor" in evidence_stage.optional_dependencies


def test_authorization_idor_endpoint_cap_is_reusable_but_not_reported_as_complete(tmp_path: Path) -> None:
    from riftavyr_audit.stage_watcher import evaluate_stage
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageResult

    workspace = src3_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com/")
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "authorization_idor")
    workspace.write_json_atomic("analysis/authorization_matrix.json", {
        "schema_version": "1.1",
        "scan_id": workspace.scan_id,
        "stage_id": "authorization_idor",
        "summary": {
            "candidates_total": 1149,
            "candidate_cap_skipped": 749,
            "endpoints_tested": 400,
        },
        "tests": [{"endpoint_id": "sampled-endpoint"}],
        "findings": [],
    })
    result = StageResult(
        stage_id="authorization_idor",
        status=src3_StageStatus.PARTIAL,
        summary="Evaluated 400/400 selected endpoint(s); 749 candidates exceeded the configured candidate cap.",
        artifacts=["analysis/authorization_matrix.json"],
        metrics={
            "targets_total": 1149,
            "targets_tested": 400,
            "targets_skipped": 749,
            "candidate_cap_skipped": 749,
            "candidate_cap_selected": 400,
            "request_errors": 0,
            "deadline_hit": False,
            "budget_exhausted": False,
            "graphql_cap_skipped": 0,
            "graphql_runtime_failure": False,
        },
        reusable_partial=True,
    )
    issues = evaluate_stage(
        workspace=workspace,
        stage_def=stage,
        result=result,
        started_wall=__import__("time").time() - 1,
        log_offset=0,
        coverage_before={},
        coverage_after={
            "skipped_checks": [{
                "stage_id": "authorization_idor",
                "check_name": "max_authz_endpoints",
                "reason": "749 eligible endpoint(s) exceeded max_authz_endpoints=400",
            }]
        },
        project_root=tmp_path,
    )
    codes = {issue.code for issue in issues}
    assert "STAGE_PARTIAL_REUSABLE" in codes
    assert "TARGETS_SKIPPED" in codes
    assert "AUTHZ_ENDPOINT_SAMPLE_LIMIT" in codes
    assert not any(issue.severity in {"BLOCKER", "WARNING"} for issue in issues)


def test_business_logic_is_partial_when_inventory_has_zero_endpoints(tmp_path: Path) -> None:
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS
    workspace = src3_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com/")
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=["example.com"], allowed_ports=[443]))
    coverage = src3_CoverageTracker(workspace)
    auth_manager = src3_AuthManager(
        scope_engine=engine,
        project_root=tmp_path,
        scan_id=workspace.scan_id or "test",
        default_target_url="https://example.com/",
        coverage=coverage,
        auth_profiles_path=None,
    )
    auth_manager.initialize_all()
    context = src3_ExecutionContext(
        target="https://example.com/",
        workspace=workspace,
        scope_engine=engine,
        coverage=coverage,
        config={},
        upstream_artifacts={
            "api_js_intelligence": {
                "analysis/api_catalog.json": {
                    "operations": [{
                        "operation_id": "profile.update",
                        "method": "PATCH",
                        "url": "https://example.com/api/profile",
                        "path": "/api/profile",
                        "body_fields": ["role"],
                    }]
                }
            }
        },
        auth_manager=auth_manager,
    )
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "business_logic_checks")
    result = src3_run_business_logic_checks(context, stage)
    assert result.status == src3_StageStatus.PARTIAL
    assert "no eligible endpoints" in result.summary
    assert workspace.read_json("analysis/business_logic.json")["summary"]["endpoints_total"] == 0


def test_business_logic_uses_anonymous_identity_when_no_authenticated_profile_is_available():
    from security_analyzer.deep_checks.business_logic import _least_privileged_identity

    class AuthManager:
        def list_identities(self):
            return ["anonymous", "expired"]

        def get_context(self, identity_id):
            return src3_SimpleNamespace(authenticated=False, session_valid=False, role="user")  # noqa: F821

    assert _least_privileged_identity(AuthManager()) == "anonymous"


# ==========================================================================
# Source section 2/4: test_step2_authz_tenant_policy.py
# ==========================================================================
from security_analyzer.deep_checks.authz_matrix import build_matrix, evaluate  # noqa: E402


def test_cross_tenant_admin_role_does_not_override_tenant_boundary():
    cells = build_matrix(
        [{"id": "admin-b", "role": "admin", "tenant": "tenant-b"}],
        [{"id": "doc-a", "owner_id": "owner-a", "tenant": "tenant-a",
          "endpoint": "/api/docs/1", "allowed_roles": ["admin"]}],
    )
    cell = cells[0]
    assert cell["expected_allowed"] is False
    assert cell["tenant_boundary_enforced"] is True
    assert "cross_tenant_boundary" in cell["policy_reasons"]
    assert evaluate(cell, substantive_success=True, evidence_ids=[])["verdict"] == "observation_only"


def test_missing_required_tenant_context_is_unknown_not_allowed():
    cell = build_matrix(
        [{"id": "u1", "role": "admin"}],
        [{"id": "doc", "tenant_required": True, "allowed_roles": ["admin"]}],
    )[0]
    assert cell["expected_allowed"] is None
    assert cell["policy_complete"] is False
    assert evaluate(cell, substantive_success=True, evidence_ids=["e1"])["verdict"] == "policy_unknown_observation"


def test_owner_access_and_same_tenant_role_policy():
    cells = build_matrix(
        [{"id": "owner", "role": "user", "tenant": "t1"},
         {"id": "staff", "role": "staff", "tenant": "t1"}],
        [{"id": "r1", "owner_id": "owner", "tenant": "t1",
          "allowed_roles": ["staff"], "endpoint": "/api/r1"}],
    )
    assert cells[0]["expected_allowed"] is True
    assert cells[1]["expected_allowed"] is True



def test_auth_profile_loads_tenant_and_permissions(tmp_path):
    from security_analyzer.authentication.identity_context import load_auth_profiles

    profile_file = tmp_path / "auth_profiles.yaml"
    profile_file.write_text(
        "identities:\n"
        "  tenant_user:\n"
        "    role: analyst\n"
        "    auth_method: bearer_token\n"
        "    tenant_id: tenant-blue\n"
        "    permissions: [documents:read, reports:view]\n"
        "    token: test-token\n",
        encoding="utf-8",
    )
    profiles, _ = load_auth_profiles(profile_file)
    assert profiles["tenant_user"].tenant_id == "tenant-blue"
    assert profiles["tenant_user"].permissions == ["documents:read", "reports:view"]


# ==========================================================================
# Source section 3/4: test_step5_authz_business_logic.py
# ==========================================================================
from security_analyzer.deep_checks import build_matrix as build_matrix__3  # noqa: E402
from security_analyzer.deep_checks import evaluate as evaluate__3  # noqa: E402
from security_analyzer.deep_checks import race_plan, validate_sequence  # noqa: E402

IDS = [{"id": "u1", "role": "user", "tenant": "t1"}, {"id": "u2", "role": "user", "tenant": "t1"},
       {"id": "root", "role": "admin", "tenant": "t2"}]
RES = [{"id": "doc1", "owner_id": "u1", "tenant": "t1", "endpoint": "/api/docs/1", "allowed_roles": []}]


def test_matrix_covers_dimensions():
    cells = build_matrix__3(IDS, RES)
    dims = {d for c in cells for d in c["dimensions"]}
    assert {"horizontal", "tenant", "vertical", "api"} <= dims
    assert next(c for c in cells if c["identity_id"] == "u1")["expected_allowed"]


def test_unauthorized_only_with_boundary_and_evidence():
    cell = next(c for c in build_matrix__3(IDS, RES) if c["identity_id"] == "u2")
    assert evaluate__3(cell, substantive_success=True, evidence_ids=["e1"])["verdict"] == "unauthorized_access"
    assert evaluate__3(cell, substantive_success=True, evidence_ids=[])["verdict"] == "observation_only"  # diff != proof
    assert evaluate__3(cell, substantive_success=False, evidence_ids=["e1"])["verdict"] == "no_access_observed"


def test_workflow_state_machine_flags_skips():
    t = {"created": ["paid"], "paid": ["shipped"], "shipped": []}
    assert validate_sequence(t, "created", ["paid", "shipped"])["valid"]
    bad = validate_sequence(t, "created", ["shipped"])
    assert not bad["valid"] and bad["violations"][0]["attempted"] == "shipped"


def test_race_plan_bounded_and_destructive_blocked():
    p = race_plan("checkout_reserve", isolated_test_data=True, concurrency=99)
    assert p["concurrency"] == 10 and p["execution_status"] == "PLANNED_NOT_EXECUTED"
    assert race_plan("pay", isolated_test_data=True)["execution_status"] == "BLOCKED"
    assert race_plan("reserve", isolated_test_data=False)["execution_status"] == "BLOCKED"


# ==========================================================================
# Source section 4/4: test_attack_graph_chains__business_logic_planning.py
# ==========================================================================
# ============================================================================
# merged from test_attack_graph_chains.py
# ============================================================================
from security_analyzer.intelligence.attack_graph import AttackSurfaceGraph  # noqa: E402


def test_candidate_chain_is_hypothesis_only_and_never_authorizes_execution():
    graph = AttackSurfaceGraph("scan-test")
    endpoint = graph.add_node("endpoint", "ep-1", label="GET api.example.test/profile/1")
    auth = graph.add_node(
        "hypothesis", "h-auth", label="broken_authentication_enforcement",
        vulnerability_class="broken_authentication_enforcement",
        verification_status="UNVERIFIED",
    )
    idor = graph.add_node(
        "hypothesis", "h-idor", label="idor_bola",
        vulnerability_class="idor_bola",
        verification_status="UNVERIFIED",
    )
    graph.add_edge(endpoint, auth, "has_hypothesis", provenance="coverage")
    graph.add_edge(endpoint, idor, "has_hypothesis", provenance="coverage")

    chains = graph.candidate_vulnerability_chains()
    assert len(chains) == 1
    assert chains[0]["status"] == "hypothesis_only"
    assert chains[0]["exploitability_established"] is False
    assert chains[0]["execution_enabled"] is False
    assert chains[0]["requires_independent_verification"] is True


def test_unrelated_categories_do_not_create_chain():
    graph = AttackSurfaceGraph("scan-test")
    endpoint = graph.add_node("endpoint", "ep-1")
    recon = graph.add_node("hypothesis", "h-recon", vulnerability_class="recon")
    graph.add_edge(endpoint, recon, "has_hypothesis", provenance="coverage")
    assert graph.candidate_vulnerability_chains() == []


# ============================================================================
# merged from test_business_logic_planning.py
# ============================================================================
from security_analyzer.deep_checks.business_logic import _build_transaction_race_candidates  # noqa: E402


def test_transaction_and_race_plans_are_non_executing():
    models = [{
        "resource_path": "/api/orders",
        "actions": [
            {"action": "create", "operation_id": "order.create"},
            {"action": "pay", "operation_id": "order.pay"},
            {"action": "refund", "operation_id": "order.refund"},
        ],
    }]
    transactions, races = _build_transaction_race_candidates(models)
    assert len(transactions) == 1
    assert len(races) == 1
    assert transactions[0]["execution_status"] == "NOT_EXECUTED"
    assert races[0]["concurrency"] == 0
    assert races[0]["requires_human_approval"] is True
    assert races[0]["requires_isolated_environment"] is True


def test_read_only_workflow_does_not_create_transaction_or_race_candidates():
    transactions, races = _build_transaction_race_candidates([{
        "resource_path": "/api/catalog",
        "actions": [{"action": "validate", "operation_id": "catalog.validate"}],
    }])
    assert transactions == []
    assert races == []


# ============================================================================
# Merged from legacy tests/test_24_stage17_artifacts_and_engine.py
# ============================================================================
class Workspace:
    def __init__(self, root: Path):
        self.root = root
        self.scan_id = "scan_stage17"

    def resolve_path(self, relative: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def read_json(self, relative: str):
        path = self.resolve_path(relative)
        if not path.exists():
            raise FileNotFoundError(relative)
        return json.loads(path.read_text())

    def write_json_atomic(self, relative: str, value):
        path = self.resolve_path(relative)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(value, sort_keys=True))
        tmp.replace(path)


def test_stage17_writes_all_declared_artifacts(tmp_path):
    workspace = Workspace(tmp_path)
    planner = AdaptiveInvestigationPlanner(workspace)
    planner.initialize()
    ctx = SimpleNamespace(workspace=workspace)
    stage_def = SimpleNamespace(stage_id="ai_agent_investigation")

    artifacts = _stage17_artifacts(
        ctx, stage_def, planner,
        reports=[{"id": "candidate-1", "title": "Unverified candidate"}],
        findings=[],
        status="completed",
    )

    assert "analysis/agent_investigation.json" in artifacts
    assert "analysis/agent_engine_findings.json" in artifacts
    assert "analysis/adaptive_investigation.json" in artifacts
    assert "inventory/unified_endpoints.json" in artifacts
    assert "inventory/contributions/ai_agent_investigation.json" in artifacts

    investigation = workspace.read_json("analysis/agent_investigation.json")
    assert investigation["candidates"][0]["id"] == "candidate-1"
    assert investigation["tasks"] == []

    findings = workspace.read_json("analysis/agent_engine_findings.json")
    assert findings["findings"] == []

    inventory = workspace.read_json("inventory/unified_endpoints.json")
    assert inventory["stage_id"] == "ai_agent_investigation"


# ============================================================================
# merged from test_stage_17_engine.py
# ============================================================================
"""Tests for RIFTAVYR sandboxed engine pipeline bridge."""

import asyncio  # noqa: E402
import base64  # noqa: E402
import builtins  # noqa: E402
import importlib.util  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import tomllib  # noqa: E402
import types  # noqa: E402

import pytest  # noqa: E402
from security_analyzer.agent_engine.core.scope_guard import require_in_scope, reset_scope_engine, set_scope_engine  # noqa: E402
from security_analyzer.governance.action_policy import ActionPolicy, AgentPermission  # noqa: E402
from security_analyzer.governance.permission_engine import PermissionEngine  # noqa: E402
from security_analyzer.tools.execution import ToolExecutor  # noqa: E402
from security_analyzer.tools.registry import ToolRegistry  # noqa: E402

from security_analyzer.agent_engine.bridge.findings import attach_proxy_evidence, to_finding  # noqa: E402
from security_analyzer.agent_runtime.contracts import (  # noqa: E402
    AgentContext,
    AgentRole,
    ToolInvocation,
    ToolResult,
    ToolResultStatus,
    ToolRisk,
)
from security_analyzer.agents import stage as stage_adapter  # noqa: E402
from security_analyzer.core.exceptions import ScopeViolationError  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.models.finding import Severity, Verdict  # noqa: E402
from security_analyzer.tools.models import ToolDefinition  # noqa: E402
from security_analyzer.verification.evidence_store import EvidenceStore  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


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
class Workspace__m2:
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

def test_agent_engine_is_inside_main_package_and_resources_resolve():
    from security_analyzer.agent_engine.utils.resource_paths import get_riftavyr_agent_resource_path

    assert importlib.util.find_spec("security_analyzer.agent_engine") is not None
    assert (ROOT / "src/security_analyzer/agent_engine/__init__.py").is_file()
    assert get_riftavyr_agent_resource_path("skills", "analysis", "counterevidence.md").is_file()
    assert not (ROOT / "ai").exists()

def test_standalone_agent_extra_and_entrypoint_are_declared():
    with (ROOT / "pyproject.toml").open("rb") as stream:
        project = tomllib.load(stream)["project"]
    assert "openai-agents[litellm]>=0.19.0,<0.20" in project["optional-dependencies"]["agent"]
    assert project["scripts"]["riftavyr-agent"] == "security_analyzer.agent_engine.interface.main:main"
    assert project["requires-python"] == ">=3.11"

def test_deleted_reference_files_have_plain_text_copies():
    copies = ROOT / "archive/step1_removed_text"
    if not copies.is_dir():
        pytest.skip("Legacy source archive is not included in the distributable project bundle")
    assert (copies / "removed-package/agent_engine_legacy/interface/cloud/__init__.py.txt").is_file()
    assert (copies / "scripts/rebrand_script.sh.txt").is_file()
    assert (ROOT / "archive/ai_skipped_parts").is_dir()

def test_scope_guard_fails_closed_and_checks_in_scope_host():
    engine = ScopeEngine(ScopePolicy(allowed_domains=["127.0.0.1"], allowed_cidrs=["127.0.0.1/32"], allow_private_ips=True))
    token = set_scope_engine(engine)
    try:
        assert require_in_scope("http://127.0.0.1/") == "http://127.0.0.1/"
        with pytest.raises(ScopeViolationError):
            require_in_scope("http://8.8.8.8/")
    finally:
        reset_scope_engine(token)
    with pytest.raises(ScopeViolationError, match="not initialised"):
        require_in_scope("http://127.0.0.1/")

def test_modified_replay_url_is_rejected_before_send():
    engine = ScopeEngine(ScopePolicy(allowed_domains=["127.0.0.1"], allowed_cidrs=["127.0.0.1/32"], allow_private_ips=True))
    token = set_scope_engine(engine)
    try:
        # The final URL is checked after modifications in the registered tool.
        with pytest.raises(ScopeViolationError):
            require_in_scope("http://8.8.8.8/modified")
    finally:
        reset_scope_engine(token)

def test_agent_report_cannot_promote_its_verdict_or_confidence():
    finding = to_finding(
        {"title": "Unverified issue", "severity": "high", "confidence": 1,
         "verdict": "CONFIRMED", "finding_class": "xss"},
        asset_id="asset1", endpoint_id="endpoint1",
    )
    assert finding.severity is Severity.HIGH
    assert finding.verdict is Verdict.NEEDS_HUMAN_REVIEW
    assert finding.confidence == 0.0
    assert finding.scanner_source == "agent_engine"

def test_proxy_exchange_digest_is_owned_by_finding_and_hashed(tmp_path):
    workspace = WorkspaceManager(tmp_path)
    workspace.init_scan("http://127.0.0.1", scan_id="agent-test")
    store = EvidenceStore(workspace)
    finding = to_finding({"title": "candidate"}, asset_id="a", endpoint_id="e")
    class Backend:
        async def get_request(self, _request_id):
            return {"url": "http://127.0.0.1/path?secret=value", "method": "GET",
                    "request_raw_b64": base64.b64encode(b"GET /path HTTP/1.1\r\n\r\n").decode(),
                    "response_raw_b64": base64.b64encode(b"HTTP/1.1 200 OK\r\n\r\n").decode()}
    engine = ScopeEngine(ScopePolicy(allowed_domains=["127.0.0.1"],
                                     allowed_cidrs=["127.0.0.1/32"], allow_private_ips=True))
    token = set_scope_engine(engine)
    try:
        ids = asyncio.run(attach_proxy_evidence(
            {"http_exchange_ids": ["request-1"]}, finding, backend=Backend(),
            workspace=workspace, evidence_store=store,
        ))
        assert ids == finding.evidence_ids
        assert store.summary()["evidence_total"] == 1
        payload = workspace.read_json(f"verification/evidence/{finding.finding_id}_agent_0.json")
        assert payload["finding_id"] == finding.finding_id
        assert payload["telemetry"]["request_sha256"]
        assert "secret" not in payload["telemetry"]["url"]
    finally:
        reset_scope_engine(token)
        store.close()


class _StageDef:
    stage_id = "ai_agent_investigation"


class _StageWorkspace:
    scan_id = "engine-stage-test"

    def __init__(self, files=None):
        self.files = files or {}
        self.writes = {}
        self.root = Path(tempfile.mkdtemp(prefix="riftavyr-stage17-test-"))
        self.state_file = self.root / "scan_state.json"

    def resolve_path(self, relative):
        path = (self.root / relative).resolve()
        if self.root not in path.parents and path != self.root:
            raise ValueError("workspace path escape")
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def append_jsonl(self, relative, payload):
        path = self.resolve_path(relative)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(__import__("json").dumps(payload) + "\n")

    def read_json(self, path):
        if path in self.files:
            return self.files[path]
        raise FileNotFoundError(path)

    def write_json_atomic(self, path, value):
        self.writes[path] = value


class _StageContext:
    target = "https://authorized.example"

    def __init__(self, config, files=None):
        self.config = config
        self.workspace = _StageWorkspace(files)
        self.scope_engine = ScopeEngine(ScopePolicy(allowed_domains=["authorized.example"]))
        self.coverage = None


def test_skipped_when_ai_off():
    result = stage_adapter.run_ai_agent_investigation(
        _StageContext({"agent_engine": {"enabled": False}}), _StageDef()
    )
    assert result.status == StageStatus.SKIPPED and "AI off" in result.summary


def _force_docker(monkeypatch, ok, reason):
    from security_analyzer.runtime import runtime_mode
    runtime_mode.clear_cache()
    monkeypatch.setenv("RIFTAVYR_AGENT_RUNTIME_BACKEND", "docker")
    monkeypatch.setenv(runtime_mode.ENV_ALLOW_FALLBACK, "0")  # explicit: no silent local-host fallback
    monkeypatch.setattr(runtime_mode, "docker_status", lambda *a, **k: (ok, reason))


def test_skipped_when_docker_unavailable(monkeypatch):
    pytest.importorskip("agents", reason="OpenAI Agents SDK is an optional extra")
    _force_docker(monkeypatch, False, "Docker daemon is not reachable")
    result = stage_adapter.run_ai_agent_investigation(
        _StageContext({"agent_engine": {"enabled": True}}), _StageDef()
    )
    assert result.status == StageStatus.SKIPPED and "Docker" in result.summary


def test_skipped_when_sandbox_network_is_unset(monkeypatch):
    pytest.importorskip("agents", reason="OpenAI Agents SDK is an optional extra")
    _force_docker(monkeypatch, False, "the isolated sandbox network is not set")
    result = stage_adapter.run_ai_agent_investigation(
        _StageContext({"agent_engine": {"enabled": True}}), _StageDef()
    )
    assert result.status == StageStatus.SKIPPED and "sandbox network" in result.summary


def test_auto_backend_falls_back_to_local_when_docker_missing(monkeypatch):
    from security_analyzer.runtime import runtime_mode
    runtime_mode.clear_cache()
    monkeypatch.delenv("RIFTAVYR_AGENT_RUNTIME_BACKEND", raising=False)
    monkeypatch.setattr(runtime_mode, "docker_status", lambda *a, **k: (False, "no daemon"))
    choice = runtime_mode.resolve_runtime_mode("img", use_cache=False)
    assert choice.is_local
    monkeypatch.setenv("RIFTAVYR_AGENT_ALLOW_LOCAL_FALLBACK", "0")
    assert not runtime_mode.resolve_runtime_mode("img", use_cache=False).usable
    runtime_mode.clear_cache()


def test_skipped_when_agent_extra_is_missing(monkeypatch):
    monkeypatch.setenv("RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK", "test_internal")
    docker_connection = types.ModuleType(
        "security_analyzer.agent_engine.runtime.docker_connection"
    )

    class _DockerConnectionError(Exception):
        pass

    class _DockerClient:
        def close(self):
            pass

    docker_connection.DockerConnectionError = _DockerConnectionError
    docker_connection.connect_docker = _DockerClient
    monkeypatch.setitem(
        sys.modules,
        "security_analyzer.agent_engine.runtime.docker_connection",
        docker_connection,
    )
    original_import = builtins.__import__

    def without_agent_extra(name, *args, **kwargs):
        if name == "agents":
            raise ImportError("agent SDK unavailable")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_agent_extra)
    result = stage_adapter.run_ai_agent_investigation(
        _StageContext({"agent_engine": {"enabled": True}}), _StageDef()
    )
    assert result.status == StageStatus.SKIPPED
    assert "agent extras not installed" in result.summary


def test_brief_uses_pipeline_artifacts_and_survives_missing_files():
    files = {
        "analysis/threat_model.json": {"hypotheses": [{
            "hypothesis_id": "H001", "category": "idor", "endpoint": "/users/1",
            "method": "GET", "parameters": ["user_id"],
        }]},
        "inventory/unified_endpoints.json": {"endpoints": [{"url": "https://authorized.example/users/1"}]},
        "analysis/auth_sessions.json": {"records": [{"identity": {"identity_id": "user_a", "role": "user"}}]},
    }
    brief = stage_adapter.build_brief(_StageContext({}, files))
    assert "H001: idor on GET /users/1" in brief
    assert "GET https://authorized.example/users/1" in brief
    assert "user_a (user)" in brief
    assert "do not submit state-changing PoC requests" in brief
    assert "none" in stage_adapter.build_brief(_StageContext({}))


def test_planned_skills_are_deduplicated_without_candidate_truncation():
    tasks = [{"skills": [f"vulnerabilities/s{i}" for i in range(4)]},
             {"skills": ["vulnerabilities/s0", "protocols/graphql", "business_logic"]}]
    ctx = _StageContext({}, {"analysis/agent_plan.json": {"tasks": tasks}})
    assert stage_adapter._plan_skills(ctx) == [
        "vulnerabilities/s0", "vulnerabilities/s1", "vulnerabilities/s2",
        "vulnerabilities/s3", "protocols/graphql", "business_logic",
    ]



def test_brief_includes_nuclei_signals_without_credentials():
    files = {
        "analysis/nuclei_findings.json": {"findings": [{
            "template_id": "exposed-panel",
            "info": {"name": "Exposed Admin Panel", "severity": "high"},
            "matched_at": "https://authorized.example/admin",
            "request": "Authorization: Bearer must-not-appear",
        }]},
        "analysis/auth_sessions.json": {"records": [{
            "identity": {"identity_id": "operator", "role": "admin", "token": "must-not-appear"},
            "status": "authenticated",
        }]},
    }
    brief = stage_adapter.build_brief(_StageContext({}, files))
    assert "FIXED-STAGE NUCLEI RESULTS: 1 finding record(s) available." in brief
    assert "HIGH | Exposed Admin Panel" in brief
    assert "operator (role=admin, session_status=authenticated)" in brief
    assert "must-not-appear" not in brief
