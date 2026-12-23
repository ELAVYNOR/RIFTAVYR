"""Security Analyzer step 9: HTTP probing, redirects, DNS intelligence and API/JS intelligence.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_19_stage07_http_probing_stage08_redirect_analysis.py
- tests/test_20_stage09_dns_intelligence_stage12_api_js_intelligence.py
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
# Merged from legacy tests/test_19_stage07_http_probing_stage08_redirect_analysis.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_07_http_probing__08_redirect_analysis.py
# ==========================================================================
# ============================================================================
# merged from test_stage_07_http_probing.py
# ============================================================================
"""Stage 07 - http_probing: 5 tests (consolidated from the original per-topic test files)."""

import threading as src1_threading  # noqa: E402
from http.server import BaseHTTPRequestHandler as src1_BaseHTTPRequestHandler  # noqa: E402
from http.server import ThreadingHTTPServer as src1_ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest.mock import patch as src1_patch  # noqa: E402

import pytest as src1_pytest  # noqa: E402

from security_analyzer.core.coverage_tracker import CoverageTracker as src5_CoverageTracker  # noqa: E402
from security_analyzer.core.resource_governor import ResourceLimitExceeded as src1_ResourceLimitExceeded  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src1_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src2_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src5_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src1_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src2_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src5_ScopePolicy  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src2_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src5_WorkspaceManager  # noqa: E402
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer as src5_EndpointNormalizer  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src5_UnifiedEndpointInventory  # noqa: E402


def src5__setup(tmp_path):
    workspace = src5_WorkspaceManager(project_root=tmp_path, output_root_name='output')
    workspace.init_scan('https://t.example/')
    engine = src5_ScopeEngine(src5_ScopePolicy(allowed_domains=['t.example']))
    coverage = src5_CoverageTracker(workspace)
    return (workspace, src5_EndpointNormalizer(engine, coverage), src5_UnifiedEndpointInventory(workspace))


def test_pinned_http_connection_uses_validated_socket_ip() -> None:
    from security_analyzer.utils import http_client
    captured: dict[str, object] = {}

    def fake_create_connection(address, timeout, **kwargs):
        captured['address'] = address
        captured['timeout'] = timeout
        return object()
    http_client._PINNED_IP_LOCAL.host_to_ip = {'pin.example': '93.184.216.34'}
    connection = http_client._PinnedHTTPConnection('pin.example', 443, timeout=3)
    with src1_patch.object(http_client.urllib3_connection, 'create_connection', side_effect=fake_create_connection):
        connection._new_conn()
    assert captured['address'] == ('93.184.216.34', 443)
    http_client._PINNED_IP_LOCAL.host_to_ip = {}


def test_shared_request_safety_blocks_destructive_paths_and_write_methods() -> None:
    from security_analyzer.utils.request_safety import is_destructive_request

    blocked = (
        "https://authorized.example/account/logout",
        "https://authorized.example/api/unsubscribe",
        "https://authorized.example/api/orders/submit",
        "https://authorized.example/api/reset-password",
        "https://authorized.example/api/confirm-payment",
        "https://authorized.example/%2564elete/account",
    )
    for url in blocked:
        assert is_destructive_request(url, method="GET"), url

    assert is_destructive_request("https://authorized.example/api/orders/123", method="POST")
    assert is_destructive_request("https://authorized.example/api/orders/123", method="DELETE")
    assert is_destructive_request(
        "https://authorized.example/account/preferences",
        method="GET",
        label_hint="Delete this account",
    )

    assert not is_destructive_request("https://authorized.example/api/orders/123", method="GET")
    assert not is_destructive_request("https://authorized.example/repayment-history", method="GET")
    # Query parameter values must not cause a path-policy false positive.
    assert not is_destructive_request(
        "https://authorized.example/search?q=delete",
        method="GET",
    )


def test_unprobed_endpoint_is_not_marked_unreachable(tmp_path):
    _, normalizer, _ = src5__setup(tmp_path)
    endpoint = normalizer.normalize('https://t.example/api/x', source='api_spec', stage_id='api_js_intelligence')
    assert endpoint.reachable is None
    seen = normalizer.normalize('https://t.example/api/y', source='probe', stage_id='s', status_code=200)
    assert seen.reachable is True


def test_http_probing_skips_destructive_and_non_read_endpoints(tmp_path: Path) -> None:
    from unittest.mock import patch

    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.stage_registry import StageDefinition
    from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer
    from security_analyzer.discovery.http_probing import run_http_probing
    from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory

    workspace = src2_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example")
    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=["authorized.example"]))
    coverage = CoverageTracker(workspace)
    inventory = UnifiedEndpointInventory(workspace)
    normalizer = EndpointNormalizer(engine, coverage)

    destructive_get = normalizer.normalize(
        "https://authorized.example/account/unsubscribe",
        method="GET",
        source="test",
        stage_id="test",
    )
    write_method = normalizer.normalize(
        "https://authorized.example/api/orders/123",
        method="POST",
        source="test",
        stage_id="test",
    )
    safe_get = normalizer.normalize(
        "https://authorized.example/api/orders/123",
        method="GET",
        source="test",
        stage_id="test",
    )
    assert destructive_get is not None
    assert write_method is not None
    assert safe_get is not None

    inventory.upsert_endpoint(destructive_get)
    inventory.upsert_endpoint(write_method)
    inventory.upsert_endpoint(safe_get)
    inventory.save(stage_id="test")

    context = ExecutionContext(
        target="https://authorized.example",
        workspace=workspace,
        scope_engine=engine,
        coverage=coverage,
        config={"scope": {"check_dns": False}, "limits": {"max_urls_per_stage": 20}},
    )
    stage = StageDefinition("http_probing", "HTTP probing", "discovery")

    from types import SimpleNamespace

    safe_response = SimpleNamespace(
        status_code=200,
        headers={"Content-Type": "application/json"},
        text="{}",
        content=b"{}",
    )
    with patch(
        "security_analyzer.discovery.http_probing.ScopedHttpClient.request",
        return_value=safe_response,
    ) as request:
        result = run_http_probing(context, stage)

    assert request.call_count == 1
    assert request.call_args.args[1] == safe_get.url
    assert result.metrics["read_only_policy_exclusions"] == 2
    assert result.status.value == "SUCCESS"


def test_scoped_http_client_enforces_body_limit_without_governor():
    from security_analyzer.utils.http_client import ScopedHttpClient

    class Handler(src1_BaseHTTPRequestHandler):

        def do_GET(self):
            body = b'x' * 256
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return
    server = src1_ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = src1_threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['127.0.0.1'], allowed_ports=[port], allow_private_ips=True))
        client = ScopedHttpClient(engine, max_response_bytes=64)
        with src1_pytest.raises(src1_ResourceLimitExceeded):
            client.get(f'http://127.0.0.1:{port}/')
    finally:
        server.shutdown()
        server.server_close()



def test_http_client_can_drain_oversize_body_for_stage05_without_global_behavior_change():
    from security_analyzer.utils.http_client import ScopedHttpClient

    class Handler(src1_BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"z" * 256
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = src1_ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = src1_threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=["127.0.0.1"], allowed_ports=[port], allow_private_ips=True))
        client = ScopedHttpClient(
            engine, max_response_bytes=64, retain_response_preview_on_oversize=True,
        )
        response = client.get(f"http://127.0.0.1:{port}/")
        assert response.status_code == 200
        assert response.content == b"z" * 64
        assert response._riftavyr_body_truncated is True
        assert response._riftavyr_body_bytes_read == 256
    finally:
        server.shutdown()
        server.server_close()


def test_scoped_http_client_supports_unbounded_response_for_stage12():
    from security_analyzer.utils.http_client import ScopedHttpClient

    body = b"q" * (8 * 1024 * 1024)

    class Handler(src1_BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = src1_ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = src1_threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        engine = src1_ScopeEngine(
            src1_ScopePolicy(
                allowed_domains=["127.0.0.1"],
                allowed_ports=[port],
                allow_private_ips=True,
            )
        )
        client = ScopedHttpClient(engine, max_response_bytes=None)
        response = client.get(f"http://127.0.0.1:{port}/")
        assert response.status_code == 200
        assert response.content == body
        assert response._riftavyr_body_truncated is False
        assert response._riftavyr_body_bytes_read == len(body)
    finally:
        server.shutdown()
        server.server_close()


def test_redirect_visit_key_ignores_fragment_because_fragments_are_not_sent():
    from security_analyzer.discovery.redirect_analysis import _redirect_visit_key

    assert _redirect_visit_key("https://EXAMPLE.com/path#first") == (
        _redirect_visit_key("https://example.com/path#second")
    )
    assert _redirect_visit_key("https://example.com/path?a=1") != (
        _redirect_visit_key("https://example.com/path?a=2")
    )


# ============================================================================
# merged from test_stage_08_redirect_analysis.py
# ============================================================================
"""Stage 08 - redirect_analysis: 1 tests (consolidated from the original per-topic test files)."""

import socket as src1_socket  # noqa: E402
from types import SimpleNamespace as src1_SimpleNamespace  # noqa: E402

from security_analyzer.utils.http_client import ScopedHttpClient as src1_ScopedHttpClient  # noqa: E402
from security_analyzer.utils.http_client import _get_pinned_ip as src1__get_pinned_ip  # noqa: E402

from security_analyzer.core.coverage_tracker import CoverageTracker as src1_CoverageTracker  # noqa: E402
from security_analyzer.core.exceptions import ScopeViolationError as src1_ScopeViolationError  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src1_WorkspaceManager  # noqa: E402


def test_dns_rebinding_ip_pinning_and_redirect_to_private_ip(tmp_path: Path) -> None:
    strict_engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['rebind.example', 'redir.example'], allow_private_ips=False))
    ws = src1_WorkspaceManager(project_root=tmp_path)
    ws.init_scan('https://rebind.example')
    cov = src1_CoverageTracker(ws)
    client = src1_ScopedHttpClient(strict_engine, cov)
    dns_answers = [[(src1_socket.AF_INET, src1_socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))], [(src1_socket.AF_INET, src1_socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))]]

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == 'rebind.example':
            return dns_answers.pop(0) if len(dns_answers) > 1 else dns_answers[0]
        if host == 'redir.example':
            return [(src1_socket.AF_INET, src1_socket.SOCK_STREAM, 6, '', ('10.0.0.8', 443))]
        raise src1_socket.gaierror('unknown')

    def fake_send(prepared, **kwargs):
        assert src1__get_pinned_ip('rebind.example') == '93.184.216.34'
        resp = src1_SimpleNamespace(status_code=302, headers={'Location': 'https://redir.example/internal'}, close=lambda: None)
        return resp
    with src1_patch('socket.getaddrinfo', side_effect=fake_getaddrinfo), src1_patch.object(client.session, 'send', side_effect=fake_send):  # noqa: SIM117
        with src1_pytest.raises(src1_ScopeViolationError):
            client.get('https://rebind.example/start')


def test_http_method_inventory_uses_options_and_never_executes_advertised_write_methods(tmp_path: Path) -> None:
    from types import SimpleNamespace
    from unittest.mock import patch

    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.stage_registry import StageDefinition
    from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer
    from security_analyzer.discovery.http_probing import run_http_probing
    from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory

    workspace = src2_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example")
    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=["authorized.example"]))
    coverage = CoverageTracker(workspace)
    inventory = UnifiedEndpointInventory(workspace)
    normalizer = EndpointNormalizer(engine, coverage)
    endpoint = normalizer.normalize(
        "https://authorized.example/api/orders/123", method="GET",
        source="test", stage_id="test",
    )
    assert endpoint is not None
    inventory.upsert_endpoint(endpoint)
    inventory.save(stage_id="test")

    context = ExecutionContext(
        target="https://authorized.example", workspace=workspace,
        scope_engine=engine, coverage=coverage,
        config={
            "scope": {"check_dns": False},
            "limits": {
                "max_urls_per_stage": 20,
                "http_method_discovery_enabled": True,
            },
        },
    )
    stage = StageDefinition("http_probing", "HTTP probing", "discovery")
    get_response = SimpleNamespace(
        status_code=200, headers={"Content-Type": "application/json"},
        text="{}", content=b"{}",
    )
    options_response = SimpleNamespace(
        status_code=204,
        headers={"Allow": "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"},
        text="", content=b"",
    )
    calls: list[tuple[str, str]] = []

    def fake_request(self, method, url, **kwargs):
        calls.append((method.upper(), url))
        return options_response if method.upper() == "OPTIONS" else get_response

    with patch(
        "security_analyzer.discovery.http_probing.ScopedHttpClient.request",
        new=fake_request,
    ):
        result = run_http_probing(context, stage)

    assert ("OPTIONS", endpoint.url) in calls
    assert all(method not in {"POST", "PUT", "PATCH", "DELETE"} for method, _ in calls)
    payload = workspace.read_json("discovery/http_probes.json")
    assert payload["method_discovery"]["targets_attempted"] == 1
    methods = payload["method_discovery"]["advertisements"][0]["advertised_methods"]
    assert methods == ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]
    stored = UnifiedEndpointInventory(workspace).get_endpoints(include_excluded=False)
    assert {ep.method for ep in stored} >= {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
    assert result.metrics["method_discovery_targets_attempted"] == 1


# ============================================================================
# Merged from legacy tests/test_20_stage09_dns_intelligence_stage12_api_js_intelligence.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_03_dns_intelligence__12_api_js_intelligence.py
# ==========================================================================
# ============================================================================
# merged from test_stage_11_server_dns_checks.py
# ============================================================================
"""Stage 03 - dns_intelligence_validation (formerly Stage 11 server_dns_checks): 5 tests (consolidated from the original per-topic test files)."""

from security_analyzer.core.resource_governor import ProcessResult as src4_ProcessResult  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src4_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src4_ScopePolicy  # noqa: E402
from security_analyzer.scanners.dns_infrastructure_scanner import _query_txt_records as src4__query_txt_records  # noqa: E402
from security_analyzer.scanners.dns_infrastructure_scanner import _resolve_scoped_host as src4__resolve_scoped_host  # noqa: E402


class src4__FakeGovernor:

    def __init__(self, result=None):
        self.result = result
        self.calls = []

    def run_process(self, command, *, timeout_sec, **kwargs):
        self.calls.append((list(command), timeout_sec))
        return self.result


def test_nmap_is_not_launched_without_a_scoped_tcp_transport(monkeypatch):
    from security_analyzer.discovery.http_probing import _run_nmap

    class NeverRunGovernor:

        def run_process(self, *_args, **_kwargs):
            raise AssertionError('Nmap must not attempt direct TCP egress')
    monkeypatch.setattr('security_analyzer.discovery.http_probing.scanner_binary', lambda name: '/usr/bin/nmap' if name == 'nmap' else None)
    results, reason = _run_nmap(['authorized.example'], timeout_sec=30, governor=NeverRunGovernor())
    assert results == {}
    assert 'direct TCP scanning is not supported' in reason


def test_whois_executes_for_a_scope_validated_domain(monkeypatch):
    from security_analyzer.scanners.dns_infrastructure_scanner import _query_whois_record

    engine = src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['authorized.example']))
    monkeypatch.setattr(
        'security_analyzer.scanners.dns_infrastructure_scanner.shutil.which',
        lambda name: '/usr/bin/whois' if name == 'whois' else None,
    )
    monkeypatch.setattr(
        'security_analyzer.scanners.dns_infrastructure_scanner._resolve_scoped_host',
        lambda domain, scope_engine: (['93.184.216.34'], ''),
    )
    fake_governor = src4__FakeGovernor(
        src4_ProcessResult(
            command=('whois', 'authorized.example'),
            returncode=0,
            stdout=(
                'Domain Name: AUTHORIZED.EXAMPLE\n'
                'Registrar: Example Registrar\n'
                'Creation Date: 2020-01-01T00:00:00Z\n'
                'Registry Expiry Date: 2030-01-01T00:00:00Z\n'
                'Name Server: NS1.AUTHORIZED.EXAMPLE\n'
                'DNSSEC: signedDelegation\n'
            ),
            stderr='',
            duration_sec=0.1,
        )
    )
    result, reason = _query_whois_record(
        'authorized.example', fake_governor, scope_engine=engine, timeout_sec=3
    )
    assert reason == ''
    assert result['registrar'] == 'Example Registrar'
    assert result['name_servers'] == ['ns1.authorized.example']
    assert fake_governor.calls == [( ['/usr/bin/whois', 'authorized.example'], 3)]


def test_whois_executes_passive_registry_metadata_outside_active_scope(monkeypatch):
    from security_analyzer.scanners.dns_infrastructure_scanner import _query_whois_record

    monkeypatch.setattr(
        'security_analyzer.scanners.dns_infrastructure_scanner.shutil.which',
        lambda name: '/usr/bin/whois' if name == 'whois' else None,
    )
    fake_governor = src4__FakeGovernor(
        src4_ProcessResult(
            command=('whois', 'outside.example'),
            returncode=0,
            stdout='Registrar: External Registrar\n',
            stderr='',
            duration_sec=0.1,
        )
    )
    result, reason = _query_whois_record(
        'outside.example', fake_governor,
        scope_engine=src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['authorized.example'])),
    )
    assert reason == ''
    assert result['registrar'] == 'External Registrar'
    assert fake_governor.calls == [(['/usr/bin/whois', 'outside.example'], 10)]


def test_passive_dns_resolution_does_not_use_scope_engine(monkeypatch):
    import dns.resolver

    class Answer:
        rrset = True

        def __iter__(self):
            return iter([type('Record', (), {'to_text': lambda self: '93.184.216.34'})()])

    class Resolver:
        def __init__(self):
            self.timeout = None
            self.lifetime = None

        def resolve(self, *args, **kwargs):
            return Answer()

    monkeypatch.setattr(dns.resolver, 'Resolver', Resolver)
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['example.com']))
    ips, error = src4__resolve_scoped_host('api.example.com', engine)
    assert ips == ['93.184.216.34']
    assert error == ''


def test_dns_txt_query_requires_scope_validation_and_governor(monkeypatch):
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['example.com']))
    monkeypatch.setattr('security_analyzer.scanners.dns_infrastructure_scanner.shutil.which', lambda _: '/usr/bin/dig')
    monkeypatch.setattr('security_analyzer.scanners.dns_infrastructure_scanner._resolve_scoped_host', lambda domain, scope_engine: (['93.184.216.34'], ''))
    fake_governor = src4__FakeGovernor(src4_ProcessResult(command=('dig',), returncode=0, stdout='"v=spf1 -all"\n', stderr='', duration_sec=0.1))
    records, error = src4__query_txt_records('example.com', fake_governor, scope_engine=engine, timeout_sec=2)
    assert records == ['v=spf1 -all']
    assert error == ''
    assert fake_governor.calls[0][0][-1] == 'example.com'


def test_dns_txt_query_refuses_to_run_without_governor(monkeypatch):
    engine = src4_ScopeEngine(src4_ScopePolicy(allowed_domains=['example.com']))
    monkeypatch.setattr('security_analyzer.scanners.dns_infrastructure_scanner.shutil.which', lambda _: '/usr/bin/dig')
    records, error = src4__query_txt_records('example.com', None, scope_engine=engine)
    assert records == []
    assert 'ResourceGovernor' in error


# ============================================================================
# merged from test_stage_12_api_js_intelligence.py
# ============================================================================
"""Stage 12 - api_js_intelligence: 18 tests (consolidated from the original per-topic test files)."""

import json as src1_json  # noqa: E402
import json as src2_json  # noqa: E402
from http.server import BaseHTTPRequestHandler as src2_BaseHTTPRequestHandler  # noqa: E402
from pathlib import Path  # noqa: E402

import requests as src1_requests  # noqa: E402

from security_analyzer.core.scope_engine import ScopeDecision as src1_ScopeDecision  # noqa: E402
from security_analyzer.core.scope_engine import ScopeDecision as src3_ScopeDecision  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src3_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src3_ScopePolicy  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src1_UnifiedEndpointInventory  # noqa: E402
from security_analyzer.intelligence.graphql_analyzer import GraphQlAnalyzer as src1_GraphQlAnalyzer  # noqa: E402
from security_analyzer.intelligence.graphql_analyzer import GraphQlAnalyzer as src3_GraphQlAnalyzer  # noqa: E402
from security_analyzer.intelligence.js_bundle_analyzer import API_PATH_RE as src5_API_PATH_RE  # noqa: E402
from security_analyzer.intelligence.js_bundle_analyzer import JsBundleAnalyzer as src1_JsBundleAnalyzer  # noqa: E402
from security_analyzer.intelligence.js_bundle_analyzer import JsBundleAnalyzer as src3_JsBundleAnalyzer  # noqa: E402
from security_analyzer.intelligence.openapi_analyzer import OpenApiAnalyzer as src1_OpenApiAnalyzer  # noqa: E402
from security_analyzer.intelligence.openapi_analyzer import OpenApiAnalyzer as src3_OpenApiAnalyzer  # noqa: E402
from security_analyzer.models.finding import FindingRecord as src1_FindingRecord  # noqa: E402
from security_analyzer.models.finding import Severity as src1_Severity  # noqa: E402
from security_analyzer.models.finding import Verdict as src1_Verdict  # noqa: E402
from security_analyzer.verification.poc_replayer import DeterministicPocReplayer as src1_DeterministicPocReplayer  # noqa: E402


class src1__Decision:
    allowed = True
    normalized_url = ''

class src1__Scope:

    def evaluate_url(self, url, check_dns=True):
        return src1__Decision()

class src1__Response:

    def __init__(self, body, content_type='application/json', status=200):
        self.status_code = status
        self.headers = {'Content-Type': content_type}
        if isinstance(body, bytes):
            self.content = body
            self.text = body.decode('utf-8', errors='replace')
        elif isinstance(body, str):
            self.text = body
            self.content = body.encode()
        else:
            self.content = src1_json.dumps(body).encode()
            self.text = self.content.decode()

    def json(self):
        return src1_json.loads(self.text)

    # Keep the historical helper name for any consolidated tests that use it.
    def src1_json(self):
        return self.json()

class src1__Client:

    def __init__(self, responses):
        self.scope_engine = src1__Scope()
        self.responses = responses
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(('GET', url))
        return self.responses[url]

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs.get('json_body')))
        queue = self.responses[url]
        if isinstance(queue, list):
            return queue.pop(0)
        return queue

class src2__ApiAndJsTestHandler(src2_BaseHTTPRequestHandler):
    request_counts = {}

    def do_GET(self) -> None:
        self.request_counts[self.path] = self.request_counts.get(self.path, 0) + 1
        if self.path == '/':
            html = '<html><head><script src="/static/app.js"></script></head><body>API App</body></html>'
            self._reply(200, 'text/html', html, extra_headers={'Access-Control-Allow-Origin': 'https://untrusted-origin.example'})
        elif self.path == '/openapi.json':
            spec = {'openapi': '3.0.3', 'info': {'title': 'Orders API', 'version': '1.0.0'}, 'paths': {'/api/orders/{orderId}': {'get': {'operationId': 'getOrder', 'parameters': [{'name': 'orderId', 'in': 'path', 'required': True}], 'security': []}}}}
            self._reply(200, 'application/json', src2_json.dumps(spec))
        elif self.path == '/static/app.js':
            js = 'const ep = "/api/v1/internal/export"; const key = "AKIA1234567890ABCDEF";'
            self._reply(200, 'application/javascript', js)
        else:
            self._reply(404, 'text/plain', 'not found')

    def do_POST(self) -> None:
        self.request_counts[self.path] = self.request_counts.get(self.path, 0) + 1
        if self.path == '/graphql':
            length = int(self.headers.get('Content-Length', '0'))
            raw = self.rfile.read(length).decode('utf-8')
            if '__schema' in raw:
                resp = {'data': {'__schema': {'queryType': {'name': 'Query'}, 'mutationType': {'name': 'Mutation'}, 'types': [{'name': 'Query', 'kind': 'OBJECT', 'fields': [{'name': 'userProfile'}]}, {'name': 'Mutation', 'kind': 'OBJECT', 'fields': [{'name': 'deleteUser'}]}]}}}
            else:
                resp = {'data': {'__typename': 'Query'}}
            self._reply(200, 'application/json', src2_json.dumps(resp))
        else:
            self._reply(404, 'text/plain', 'not found')

    def _reply(self, code: int, ctype: str, body: str, extra_headers: dict[str, str] | None=None) -> None:
        raw = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return

class src3_FakeResponse:

    def __init__(self, status=200, content=b'', content_type='application/json', payload=None):
        self.status_code = status
        self.content = content
        self.text = content.decode('utf-8')
        self.headers = {'Content-Type': content_type}
        self._payload = payload

    def json(self):
        return self._payload

class src3_FakeClient:

    def __init__(self, response):
        self.response = response
        self.scope_engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['example.com']))
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(('GET', url))
        return self.response

    def request(self, method, url, **kwargs):
        self.calls.append((method, url))
        return self.response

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


def test_js_routes_with_query_string_are_extracted():
    found = [match.group(1) for match in src5_API_PATH_RE.finditer('fetch("/api/items?limit=10&page=2")')]
    assert found == ['/api/items?limit=10&page=2']


def test_api_templates_use_owned_resource_id_and_preserve_template_tag(tmp_path, monkeypatch):
    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.stage_registry import StageDefinition
    from security_analyzer.intelligence.api_intelligence import run_api_js_intelligence
    from security_analyzer.intelligence.openapi_analyzer import ApiOperationRecord
    workspace, _, _ = src5__setup(tmp_path)
    profile_path = tmp_path / 'auth_profiles.yaml'
    profile_path.write_text('identities:\n  user_a:\n    auth_method: bearer_token\n    owned_resource_ids: [acct-42, acct-99]\n', encoding='utf-8')
    operation = ApiOperationRecord(operation_id='profile.get', method='GET', url='https://t.example/api/profile/{profile_id}', path='/api/profile/{profile_id}', source='openapi', path_params=['profile_id'])
    monkeypatch.setattr('security_analyzer.intelligence.api_intelligence.OpenApiAnalyzer.discover_and_parse', lambda *_args, **_kwargs: ([], [operation], []))
    monkeypatch.setattr('security_analyzer.intelligence.api_intelligence.GraphQlAnalyzer.analyze', lambda *_args, **_kwargs: ([], [], []))
    monkeypatch.setattr('security_analyzer.intelligence.api_intelligence.JsBundleAnalyzer.discover_bundle_urls', lambda *_args, **_kwargs: [])
    monkeypatch.setattr('security_analyzer.intelligence.api_intelligence.JsBundleAnalyzer.analyze_bundles', lambda *_args, **_kwargs: ([], ['https://t.example/api/orders/{order_id}'], []))
    engine = src5_ScopeEngine(src5_ScopePolicy(allowed_domains=['t.example']))
    ctx = ExecutionContext(target='https://t.example/', workspace=workspace, scope_engine=engine, coverage=src5_CoverageTracker(workspace), config={'auth_profiles_path': str(profile_path)})
    run_api_js_intelligence(ctx, StageDefinition('api_js_intelligence', 'API', 'analysis'))
    endpoints = src5_UnifiedEndpointInventory(workspace).get_endpoints()
    owned_urls = {endpoint.url for endpoint in endpoints}
    assert any('/api/profile/acct-42' in url for url in owned_urls)
    assert any('/api/profile/acct-99' in url for url in owned_urls)
    assert any('/api/orders/acct-42' in url for url in owned_urls)
    assert any('/api/orders/acct-99' in url for url in owned_urls)
    assert all('{' not in url and '}' not in url for url in owned_urls)
    owned_endpoint = next(endpoint for endpoint in endpoints if '/api/profile/acct-42' in endpoint.url)
    assert 'template:/api/profile/{profile_id}' in owned_endpoint.tags


def test_openapi_resolves_nested_refs_allof_and_swagger2_body_parameters():
    spec = {'swagger': '2.0', 'host': 'api.example.test', 'schemes': ['https'], 'basePath': '/v1', 'paths': {'/profiles/{profileId}': {'parameters': [{'$ref': '#/parameters/ProfileId'}], 'post': {'parameters': [{'$ref': '#/parameters/ProfileBody'}]}}}, 'parameters': {'ProfileId': {'name': 'profileId', 'in': 'path', 'required': True, 'type': 'string'}, 'ProfileBody': {'name': 'body', 'in': 'body', 'schema': {'$ref': '#/definitions/ProfileInput'}}}, 'definitions': {'ProfileInput': {'allOf': [{'type': 'object', 'properties': {'displayName': {'type': 'string'}}}, {'$ref': '#/definitions/PrivilegedFields'}]}, 'PrivilegedFields': {'type': 'object', 'properties': {'role': {'type': 'string'}, 'verified': {'type': 'boolean'}}}}}
    fields = src1_OpenApiAnalyzer._extract_body_properties(spec['paths']['/profiles/{profileId}']['post'], spec, shared_parameters=spec['paths']['/profiles/{profileId}']['parameters'])
    assert fields == ['displayName', 'role', 'verified']
    resolved = src1_OpenApiAnalyzer._resolve_local_ref({'$ref': '#/parameters/ProfileId'}, spec)
    assert resolved['name'] == 'profileId'


def test_openapi_does_not_resolve_external_refs():
    assert src1_OpenApiAnalyzer._resolve_local_ref({'$ref': 'https://attacker.invalid/schema.json'}, {}) is None


def test_swagger2_host_basepath_and_refs_produce_scoped_operations():
    spec_url = 'https://docs.example.test/swagger.json'
    spec = {'swagger': '2.0', 'host': 'api.example.test', 'schemes': ['https'], 'basePath': '/v1', 'paths': {'/profiles/{profileId}': {'parameters': [{'$ref': '#/parameters/ProfileId'}], 'post': {'parameters': [{'$ref': '#/parameters/ProfileBody'}]}}}, 'parameters': {'ProfileId': {'name': 'profileId', 'in': 'path', 'required': True, 'type': 'string'}, 'ProfileBody': {'name': 'body', 'in': 'body', 'schema': {'$ref': '#/definitions/ProfileInput'}}}, 'definitions': {'ProfileInput': {'allOf': [{'type': 'object', 'properties': {'displayName': {'type': 'string'}}}, {'$ref': '#/definitions/PrivilegedFields'}]}, 'PrivilegedFields': {'type': 'object', 'properties': {'role': {'type': 'string'}, 'verified': {'type': 'boolean'}}}}}
    client = src1__Client({spec_url: src1__Response(spec)})
    specs, operations, findings = src1_OpenApiAnalyzer(client).discover_and_parse([], [spec_url])
    assert len(specs) == 1
    assert len(operations) == 1
    operation = operations[0]
    assert operation.url == 'https://api.example.test/v1/profiles/{profileId}'
    assert operation.path_params == ['profileId']
    assert operation.body_fields == ['displayName', 'role', 'verified']


def test_openapi_server_variables_use_declared_defaults():
    spec_url = 'https://docs.example.test/openapi.json'
    spec = {'openapi': '3.0.3', 'servers': [{'url': 'https://{subdomain}.example.test/v1', 'variables': {'subdomain': {'default': 'api'}}}], 'paths': {'/profiles': {'get': {'operationId': 'profiles.list'}}}}
    client = src1__Client({spec_url: src1__Response(spec)})
    _, operations, _ = src1_OpenApiAnalyzer(client).discover_and_parse([], [spec_url])
    assert operations[0].url == 'https://api.example.test/v1/profiles'


def test_openapi_server_template_without_default_is_not_guessed():
    spec_url = 'https://docs.example.test/openapi.json'
    spec = {'openapi': '3.0.3', 'servers': [{'url': 'https://{subdomain}.example.test/v1'}], 'paths': {'/profiles': {'get': {'operationId': 'profiles.list'}}}}
    client = src1__Client({spec_url: src1__Response(spec)})
    specs, operations, _ = src1_OpenApiAnalyzer(client).discover_and_parse([], [spec_url])
    assert specs == []
    assert operations == []


def test_graphql_type_ref_unwraps_non_null_and_list():
    from security_analyzer.intelligence.graphql_analyzer import _type_ref_label
    kind, name = _type_ref_label({'kind': 'NON_NULL', 'name': None, 'ofType': {'kind': 'LIST', 'name': None, 'ofType': {'kind': 'OBJECT', 'name': 'Profile'}}})
    assert kind == 'NON_NULL'
    assert name == 'Profile'


def test_javascript_source_map_requires_embedded_source_content():
    js_url = 'https://app.example.test/assets/app.js'
    map_url = 'https://app.example.test/assets/app.js.map'
    js = b'const x = 1;\\n//# sourceMappingURL=app.js.map'
    source_map = {'version': 3, 'sources': ['../src/profile.ts'], 'sourcesContent': ['export const privateImplementation = true;']}
    client = src1__Client({js_url: src1__Response(js, 'application/javascript'), map_url: src1__Response(source_map)})
    analyzer = src1_JsBundleAnalyzer(client)
    records, routes, findings = analyzer.analyze_bundles([js_url])
    assert len(records) == 1
    assert records[0]['source_map_exposed'] is True
    assert records[0]['source_map_content_exposed'] is True
    assert records[0]['source_map_metadata']['embedded_sources_count'] == 1
    assert any(item['category'] == 'source_map_source_content_exposed' for item in findings)
    assert 'privateImplementation' not in src1_json.dumps(records + findings)


def test_javascript_source_map_without_sources_content_is_not_called_source_exposure():
    js_url = 'https://app.example.test/assets/app.js'
    map_url = 'https://app.example.test/assets/app.js.map'
    client = src1__Client({js_url: src1__Response(b'const x = 1;', 'application/javascript'), map_url: src1__Response({'version': 3, 'sources': ['../src/app.ts']})})
    records, _, findings = src1_JsBundleAnalyzer(client).analyze_bundles([js_url])
    assert records[0]['source_map_exposed'] is True
    assert records[0]['source_map_content_exposed'] is False
    assert not any(item['category'] == 'source_map_source_content_exposed' for item in findings)


def test_graphql_catalog_records_field_arguments_and_return_type():
    from security_analyzer.intelligence.graphql_analyzer import GraphQlAnalyzer as src1_GraphQlAnalyzer
    url = 'https://app.example.test/graphql'
    introspection = {'data': {'__schema': {'queryType': {'name': 'Query'}, 'mutationType': {'name': 'Mutation'}, 'types': [{'name': 'Query', 'kind': 'OBJECT', 'fields': [{'name': 'me', 'args': [], 'type': {'kind': 'OBJECT', 'name': 'Profile'}}, {'name': 'profile', 'args': [{'name': 'id', 'defaultValue': None, 'type': {'kind': 'NON_NULL', 'name': None, 'ofType': {'kind': 'SCALAR', 'name': 'ID'}}}], 'type': {'kind': 'OBJECT', 'name': 'Profile'}}]}, {'name': 'Mutation', 'kind': 'OBJECT', 'fields': [{'name': 'updateProfile', 'args': [], 'type': {'kind': 'SCALAR', 'name': 'Boolean'}}]}, {'name': 'Profile', 'kind': 'OBJECT', 'fields': []}]}}}
    client = src1__Client({url: [src1__Response({'data': {'__typename': 'Query'}}), src1__Response(introspection)]})
    endpoints, operations, findings = src1_GraphQlAnalyzer(client).analyze([], [url])
    me = next(item for item in operations if item.graphql_field == 'me')
    profile = next(item for item in operations if item.graphql_field == 'profile')
    mutation = next(item for item in operations if item.graphql_field == 'updateProfile')
    assert me.graphql_returns_object is True
    assert profile.graphql_args[0]['required'] is True
    assert mutation.tags == ['graphql', 'mutation']
    assert endpoints[0]['query_field_details'][0]['name'] == 'me'


def test_graphql_introspection_disabled_keeps_endpoint_without_crashing():
    url = 'https://app.example.test/graphql'
    client = src1__Client({url: [src1__Response({'data': {'__typename': 'Query'}}), src1__Response({'errors': [{'message': 'introspection disabled'}]})]})
    endpoints, operations, findings = src1_GraphQlAnalyzer(client).analyze([], [url])
    assert len(endpoints) == 1
    assert endpoints[0]['introspection_enabled'] is False
    assert operations == []


def test_oversized_openapi_document_not_parsed():
    from security_analyzer.core.resource_governor import ResourceLimitExceeded

    class OversizeClient(src3_FakeClient):
        def get(self, url, **kwargs):
            self.calls.append(('GET', url))
            raise ResourceLimitExceeded('Response body exceeded configured max_response_bytes')

    analyzer = src3_OpenApiAnalyzer(OversizeClient(src3_FakeResponse()), check_dns=False)
    specs, ops, findings = analyzer.discover_and_parse([], ['https://example.com/openapi.json'])
    assert specs == ops == findings == []
    assert analyzer.oversize_skipped == 1
    assert analyzer.target_outcomes[0]['status'] == 'oversize'


def test_oversized_js_bundle_not_partially_analyzed():
    from security_analyzer.core.resource_governor import ResourceLimitExceeded

    class OversizeClient(src3_FakeClient):
        def get(self, url, **kwargs):
            self.calls.append(('GET', url))
            raise ResourceLimitExceeded('Response body exceeded configured max_response_bytes')

    analyzer = src3_JsBundleAnalyzer(OversizeClient(src3_FakeResponse()), check_dns=False)
    bundles, routes, findings = analyzer.analyze_bundles(['https://example.com/app.js'])
    assert bundles == routes == findings == []
    assert analyzer.oversize_skipped == 1
    assert analyzer.target_outcomes[0]['status'] == 'oversize_response'


def test_graphql_introspection_is_informational():

    class GqlClient(src3_FakeClient):

        def request(self, method, url, **kwargs):
            query = kwargs['json_body']['query']
            if '__schema' in query:
                return src3_FakeResponse(payload={'data': {'__schema': {'queryType': {'name': 'Query'}, 'mutationType': None, 'types': [{'name': 'Query', 'fields': [{'name': 'health'}]}]}}})
            return src3_FakeResponse(payload={'data': {'__typename': 'Query'}})
    client = GqlClient(None)
    client.scope_engine.evaluate_url = lambda url, check_dns=True: src3_ScopeDecision(True, url, 'unit-test scope')
    info, ops, findings = src3_GraphQlAnalyzer(client).analyze([], ['https://example.com/graphql'])
    assert info[0]['introspection_enabled'] is True
    assert len(ops) == 1
    assert findings[0]['severity'] == 'INFO'


def test_javascript_bundle_analyzer_rejects_unresolved_route_templates() -> None:
    assert src1_JsBundleAnalyzer._has_unresolved_template("https://example.test/api/orders/{order_id}")
    assert not src1_JsBundleAnalyzer._has_unresolved_template("https://example.test/api/orders/123")


def test_source_map_exposure_requires_embedded_source_content(tmp_path):
    _, _, _, _, replayer = src1__replayer(tmp_path)
    finding = src1_FindingRecord(title='Source map exposed', category='exposed_source_map', severity=src1_Severity.MEDIUM, verdict=src1_Verdict.LIKELY, confidence=0.7, asset_id='asset_1', endpoint_id='endpoint_1')
    empty_map = src1__response(200, b'{"version":3,"sources":["app.js"],"sourcesContent":[null]}')
    replayer._client_for_identity = lambda _identity: src1_SimpleNamespace(get=lambda *args, **kwargs: empty_map)
    outcome = replayer._replay_http_exposure(finding, 'https://example.com/app.js.map', stage_id='evidence_verification')
    assert outcome.verdict == src1_Verdict.FALSE_POSITIVE
    exposed_map = src1__response(200, b'{"version":3,"sources":["app.js"],"sourcesContent":["const x = 1;"]}')
    replayer._client_for_identity = lambda _identity: src1_SimpleNamespace(get=lambda *args, **kwargs: exposed_map)
    outcome = replayer._replay_http_exposure(finding, 'https://example.com/app.js.map', stage_id='evidence_verification')
    assert outcome.verdict == src1_Verdict.CONFIRMED
