"""Security Analyzer step 8: browser runtime, egress and the ZAP crawler.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_17_browser_runtime_and_egress.py
- tests/test_stage8_zap_crawler.py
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
# Source section 1/2: test_browser_capture_unreachable_origins.py
# ==========================================================================
import socket  # noqa: E402
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.browser import application_crawler as crawler  # noqa: E402
from security_analyzer.browser import is_playwright_installed, run_browser_capture  # noqa: E402
from security_analyzer.browser.application_crawler import (  # noqa: E402
    UNREACHABLE_ORIGIN_CATEGORIES,
    classify_navigation_failure,
)
from security_analyzer.core.coverage_tracker import CoverageTracker  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_17_browser_runtime_and_egress.py
# ============================================================================
class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401
        return

    def do_GET(self):  # noqa: N802
        body = b"<html><title>ok</title><body><a href='/two'>two</a></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _dead_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run(tmp_path, *, browser_cfg=None, dead_ports=1, target_dead=False):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    dead = [_dead_port() for _ in range(dead_ports)]
    ports = [port, *dead]
    try:
        cfg_dir = tmp_path / "config"
        cfg_dir.mkdir()
        (cfg_dir / "settings.yaml").write_text(
            "assessment:\n  mode: inactive\nbrowser:\n  proxy:\n    enabled: false\n"
        )
        (cfg_dir / "scope.yaml").write_text(
            "allowed_domains: ['127.0.0.1']\ninclude_subdomains: false\n"
            "allowed_schemes: ['http', 'https']\nallowed_ports: " + str(ports) + "\n"
            "allow_private_ips: true\nexcluded_paths: []\n"
        )
        base = f"https://127.0.0.1:{dead[0]}" if target_dead else f"http://127.0.0.1:{port}"
        ws = WorkspaceManager(project_root=tmp_path)
        ws.init_scan(base)
        engine = ScopeEngine(ScopePolicy(
            allowed_domains=["127.0.0.1"], allowed_ports=ports, allow_private_ips=True,
            allowed_schemes=["http", "https"]))
        hosts = [] if target_dead else [
            {"hostname": "127.0.0.1", "url": f"https://127.0.0.1:{p}/"} for p in dead]
        stage = next(s for s in STAGE_DEFINITIONS if s.stage_id == "browser_capture")
        ctx = ExecutionContext(
            target=base, workspace=ws, scope_engine=engine, coverage=CoverageTracker(ws),
            config={"assessment": {"mode": "inactive"},
                    "scope": {"check_dns": False},
                    "browser": {"headless": True, "max_pages": 10, "max_depth": 1,
                                "settle_wait_ms": 200, "navigation_timeout_ms": 5000,
                                "capture_screenshots": False, "record_har": False,
                                "katana_enabled": False, **(browser_cfg or {})}},
            upstream_artifacts={"domain_enumeration": {
                "discovery/subdomains.json": {"hosts": hosts}}},
        )
        return run_browser_capture(ctx, stage), ws
    finally:
        server.shutdown()


def _need_playwright():
    if not is_playwright_installed():
        pytest.skip("playwright not installed")


def test_classifier_marks_host_level_failures_as_unreachable():
    for err in ("net::ERR_CONNECTION_CLOSED", "net::ERR_CONNECTION_REFUSED",
                "net::ERR_CONNECTION_RESET", "net::ERR_TUNNEL_CONNECTION_FAILED",
                "net::ERR_CERT_COMMON_NAME_INVALID", "net::ERR_EMPTY_RESPONSE",
                "net::ERR_NAME_NOT_RESOLVED", "net::ERR_CONNECTION_TIMED_OUT",
                "net::ERR_SSL_PROTOCOL_ERROR"):
        cat = classify_navigation_failure(err)["category"]
        assert cat in UNREACHABLE_ORIGIN_CATEGORIES, (err, cat)


def test_unreachable_origin_does_not_downgrade_stage(tmp_path):
    _need_playwright()
    result, ws = _run(tmp_path)
    if result.status == StageStatus.SKIPPED:
        pytest.skip(result.summary)
    assert result.status == StageStatus.SUCCESS, result.summary
    assert "unreachable origin" in result.summary
    crawl = ws.read_json("browser/crawl_routes.json")
    assert crawl["visited_pages"]
    assert len(crawl["unreachable_origins"]) == 1          # kept visible, not hidden
    assert crawl["navigation_errors"]                        # raw errors still recorded
    assert result.metrics["unreachable_origins"] == 1


def test_strict_policy_still_reports_partial(tmp_path):
    _need_playwright()
    result, _ = _run(tmp_path, browser_cfg={"unreachable_origin_policy": "strict"})
    if result.status == StageStatus.SKIPPED:
        pytest.skip(result.summary)
    assert result.status == StageStatus.PARTIAL


def test_everything_unreachable_is_never_success(tmp_path):
    _need_playwright()
    result, _ = _run(tmp_path, target_dead=True)
    assert result.status in {StageStatus.FAILED, StageStatus.SKIPPED, StageStatus.PARTIAL}
    assert result.status != StageStatus.SUCCESS


def test_katana_followup_is_pipeline_approved_but_arjun_is_not():
    import asyncio
    from types import SimpleNamespace

    from security_analyzer.runtime.stage_tool_client import StageToolClient

    from security_analyzer.agent_runtime.contracts import AgentRole

    gw = SimpleNamespace(
        configuration={},
        scope_engine=SimpleNamespace(evaluate_url=lambda *_a, **_k: SimpleNamespace(allowed=True)),
    )
    client = StageToolClient(gw, stage_id="browser_capture", role=AgentRole.RECON)
    ok = asyncio.run(client._pipeline_approval_check({"tool_name": "katana", "target": "https://a.example/"}))
    bad = asyncio.run(client._pipeline_approval_check({"tool_name": "arjun", "target": "https://a.example/"}))
    assert ok is None and bad


@pytest.mark.parametrize(
    "stage",
    ["browser_capture", "http_probing", "directory_discovery", "online_security_checks"],
)
def test_followup_stage_gets_scope_proxy_env(monkeypatch, stage):
    import os
    from types import SimpleNamespace

    import security_analyzer.core.egress as egress
    from security_analyzer import main
    from security_analyzer.browser import application_crawler as ac

    monkeypatch.delenv("SECURITY_ANALYZER_PROXY", raising=False)
    monkeypatch.delenv("SECURITY_ANALYZER_EGRESS_ENFORCED", raising=False)
    monkeypatch.setattr(egress, "externally_managed_proxy", lambda *a, **k: False)
    monkeypatch.setattr(ac, "_browser_settings", lambda ctx: {})
    monkeypatch.setattr(ac, "_start_native_scope_proxy",
                        lambda ctx, cfg, **k: (None, "http://127.0.0.1:59999", None, ""))
    monkeypatch.setattr(ac, "_stop_native_scope_proxy", lambda *a, **k: None)
    import security_analyzer.runtime.targeted_revalidation as tr
    monkeypatch.setattr(tr, "apply_targeted_revalidation", lambda ctx, sd, r: r)
    seen = {}
    def runner(ctx, sd):
        seen["proxy"] = os.environ.get("SECURITY_ANALYZER_PROXY")
        seen["enforced"] = os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED")
        return "r"
    assert main._step5_runner(stage, runner)(SimpleNamespace(), SimpleNamespace()) == "r"
    assert seen["proxy"] == "http://127.0.0.1:59999"
    assert seen["enforced"] == "1"
    assert "SECURITY_ANALYZER_PROXY" not in os.environ
    assert "SECURITY_ANALYZER_EGRESS_ENFORCED" not in os.environ


def test_watcher_treats_recorded_unreachable_origin_as_note_not_warning():
    from riftavyr_audit.stage_watcher import failures_are_known_unreachable
    origins = {"https://console.myonne.com"}
    dead = [{"url": "https://console.myonne.com/", "error": "TimeoutError"}]
    mixed = dead + [{"url": "https://myonne.com/x", "error": "boom"}]
    assert failures_are_known_unreachable(dead, origins)
    assert not failures_are_known_unreachable(mixed, origins)   # a live-host failure still warns
    assert not failures_are_known_unreachable(dead, set())


def test_browser_seed_filter_uses_http_probe_reachability():
    from security_analyzer.browser.application_crawler import (
        _filter_browser_seeds_by_http_probes,
    )

    seeds = [
        "https://www.example.test/",
        "https://console.example.test/",
        "https://login.example.test/",
        "https://missing.example.test/",
    ]
    artifact = {
        "probes": [
            {"url": "https://www.example.test/", "reachable": True, "status_code": 200},
            {"url": "https://console.example.test/", "reachable": False, "error": "ConnectionError"},
            # 302 and 403 are HTTP responses: the origin is reachable.
            {"url": "https://login.example.test/", "reachable": True, "status_code": 302},
            {"url": "https://login.example.test/private", "reachable": True, "status_code": 403},
        ]
    }

    eligible, manifest = _filter_browser_seeds_by_http_probes(seeds, artifact)

    assert eligible == seeds
    assert manifest["excluded_origins"] == []
    assert [item["origin"] for item in manifest["probe_unverified_origins"]] == [
        "https://console.example.test",
        "https://missing.example.test",
    ]


def test_browser_seed_filter_fails_closed_without_http_probe_artifact():
    from security_analyzer.browser.application_crawler import (
        _filter_browser_seeds_by_http_probes,
    )

    eligible, manifest = _filter_browser_seeds_by_http_probes(
        ["https://www.example.test/"], None
    )

    assert eligible == []
    assert manifest["input_available"] is False


# ==========================================================================
# Source section 2/2: test_browser_egress_dual_runtime.py
# ==========================================================================
from pathlib import Path  # noqa: E402

from security_analyzer.browser.application_crawler import (  # noqa: E402
    _start_native_scope_proxy,
    _stop_native_scope_proxy,
)


class FakeProcess:
    def __init__(self):
        self.returncode = None
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


def _context(tmp_path: Path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "scope.yaml").write_text(
        "allowed_domains: [example.test]\n", encoding="utf-8",
    )
    output = tmp_path / "output"
    (output / "scan" / "logs").mkdir(parents=True)
    return SimpleNamespace(
        target="https://example.test/",
        workspace=SimpleNamespace(
            project_root=tmp_path,
            output_root=output,
            resolve_path=lambda relative: output / "scan" / relative,
        )
    )


def test_native_proxy_starts_without_privileged_dns_listener(tmp_path, monkeypatch):
    import security_analyzer.browser.application_crawler as crawler
    from security_analyzer.core import egress as egress_module

    monkeypatch.delenv("SECURITY_ANALYZER_EGRESS_ENFORCED", raising=False)
    process = FakeProcess()
    captured = {}

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return process

    monkeypatch.setattr(crawler.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(crawler, "_port_in_use", lambda *_args, **_kwargs: False)
    checks = iter([False, True])
    monkeypatch.setattr(
        egress_module, "_scope_proxy_healthcheck",
        lambda *_args, **_kwargs: next(checks),
    )
    context = _context(tmp_path)

    started, url, log_handle, error = _start_native_scope_proxy(
        context, {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    )

    assert started is process
    assert url == "http://127.0.0.1:3128"
    assert log_handle is not None
    assert error == ""
    assert "--disable-dns" in captured["command"]
    assert "--target" in captured["command"]
    assert captured["kwargs"]["cwd"] == str(tmp_path)
    _stop_native_scope_proxy(started, log_handle)
    assert process.terminated


def test_docker_runtime_never_starts_host_proxy(tmp_path, monkeypatch):
    import security_analyzer.browser.application_crawler as crawler

    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY_TRANSPORT", "docker")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://egress-proxy:3128")
    monkeypatch.setattr(
        crawler.subprocess, "Popen",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("must not spawn host proxy")
        ),
    )
    result = _start_native_scope_proxy(
        _context(tmp_path), {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    )
    assert result == (None, None, None, "")


def test_native_proxy_reuses_existing_healthy_proxy(tmp_path, monkeypatch):
    import security_analyzer.browser.application_crawler as crawler
    from security_analyzer.core import egress as egress_module

    monkeypatch.delenv("SECURITY_ANALYZER_EGRESS_ENFORCED", raising=False)
    monkeypatch.setattr(
        egress_module, "_scope_proxy_healthcheck", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(
        crawler.subprocess, "Popen",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("healthy proxy must be reused")
        ),
    )
    result = _start_native_scope_proxy(
        _context(tmp_path), {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    )
    assert result == (None, "http://127.0.0.1:3128", None, "")


def test_host_enforced_flag_without_proxy_url_still_starts_native_proxy(tmp_path, monkeypatch):
    """Regression: EGRESS_ENFORCED=1 alone (host run) must not skip browser capture."""
    import security_analyzer.browser.application_crawler as crawler
    from security_analyzer.core import egress as egress_module

    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.delenv("SECURITY_ANALYZER_PROXY", raising=False)
    monkeypatch.delenv("SECURITY_ANALYZER_PROXY_TRANSPORT", raising=False)
    monkeypatch.setattr(crawler, "_port_in_use", lambda *_a, **_k: False)
    process = FakeProcess()
    monkeypatch.setattr(crawler.subprocess, "Popen", lambda *_a, **_k: process)
    checks = iter([False, True])
    monkeypatch.setattr(
        egress_module, "_scope_proxy_healthcheck", lambda *_a, **_k: next(checks)
    )
    started, url, log_handle, error = _start_native_scope_proxy(
        _context(tmp_path), {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    )
    assert started is process and url == "http://127.0.0.1:3128" and error == ""
    _stop_native_scope_proxy(started, log_handle)


def test_host_operator_supplied_loopback_proxy_is_not_respawned(tmp_path, monkeypatch):
    import security_analyzer.browser.application_crawler as crawler

    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:3128")
    monkeypatch.delenv("SECURITY_ANALYZER_PROXY_TRANSPORT", raising=False)
    from security_analyzer.core import egress as egress_module
    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda *_a, **_k: True)
    monkeypatch.setattr(
        crawler.subprocess, "Popen",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not spawn")),
    )
    assert _start_native_scope_proxy(
        _context(tmp_path), {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    ) == (None, None, None, "")


def test_busy_port_falls_back_to_free_loopback_port(tmp_path, monkeypatch):
    import security_analyzer.browser.application_crawler as crawler
    from security_analyzer.core import egress as egress_module

    monkeypatch.delenv("SECURITY_ANALYZER_EGRESS_ENFORCED", raising=False)
    monkeypatch.setattr(crawler, "_port_in_use", lambda *_a, **_k: True)
    monkeypatch.setattr(egress_module, "pick_free_loopback_port", lambda *_a, **_k: 45678)
    process = FakeProcess()
    captured = {}
    monkeypatch.setattr(
        crawler.subprocess, "Popen",
        lambda command, **_k: captured.setdefault("cmd", command) and process,
    )
    checks = iter([False, True])
    monkeypatch.setattr(
        egress_module, "_scope_proxy_healthcheck", lambda *_a, **_k: next(checks)
    )
    started, url, log_handle, error = _start_native_scope_proxy(
        _context(tmp_path), {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    )
    assert url == "http://127.0.0.1:45678" and error == ""
    assert "45678" in captured["cmd"]
    _stop_native_scope_proxy(started, log_handle)


def test_burp_chain_refuses_to_use_random_port_when_configured_upstream_is_busy(tmp_path, monkeypatch):
    import security_analyzer.browser.application_crawler as crawler

    monkeypatch.delenv("SECURITY_ANALYZER_EGRESS_ENFORCED", raising=False)
    monkeypatch.setattr(crawler, "_port_in_use", lambda *_a, **_k: True)
    from security_analyzer.core import egress as egress_module
    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda *_a, **_k: False)
    monkeypatch.setattr(
        crawler.subprocess, "Popen",
        lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("Burp must not be pointed at an unknown random proxy port")
        ),
    )
    started, url, log_handle, error = _start_native_scope_proxy(
        _context(tmp_path),
        {"proxy": {"upstream": "http://127.0.0.1:3128"}},
        require_configured_port=True,
    )
    assert (started, url, log_handle) == (None, None, None)
    assert "occupied by a non-RIFTAVYR service" in error


def test_resolve_egress_host_enforced_without_proxy_uses_verified_native_proxy(monkeypatch):
    from security_analyzer.core import egress as egress_module
    from security_analyzer.core.scope_engine import ScopePolicy

    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.delenv("SECURITY_ANALYZER_PROXY", raising=False)
    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda *_a, **_k: True)
    result = egress_module.resolve_browser_egress(
        {"browser": {"proxy": {"upstream": "http://127.0.0.1:3128"}}},
        ScopePolicy(allowed_domains=["example.test"]),
    )
    assert result.allowed and result.mode == "proxy"

def test_host_external_proxy_is_managed_only_after_riftavyr_healthcheck(monkeypatch):
    from security_analyzer.core import egress as egress_module

    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:3128")
    monkeypatch.delenv("SECURITY_ANALYZER_PROXY_TRANSPORT", raising=False)
    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda *_a, **_k: False)
    assert not egress_module.externally_managed_proxy()

    monkeypatch.setattr(egress_module, "_scope_proxy_healthcheck", lambda *_a, **_k: True)
    assert egress_module.externally_managed_proxy()


def test_browser_manager_uses_burp_as_front_proxy_with_scope_proxy_enforced(monkeypatch):
    import sys
    from types import SimpleNamespace

    from security_analyzer.browser.browser_manager import ScopedBrowserManager
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy

    captured = {}
    class FakeContext:
        def route(self, *_args, **_kwargs): pass
        def add_init_script(self, *_args, **_kwargs): pass
        def close(self): pass

    class FakeBrowser:
        def new_context(self, **_kwargs): return FakeContext()
        def close(self): pass

    class FakeEngine:
        def launch(self, **kwargs):
            captured.update(kwargs)
            return FakeBrowser()

    class FakePlaywrightContext:
        chromium = FakeEngine()
        def __enter__(self): return self
        def __exit__(self, *_args): pass

    fake_sync_api = SimpleNamespace(sync_playwright=lambda: FakePlaywrightContext())
    fake_playwright = SimpleNamespace(sync_api=fake_sync_api)
    monkeypatch.setitem(sys.modules, "playwright", fake_playwright)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "")
    monkeypatch.setattr(
        "security_analyzer.browser.browser_manager.is_trusted_scope_proxy",
        lambda _url: True,
    )

    manager = ScopedBrowserManager(
        ScopeEngine(ScopePolicy(allowed_domains=["example.test"])),
        proxy_server="http://127.0.0.1:8080",
        scope_proxy_server="http://127.0.0.1:3128",
    )
    try:
        manager.__enter__()
        assert captured["proxy"] == {"server": "http://127.0.0.1:8080"}
    finally:
        manager.__exit__(None, None, None)



def test_native_proxy_is_kept_alive_for_browser_targeted_revalidation(monkeypatch):
    import os

    import security_analyzer.browser.application_crawler as crawler
    import security_analyzer.main as main_module
    from security_analyzer.core import egress as egress_module
    from security_analyzer.core.stage_registry import StageResult, StageStatus

    events = []
    fake_process = object()
    fake_log = object()
    proxy_url = "http://127.0.0.1:45678"

    monkeypatch.setattr(egress_module, "externally_managed_proxy", lambda: False)
    monkeypatch.setattr(crawler, "_browser_settings", lambda _ctx: {"proxy": {}})
    monkeypatch.setattr(
        crawler, "_start_native_scope_proxy",
        lambda _ctx, _cfg: (fake_process, proxy_url, fake_log, ""),
    )
    monkeypatch.setattr(
        crawler, "_stop_native_scope_proxy",
        lambda process, log: events.append(("stop", process, log)),
    )

    def runner(_ctx, _stage_def):
        assert os.environ.get("SECURITY_ANALYZER_PROXY") == proxy_url
        events.append(("runner",))
        return StageResult("browser_capture", StageStatus.SUCCESS, "captured")

    def apply(_ctx, _stage_def, result):
        assert os.environ.get("SECURITY_ANALYZER_PROXY") == proxy_url
        events.append(("revalidation",))
        return result

    monkeypatch.setattr(
        "security_analyzer.runtime.targeted_revalidation.apply_targeted_revalidation",
        apply,
    )
    had_proxy = "SECURITY_ANALYZER_PROXY" in os.environ
    previous_proxy = os.environ.get("SECURITY_ANALYZER_PROXY")
    wrapped = main_module._step5_runner("browser_capture", runner)
    result = wrapped(object(), object())

    assert result.status == StageStatus.SUCCESS
    assert [event[0] for event in events] == ["runner", "revalidation", "stop"]
    assert events[-1] == ("stop", fake_process, fake_log)
    if had_proxy:
        assert os.environ.get("SECURITY_ANALYZER_PROXY") == previous_proxy
    else:
        assert "SECURITY_ANALYZER_PROXY" not in os.environ



def test_native_proxy_reuses_verified_stage_proxy_env_without_enforcement_flag(tmp_path, monkeypatch):
    import security_analyzer.browser.application_crawler as crawler
    from security_analyzer.core import egress as egress_module

    monkeypatch.delenv("SECURITY_ANALYZER_EGRESS_ENFORCED", raising=False)
    monkeypatch.delenv("SECURITY_ANALYZER_PROXY_TRANSPORT", raising=False)
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:45678")
    monkeypatch.setattr(
        egress_module, "_scope_proxy_healthcheck", lambda *_a, **_k: True
    )
    monkeypatch.setattr(
        crawler.subprocess, "Popen",
        lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("stage proxy should be reused, not spawned twice")
        ),
    )

    result = _start_native_scope_proxy(
        _context(tmp_path), {"proxy": {"upstream": "http://127.0.0.1:3128"}}
    )
    assert result == (None, "http://127.0.0.1:45678", None, "")



def test_katana_uses_the_same_scope_aware_proxy_as_playwright(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import security_analyzer.browser.application_crawler as crawler

    captured = {}
    class Governor:
        def run_process(self, command, **kwargs):
            captured["command"] = command
            captured["kwargs"] = kwargs
            return SimpleNamespace(
                timed_out=False, output_truncated=False, returncode=0,
                stdout="", stderr="",
            )

    class Scope:
        def evaluate_url(self, url, check_dns=True):
            return SimpleNamespace(allowed=True, normalized_url=url, reason="")

    monkeypatch.setattr(crawler, "scanner_binary", lambda _name: "/usr/bin/katana")
    ctx = SimpleNamespace(
        resource_governor=Governor(),
        scope_engine=Scope(),
        workspace=SimpleNamespace(project_root=tmp_path),
    )
    status, records, message = crawler._run_katana(
        ctx, "browser_capture", ["https://app.example.test/"], {},
        max_depth=2, max_pages=20, check_dns=True,
        proxy_url="http://127.0.0.1:45678",
    )

    assert status == "success"
    assert records == []
    assert message == ""
    command = captured["command"]
    assert command[command.index("-proxy") + 1] == "http://127.0.0.1:45678"


def test_playwright_navigation_timeout_is_classified_for_partial_recovery():
    failure = classify_navigation_failure(
        "TimeoutError: Page.goto: Timeout 15000ms exceeded. "
        "Call log: navigating to https://console.example.test/"
    )
    assert failure["category"] == "CONNECTIVITY_OR_NAVIGATION_TIMEOUT"


def test_playwright_timeout_classification_does_not_swallow_tls_failures():
    failure = classify_navigation_failure(
        "Error: net::ERR_CERT_AUTHORITY_INVALID at https://console.example.test/"
    )
    assert failure["category"] == "TLS_CA_FAILURE"


def test_network_changed_navigation_failure_is_classified_for_retry():
    failure = classify_navigation_failure(
        "Error: net::ERR_NETWORK_CHANGED at https://app.example.test/page"
    )
    assert failure["category"] == "NETWORK_CHANGED"
    assert "fresh page" in failure["action"]


def test_browser_probe_failures_do_not_exclude_scope_validated_seeds():
    from security_analyzer.browser.application_crawler import (
        _filter_browser_seeds_by_http_probes,
    )

    seeds = ["https://app.example.test/", "https://console.example.test/"]
    artifact = {
        "probes": [
            {"url": seeds[0], "reachable": True, "status_code": 200},
            {"url": seeds[1], "reachable": False, "error": "ReadTimeout"},
        ]
    }
    candidates, manifest = _filter_browser_seeds_by_http_probes(seeds, artifact)
    assert candidates == seeds
    assert manifest["excluded_origins"] == []
    assert manifest["probe_unverified_origins"][0]["origin"] == "https://console.example.test"


def test_browser_session_navigation_retries_network_change_and_rebinds_capture():
    from types import SimpleNamespace

    from security_analyzer.browser.session_manager import BrowserSessionManager

    class FakePage:
        def __init__(self, fail=False):
            self.fail = fail
            self.closed = False
            self.goto_calls = 0
            self.url = "https://app.example.test/page"

        def goto(self, _url, **_kwargs):
            self.goto_calls += 1
            if self.fail:
                self.fail = False
                raise RuntimeError("net::ERR_NETWORK_CHANGED")
            return SimpleNamespace(status=200)

        def close(self):
            self.closed = True

        def title(self):
            return "Application"

    class Capture:
        def __init__(self):
            self.attached = []

        def attach(self, page):
            self.attached.append(page)

    first = FakePage(fail=True)
    second = FakePage()
    manager = object.__new__(BrowserSessionManager)
    manager.config = {
        "navigation_timeout_ms": 45000,
        "navigation_retries": 1,
        "navigation_retry_backoff_ms": 0,
    }
    manager.safe_mode = True
    manager.scope_engine = SimpleNamespace(
        evaluate_url=lambda url, check_dns=True: SimpleNamespace(
            allowed=True, normalized_url=url, reason=""
        )
    )
    manager.page = first
    manager.manager = SimpleNamespace(new_page=lambda timeout_ms: second)
    manager.network = Capture()
    manager.console = Capture()

    result = manager._navigate("https://app.example.test/page")

    assert result["status"] == "ok"
    assert first.closed is True
    assert second.goto_calls == 1
    assert manager.network.attached == [second]
    assert manager.console.attached == [second]


# ============================================================================
# Merged from legacy tests/test_stage8_zap_crawler.py
# ============================================================================
class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class _FakeSession:
    def __init__(self, *, client_spider_supported=True):
        self.trust_env = True
        self.closed = False
        self.client_spider_supported = client_spider_supported
        self.calls = []

    def get(self, url, params=None, timeout=None):
        params = params or {}
        self.calls.append((url, dict(params), timeout))
        if "/clientSpider/action/scan/" in url and not self.client_spider_supported:
            return _FakeResponse({"code": "no_implementor", "message": "clientSpider unavailable"})
        if "/context/action/newContext/" in url:
            return _FakeResponse({"contextId": "1"})
        if "/spider/action/scan/" in url:
            return _FakeResponse({"scan": "1"})
        if "/spider/view/status/" in url:
            return _FakeResponse({"status": "100"})
        if "/clientSpider/action/scan/" in url:
            return _FakeResponse({"scanId": "2"})
        if "/clientSpider/view/status/" in url:
            return _FakeResponse({"status": "100"})
        if "/ajaxSpider/action/scan/" in url:
            return _FakeResponse({"scan": "started"})
        if "/ajaxSpider/view/status/" in url:
            return _FakeResponse({"status": "stopped"})
        if "/core/view/urls/" in url:
            return _FakeResponse({"urls": [
                "https://example.test/",
                "https://example.test/api/v1/items",
                "https://outside.invalid/should-not-enter-inventory",
            ]})
        return _FakeResponse({"result": "OK"})

    def close(self):
        self.closed = True


class _FakeProcess:
    def __init__(self, *args, **kwargs):
        self.returncode = None
        self.terminated = False
        self.command = args[0]

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


class _FakeCoverage:
    def __init__(self):
        self.tested = []
        self.rejected = []
        self.skipped = []

    def record_target_tested(self, stage_id, url):
        self.tested.append((stage_id, url))

    def record_out_of_scope(self, stage_id, url, reason):
        self.rejected.append((stage_id, url, reason))

    def record_skipped_check(self, stage_id, check_name, reason):
        self.skipped.append((stage_id, check_name, reason))


@pytest.fixture
def zap_runtime(monkeypatch, tmp_path):
    import requests

    from security_analyzer.core import egress
    from security_analyzer.runtime import binary_resolver

    fake_session = _FakeSession()
    fake_processes = []

    monkeypatch.setattr(binary_resolver, "resolve_binary", lambda name: ("/usr/bin/zap.sh", ""))
    monkeypatch.setattr(egress, "pick_free_loopback_port", lambda: 59123)
    monkeypatch.setattr(requests, "Session", lambda: fake_session)

    def fake_popen(command, **kwargs):
        process = _FakeProcess(command, **kwargs)
        fake_processes.append(process)
        return process

    monkeypatch.setattr(crawler.subprocess, "Popen", fake_popen)
    coverage = _FakeCoverage()
    context = SimpleNamespace(
        workspace=SimpleNamespace(project_root=tmp_path),
        scope_engine=SimpleNamespace(
            evaluate_url=lambda url, **kwargs: SimpleNamespace(
                allowed=url.startswith("https://example.test/"),
                normalized_url=url,
                reason="out_of_scope",
            )
        ),
        coverage=coverage,
    )
    return context, fake_session, fake_processes, coverage


def test_zap_spider_and_client_spider_are_proxy_pinned_and_scope_filtered(zap_runtime):
    context, session, processes, coverage = zap_runtime

    status, records, message, metadata = crawler._run_zap_crawlers(
        context,
        "browser_capture",
        ["https://example.test/"],
        {"lab_mode": False, "zap_client_spider_enabled": True},
        max_depth=4,
        max_children=80,
        timeout_sec=20,
        proxy_url="http://127.0.0.1:3128",
        proxy_mode="riftavyr_scope_proxy",
        check_dns=False,
    )

    assert status == "success", message
    assert [item["url"] for item in records] == [
        "https://example.test/",
        "https://example.test/api/v1/items",
    ]
    assert metadata["spider"] == "success"
    assert metadata["client_spider"] == "success"
    assert metadata["urls_rejected"] == 1
    assert metadata["proxy_mode"] == "riftavyr_scope_proxy"
    assert any("connection.proxyChain.host=127.0.0.1" in arg for arg in processes[0].command)
    assert any("connection.proxyChain.port=3128" in arg for arg in processes[0].command)
    assert len(coverage.skipped) == 1
    assert processes[0].terminated
    assert session.closed


def test_zap_ajax_spider_is_fallback_when_client_spider_addon_is_missing(zap_runtime):
    context, session, processes, coverage = zap_runtime
    session.client_spider_supported = False

    status, records, message, metadata = crawler._run_zap_crawlers(
        context,
        "browser_capture",
        ["https://example.test/"],
        {"lab_mode": False, "zap_client_spider_enabled": True, "zap_ajax_spider_fallback": True},
        max_depth=3,
        max_children=50,
        timeout_sec=20,
        proxy_url="http://127.0.0.1:3128",
        proxy_mode="riftavyr_scope_proxy",
        check_dns=False,
    )

    assert status == "success", message
    assert metadata["client_spider"] == "unavailable"
    assert metadata["ajax_spider"] == "success"
    assert records
    assert any("/ajaxSpider/action/scan/" in call[0] for call in session.calls)
    assert processes[0].terminated


def test_zap_refuses_untrusted_proxy_before_starting_process(zap_runtime):
    context, session, processes, coverage = zap_runtime

    status, records, message, metadata = crawler._run_zap_crawlers(
        context,
        "browser_capture",
        ["https://example.test/"],
        {"lab_mode": False},
        max_depth=3,
        max_children=50,
        timeout_sec=20,
        proxy_url="http://attacker.example:8080",
        proxy_mode="riftavyr_scope_proxy",
        check_dns=False,
    )

    assert status == "failed"
    assert metadata["status"] == "blocked_invalid_proxy"
    assert not processes
    assert not session.calls


def test_zap_uses_burp_as_its_upstream_when_burp_capture_is_active(zap_runtime):
    context, session, processes, coverage = zap_runtime

    status, records, message, metadata = crawler._run_zap_crawlers(
        context,
        "browser_capture",
        ["https://example.test/"],
        {"lab_mode": False, "zap_client_spider_enabled": True},
        max_depth=3,
        max_children=50,
        timeout_sec=20,
        proxy_url="http://127.0.0.1:8080",
        proxy_mode="burp",
        check_dns=False,
    )

    assert status == "success", message
    assert metadata["proxy_mode"] == "burp"
    assert any("connection.proxyChain.port=8080" in arg for arg in processes[0].command)
    assert processes[0].terminated


def test_zap_private_lab_mode_can_run_without_an_external_proxy(zap_runtime):
    context, session, processes, coverage = zap_runtime

    status, records, message, metadata = crawler._run_zap_crawlers(
        context,
        "browser_capture",
        ["https://example.test/"],
        {"lab_mode": True, "zap_client_spider_enabled": True},
        max_depth=3,
        max_children=50,
        timeout_sec=20,
        proxy_url=None,
        proxy_mode="private_lab_direct",
        check_dns=False,
    )

    assert status == "success", message
    assert metadata["proxy_mode"] == "private_lab_direct"
    assert not any("connection.proxyChain" in arg for arg in processes[0].command)
    assert processes[0].terminated


def test_anonymous_context_is_available_without_auth_manager():
    contexts = crawler._browser_identity_contexts(SimpleNamespace(auth_manager=None))
    assert contexts == [("anonymous", None, None)]


def test_katana_runs_when_playwright_is_unavailable(tmp_path, monkeypatch):
    from security_analyzer.core.coverage_tracker import CoverageTracker
    from security_analyzer.core.egress import BrowserEgress
    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageStatus
    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    scope = ScopeEngine(ScopePolicy(allowed_domains=["example.test"]))
    context = ExecutionContext(
        target="https://example.test/",
        workspace=workspace,
        scope_engine=scope,
        coverage=CoverageTracker(workspace),
        config={
            "assessment": {"mode": "inactive"},
            "scope": {"check_dns": False},
            "browser": {
                "katana_enabled": True,
                "zap_crawl_enabled": False,
                "capture_screenshots": False,
                "record_har": False,
            },
        },
        upstream_artifacts={
            "domain_enumeration": {
                "discovery/subdomains.json": {
                    "hosts": [{"hostname": "example.test", "url": "https://example.test/"}]
                }
            },
            "http_probing": {
                "discovery/http_probes.json": {
                    "probes": [{"url": "https://example.test/", "reachable": True, "status_code": 200}]
                }
            },
        },
    )
    monkeypatch.setattr(crawler, "is_playwright_installed", lambda: False)
    monkeypatch.setattr(
        crawler,
        "_run_katana",
        lambda *args, **kwargs: (
            "success",
            [{"request": {"endpoint": "https://example.test/from-katana", "method": "GET"}}],
            "",
        ),
    )
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "browser_capture")

    result = crawler._run_browser_capture_impl(
        context,
        stage,
        egress_override=BrowserEgress("proxy", "http://127.0.0.1:3128"),
    )

    assert result.status == StageStatus.PARTIAL
    crawl = workspace.read_json("browser/crawl_routes.json")
    assert crawl["katana"]["status"] == "success"
    assert any(item["url"].endswith("/from-katana") for item in crawl["endpoints"])
    out_of_scope = workspace.read_json("browser/out_of_scope_observed.json")
    assert out_of_scope == {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": "browser_capture",
        "count": 0,
        "hosts": [],
        "items": [],
    }
    assert "browser/out_of_scope_observed.json" in result.artifacts


def test_stage8_zap_crawl_is_delegated_when_stage17_baseline_is_enabled():
    from security_analyzer.browser.application_crawler import _zap_crawl_policy

    enabled, status = _zap_crawl_policy(
        {"zap_crawl_enabled": True},
        {"zap_assessment": {"enabled": True, "baseline_enabled": True}},
    )
    assert enabled is False
    assert status == "delegated_to_zap_assessment"


def test_stage8_zap_crawl_remains_available_when_stage17_baseline_is_disabled():
    from security_analyzer.browser.application_crawler import _zap_crawl_policy

    enabled, status = _zap_crawl_policy(
        {"zap_crawl_enabled": True},
        {"zap_assessment": {"enabled": False, "baseline_enabled": True}},
    )
    assert enabled is True
    assert status == "not_needed"


def test_stage8_zap_crawl_is_delegated_to_authorized_full_assessment():
    from security_analyzer.browser.application_crawler import _zap_crawl_policy

    enabled, status = _zap_crawl_policy(
        {"zap_crawl_enabled": True},
        {"zap_assessment": {
            "enabled": True, "baseline_enabled": False,
            "active_scan_enabled": True, "active_scan_authorized": True,
        }},
    )
    assert enabled is False
    assert status == "delegated_to_zap_assessment"
