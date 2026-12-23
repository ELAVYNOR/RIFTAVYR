"""Security Analyzer step 15: gateway unification, tool knowledge and sandbox governance.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_29_gateway_unification_result_merge.py
- tests/test_30_tool_knowledge_and_binary_lookup.py
- tests/test_32_sandbox_governance_quality_gate.py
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
# Source section 1/3: test_step2_gateway_unification.py
# ==========================================================================
import inspect  # noqa: E402
import json  # noqa: E402

# ==========================================================================
# Source section 1/1: test_step3_tool_knowledge__no_direct_binary_lookup.py
# ==========================================================================
# ============================================================================
# merged from test_step3_tool_knowledge.py
# ============================================================================
import json as json__30_tool_knowledge_and_bina  # noqa: E402
from types import SimpleNamespace  # noqa: E402

# ==========================================================================
# Source section 1/1: test_step7_quality_gate__sandbox_governance.py
# ==========================================================================
# ============================================================================
# merged from test_step7_quality_gate.py
# ============================================================================
import pytest as pytest__32_sandbox_governance_qual  # noqa: E402
from security_analyzer.runtime.stage_tool_client import StageToolClient, StageToolResult  # noqa: E402
from security_analyzer.runtime.tool_executor import ScannerToolExecutor  # noqa: E402
from security_analyzer.runtime.tool_gateway import ScannerToolGateway  # noqa: E402
from security_analyzer.runtime.tool_knowledge import (  # noqa: E402
    SCHEMA_VERSION,
    ToolKnowledge,
    ensure_tool_knowledge,
    parse_help,
)
from security_analyzer.runtime.tool_monitor import ScannerToolMonitor  # noqa: E402
from security_analyzer.runtime.tool_policy import ScannerToolDenied  # noqa: E402
from security_analyzer.runtime.tool_registry import ScannerToolRegistry  # noqa: E402
from security_analyzer.runtime.tool_schemas import ScannerToolSpec, default_tool_specs  # noqa: E402

from riftavyr_audit.project_verifier import ProjectVerifier  # noqa: E402
from security_analyzer.agent_runtime.contracts import AgentRole, ToolRisk  # noqa: E402
from security_analyzer.discovery import domain_enumeration as de  # noqa: E402
from security_analyzer.intelligence.skill_loader import SkillLoader  # noqa: E402
from security_analyzer.reporting.run_history import RunHistory  # noqa: E402
from security_analyzer.reporting.sarif_renderer import SarifRenderer  # noqa: E402
from security_analyzer.reporting.usage_tracker import UsageTracker  # noqa: E402
from security_analyzer.tools.base import ToolBudgetExceeded  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_29_gateway_unification_result_merge.py
# ============================================================================
NEW_TOOLS = ("assetfinder", "amass", "bbot", "findomain", "gau", "waybackurls", "feroxbuster")


# ---------------------------------------------------------------- registry ------------
def test_missing_tools_are_now_registered():
    names = {spec.name for spec in default_tool_specs()}
    assert set(NEW_TOOLS) <= names
    assert len(names) == len(default_tool_specs())


@pytest.mark.parametrize("tool", NEW_TOOLS)
def test_builders_return_argument_arrays_only(tool):
    spec = next(s for s in default_tool_specs() if s.name == tool)
    options = {"wordlist": "/tmp/wl.txt"} if tool == "feroxbuster" else {}
    argv = spec.command_builder("/usr/bin/" + tool, "https://example.test/", options, None,
                                {"wordlist_path": "/tmp/wl.txt"})
    assert isinstance(argv, list) and all(isinstance(a, str) for a in argv)
    assert argv[0] == "/usr/bin/" + tool
    assert any("example.test" in a for a in argv)
    assert not any(";" in a or "|" in a or "$(" in a for a in argv)


def test_passive_sources_are_marked_and_low_risk():
    for tool in ("subfinder", "assetfinder", "amass", "bbot", "findomain", "gau", "waybackurls"):
        spec = next(s for s in default_tool_specs() if s.name == tool)
        assert spec.passive_source is True and spec.risk == ToolRisk.READ_ONLY
        assert spec.requires_proxy is False
    ferox = next(s for s in default_tool_specs() if s.name == "feroxbuster")
    assert ferox.passive_source is False and ferox.requires_proxy is True


# ---------------------------------------------------------------- parsing -------------
def test_enumerator_output_parser_handles_plain_json_and_bbot():
    text = "\n".join([
        "a.example.test", "B.Example.Test.", "c.example.test (FQDN) --> a_record --> 1.2.3.4",
        json.dumps({"host": "d.example.test", "source": ["x"]}),
        json.dumps({"type": "DNS_NAME", "data": "e.example.test"}),
        json.dumps({"type": "IP_ADDRESS", "data": "1.2.3.4"}),
        "",
    ])
    assert de._hosts_from_enumerator_output(text) == [
        "a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test",
    ]


def test_enumerator_output_parser_is_tool_aware():
    assert de._hosts_from_enumerator_output(
        "theharvester",
        '{"host":"mail.example.test"}\n{"hosts":["api.example.test","user@example.test"]}',
    ) == ["api.example.test", "mail.example.test"]
    assert de._hosts_from_enumerator_output(
        "bbot",
        '{"type":"DNS_NAME","data":{"host":"app.example.test"}}',
    ) == ["app.example.test"]


# ---------------------------------------------------------------- runner semantics ----
class FakeClient:
    def __init__(self, result):
        self.result, self.calls = result, []

    def run(self, tool, target, options=None):
        self.calls.append((tool, target, options))
        return self.result


def test_runner_without_client_fails_instead_of_returning_zero_hosts():
    ok, hosts, reason = de._run_assetfinder("example.test", 30)
    assert (ok, hosts) == (False, []) and "gateway" in reason


def test_runner_success_partial_and_failure():
    good = FakeClient(StageToolResult(True, "a.example.test\nb.example.test\n"))
    assert de._run_assetfinder("example.test", 30, client=good) == (True, ["a.example.test", "b.example.test"], "")
    assert good.calls[0][1] == "https://example.test/"
    assert good.calls[0][2]["execution_timeout_sec"] == 30

    partial = FakeClient(StageToolResult(False, "a.example.test\n", "x exited with status 1", "partial", exit_code=1))
    ok, hosts, reason = de._run_assetfinder("example.test", 30, client=partial)
    assert ok and hosts == ["a.example.test"] and reason.startswith("partial results kept")

    failed = FakeClient(StageToolResult(False, "", "x binary not installed", "not_installed"))
    assert de._run_assetfinder("example.test", 30, client=failed) == (False, [], "x binary not installed")


def test_bbot_with_no_events_is_a_failure_not_zero_results():
    client = FakeClient(StageToolResult(True, ""))
    ok, hosts, reason = de._run_bbot("example.test", 30, client=client)
    assert not ok and hosts == [] and "no parseable" in reason


# ---------------------------------------------------------------- StageToolClient -----
class RaisingGateway:
    workspace = None

    def __init__(self, exc):
        self.exc = exc

    async def execute(self, **kwargs):
        raise self.exc


@pytest.mark.parametrize("exc,category", [
    (FileNotFoundError("missing"), "not_installed"),
    (ToolBudgetExceeded("Per-tool call budget exhausted"), "budget"),
    (ScannerToolDenied("out of scope"), "denied"),
    (ValueError("bad option"), "invalid"),
    (TimeoutError("slow"), "timeout"),
    (RuntimeError("boom"), "failed"),
])
def test_client_maps_gateway_errors_to_explicit_failures(exc, category):
    client = StageToolClient(RaisingGateway(exc), stage_id="domain_enumeration")
    result = client.run("assetfinder", "https://example.test/")
    assert result.ok is False and result.category == category and result.reason


# ---------------------------------------------------------------- real gateway --------
class RecordingScope:
    def __init__(self):
        self.dns_checks = []

    def enforce_url(self, url, check_dns=True):
        self.dns_checks.append(check_dns)
        return url


class Workspace:
    def __init__(self, root: Path):
        self.project_root, self.scan_id = root, "unit_scan"
        self.scan_dir = root / "output" / self.scan_id
        self.scan_dir.mkdir(parents=True)

    def resolve_path(self, relative):
        return (self.scan_dir / relative).resolve()

    def _path(self, relative):
        path = self.scan_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def write_text_atomic(self, relative, value):
        path = self._path(relative)
        path.write_text(value)
        return path

    def write_json_atomic(self, relative, value):
        path = self._path(relative)
        path.write_text(json.dumps(value))
        return path

    def append_jsonl(self, relative, value):
        with self._path(relative).open("a") as handle:
            handle.write(json.dumps(value) + "\n")

    def read_json(self, relative):
        return json.loads((self.scan_dir / relative).read_text())


def _gateway(tmp_path, spec, scope):
    config = {
        "enabled": True, "max_concurrency": 2, "max_output_bytes": 4 * 1024 * 1024,
        "max_timeout_sec": 30, "default_timeout_sec": 10, "max_rate": 5, "max_threads": 3,
        "max_calls_per_scan": 10, "max_calls_per_agent": 10, "max_calls_per_tool": 10,
        "require_egress_proxy": True, "allow_direct_network_tools": False,
        "allow_fallbacks": False, "wordlist_path": "", "templates_dir": "",
    }
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "permissions.yaml").write_text(
        "schema_version: 1\ndefault_max_risk: controlled_test\ndeny_destructive: true\n"
        f"tools:\n  {spec.name}:\n    risk: read_only\n"
        "agents:\n  recon-agent:\n    max_risk: controlled_test\n    allowed_capabilities:\n      - scanner_execution\n")
    workspace = Workspace(tmp_path)
    gateway = ScannerToolGateway(project_root=tmp_path, workspace=workspace, scope_engine=scope,
                                 scan_id=workspace.scan_id, configuration=config)
    gateway.proxy_url = "http://127.0.0.1:9999"          # a scope proxy IS configured
    gateway.registry = ScannerToolRegistry((spec,))
    return gateway


def test_passive_tool_runs_without_proxy_without_root_dns_check_and_returns_full_stdout(tmp_path):
    seen = {}

    def builder(binary, target, options, proxy, config):
        seen["proxy"] = proxy
        return [sys.executable, "-c", "print('\\n'.join(f'h{i}.example.test' for i in range(2500)))"]

    spec = ScannerToolSpec("passive_test", ("python3",), "test", "domain_enumeration",
                           ToolRisk.READ_ONLY, (AgentRole.RECON,), 10, 1, frozenset(), builder,
                           ("--version",), False, False, (), True)
    scope = RecordingScope()
    client = StageToolClient(_gateway(tmp_path, spec, scope), stage_id="domain_enumeration")
    result = client.run("passive_test", "https://example.test/")
    assert result.ok and seen["proxy"] is None
    assert scope.dns_checks == [False]
    assert len(result.stdout.splitlines()) == 2500        # >16 KB: read from the artifact, not truncated


def test_second_identical_request_is_a_cache_hit(tmp_path):
    spec = ScannerToolSpec("passive_test", ("python3",), "test", "domain_enumeration",
                           ToolRisk.READ_ONLY, (AgentRole.RECON,), 10, 1, frozenset(),
                           lambda *a: [sys.executable, "-c", "print('a.example.test')"],
                           ("--version",), False, False, (), True)
    client = StageToolClient(_gateway(tmp_path, spec, RecordingScope()), stage_id="domain_enumeration")
    first = client.run("passive_test", "https://example.test/")
    second = client.run("passive_test", "https://example.test/")
    assert first.ok and not first.cache_hit and second.ok and second.cache_hit


def test_nonzero_exit_keeps_partial_output(tmp_path):
    spec = ScannerToolSpec("passive_test", ("python3",), "test", "domain_enumeration",
                           ToolRisk.READ_ONLY, (AgentRole.RECON,), 10, 1, frozenset(),
                           lambda *a: [sys.executable, "-c", "print('a.example.test'); raise SystemExit(3)"],
                           ("--version",), False, False, (), True)
    client = StageToolClient(_gateway(tmp_path, spec, RecordingScope()), stage_id="domain_enumeration")
    result = client.run("passive_test", "https://example.test/")
    assert not result.ok and result.category == "partial" and "a.example.test" in result.stdout
    assert result.exit_code == 3


# ---------------------------------------------------------------- executor config dirs
@pytest.mark.asyncio
async def test_executor_copies_named_config_dir_into_disposable_home(tmp_path, monkeypatch):
    cfg = tmp_path / "xdg"
    (cfg / "subfinder").mkdir(parents=True)
    (cfg / "subfinder" / "provider-config.yaml").write_text("key: abc")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
    executor = ScannerToolExecutor(monitor=ScannerToolMonitor(max_concurrency=1))
    code = "import os;print(open(os.path.join(os.environ['HOME'],'.config/subfinder/provider-config.yaml')).read())"
    result = await executor.run(invocation_id="t1", tool_name="x", argv=[sys.executable, "-c", code],
                                cwd=tmp_path, timeout_sec=5, concurrency=1, proxy_url=None,
                                config_dirs=("subfinder",))
    assert "key: abc" in result.stdout
    assert (cfg / "subfinder" / "provider-config.yaml").read_text() == "key: abc"


@pytest.mark.asyncio
async def test_executor_ignores_unsafe_config_dir_names(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    executor = ScannerToolExecutor(monitor=ScannerToolMonitor(max_concurrency=1))
    result = await executor.run(invocation_id="t2", tool_name="x",
                                argv=[sys.executable, "-c", "print('ok')"], cwd=tmp_path,
                                timeout_sec=5, concurrency=1, proxy_url=None,
                                config_dirs=("../etc", "a/b"))
    assert result.returncode == 0


# ---------------------------------------------------------------- no-bypass guard -----
MIGRATED_STAGE_MODULES = ("discovery/domain_enumeration.py",)


@pytest.mark.parametrize("relative", MIGRATED_STAGE_MODULES)
def test_migrated_stage_modules_never_start_processes_themselves(relative):
    import security_analyzer
    source = (Path(inspect.getfile(security_analyzer)).parent / relative).read_text()
    for forbidden in ("subprocess", "shutil.which", "run_process(", "os.system", "Popen"):
        assert forbidden not in source, f"{relative} still contains {forbidden}"


# ---------------------------------------------------------------- real permissions file
def _needs_approval(tool):
    from security_analyzer.governance.action_policy import ActionPolicy
    from security_analyzer.tools.permissions import ToolPermissionPolicy
    root = Path(__file__).resolve().parents[1]
    policy = ToolPermissionPolicy(ActionPolicy.from_file(root / "config" / "permissions.yaml"))
    registry = ScannerToolRegistry()
    spec, definition = registry.get(tool), registry.definition(tool)
    return policy.authorize(
        definition, agent_id="recon-agent", role=AgentRole.RECON,
        task_capabilities=("scanner_execution",), requested_risk=spec.risk,
        initiated_by="human", production_target=True)


@pytest.mark.parametrize("tool", ("assetfinder", "amass", "bbot", "findomain", "gau", "waybackurls"))
def test_passive_tools_need_no_interactive_approval(tool):
    assert _needs_approval(tool) is False


def test_feroxbuster_follows_the_same_approval_rule_as_ffuf():
    assert _needs_approval("feroxbuster") == _needs_approval("ffuf")


# ==========================================================================
# Source section 2/3: test_step2_result_merge__step6_result_merge.py
# ==========================================================================
# ============================================================================
# merged from test_step2_result_merge.py
# ============================================================================

import pytest  # noqa: E402

from security_analyzer.runtime.result_merge import (  # noqa: E402
    PARSERS,
    CumulativeStore,
    make_item,
    parse_arjun,
    parse_naabu,
    parse_nmap,
    parse_sqlmap,
    parse_testssl,
    parse_tool_output,
    parse_whatweb,
)


def test_every_registered_scanner_has_an_output_parser():
    from security_analyzer.runtime.tool_registry import default_tool_specs

    registered = {spec.name for spec in default_tool_specs()}
    assert registered == set(PARSERS)


def test_naabu_and_nmap_normalize_open_services():
    naabu = parse_naabu(json.dumps({"ip": "192.0.2.10", "port": 443, "protocol": "tcp"}))
    assert naabu.status == "complete"
    assert naabu.items[0].kind == "service"
    assert naabu.items[0].identity == "192.0.2.10:443/tcp"

    xml = """<?xml version="1.0"?>
    <nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="443"><state state="open"/>
    <service name="https" product="nginx" version="1.25"/></port>
    <port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>"""
    result = parse_nmap(xml)
    assert [item.identity for item in result.items] == ["192.0.2.10:443/tcp"]
    assert result.items[0].data["product"] == "nginx"


def test_arjun_parameters_are_distinct_by_endpoint_parameter_and_location():
    output = json.dumps({"url": "https://api.example.test/v1/users", "method": "GET",
                         "params": ["id", {"name": "token", "location": "header"}]})
    result = parse_arjun(output)
    assert {item.identity for item in result.items} == {
        "GET https://api.example.test/v1/users|id|query",
        "GET https://api.example.test/v1/users|token|header",
    }

    url_keyed_output = json.dumps({
        "https://erp.myonne.com/": {"params": ["security"], "method": "GET"},
    })
    url_keyed_result = parse_arjun(url_keyed_output)
    assert [item.identity for item in url_keyed_result.items] == [
        "GET https://erp.myonne.com/|security|query",
    ]


def test_whatweb_and_testssl_keep_distinct_observations():
    whatweb = parse_whatweb(json.dumps({
        "target": "https://example.test/", "http_status": 200,
        "plugins": {"nginx": {}, "PHP": {"version": "8.2"}},
    }))
    assert whatweb.items[0].kind == "http_probe"
    assert whatweb.items[0].data["tech"] == ["PHP", "nginx"]

    tls = parse_testssl(json.dumps([
        {"id": "TLS1_2", "fqdn": "example.test", "port": 443, "severity": "OK",
         "finding": "TLS 1.2 offered"},
        {"id": "TLS1_3", "fqdn": "example.test", "port": 443, "severity": "OK",
         "finding": "TLS 1.3 offered"},
    ]))
    assert len(tls.items) == 2
    assert tls.items[0].kind == "tls_finding"


def test_sqlmap_only_emits_a_finding_when_injection_point_is_reported():
    clean = parse_sqlmap("testing connection to the target URL\n[INFO] testing parameter id")
    assert clean.status == "empty" and not clean.items

    vulnerable = """target URL: https://example.test/item?id=1
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 123=123"""
    result = parse_sqlmap(vulnerable)
    assert len(result.items) == 1
    context_only = parse_sqlmap(
        "Parameter: id (GET)\n    Type: boolean-based blind\n    Title: Boolean test",
        target="https://example.test/item?id=1",
    )
    assert len(context_only.items) == 1
    assert result.items[0].kind == "vulnerability"
    assert "|id|GET" in result.items[0].identity


def test_malformed_output_has_explicit_partial_or_failed_status():
    partial = parse_naabu(
        '{"ip":"192.0.2.1","port":443}\nnot-json'
    )
    assert partial.status == "partial"
    assert not partial.complete
    failed = parse_naabu("not-json")
    assert failed.status == "failed"
    assert not failed.complete


def test_duplicate_merges_provenance_and_retains_conflicting_evidence():
    store = CumulativeStore("http_probing", "http_probe")
    first = parse_whatweb(json.dumps({
        "target": "https://example.test/", "http_status": 200,
        "plugins": {"nginx": {}},
    }))
    second = parse_whatweb(json.dumps({
        "target": "https://example.test/", "http_status": 302,
        "plugins": {"PHP": {}},
    }))
    store.merge(1, "whatweb", first, execution={
        "execution_id": "exec-1", "strategy_id": "initial", "target": "https://example.test/",
        "timestamp": "2026-12-01T10:00:00Z", "raw_digest": "a" * 64,
    })
    delta = store.merge(2, "whatweb", second, execution={
        "execution_id": "exec-2", "strategy_id": "followup", "target": "https://example.test/",
        "timestamp": "2026-12-01T10:01:00Z", "raw_digest": "b" * 64,
    })
    assert delta.new_count == 0 and delta.duplicate == 1
    assert delta.changed_count >= 1
    rec = store.snapshot()["items"][0]
    assert {s["execution_id"] for s in rec["sources"]} == {"exec-1", "exec-2"}
    assert rec["data"]["tech"] == ["PHP", "nginx"]
    assert any(v["field"] == "status" and v["value"] == 302 for v in rec["evidence_variants"])


def test_fingerprint_ignores_observation_timestamp_but_keeps_execution_provenance():
    item = make_item("subdomain", {"host": "api.example.test"})
    a, b = CumulativeStore("domain_enumeration", "subdomain"), CumulativeStore("domain_enumeration", "subdomain")
    a.merge(1, "subfinder", [item], execution={"execution_id": "e1", "timestamp": "t1"})
    b.merge(1, "subfinder", [item], execution={"execution_id": "e1", "timestamp": "t2"})
    assert a.fingerprint() == b.fingerprint()


def test_cumulative_load_rejects_corrupt_schema_and_records(tmp_path):
    class Workspace:
        def resolve_path(self, relative):
            return tmp_path / relative

    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"schema_version": 999, "stage": "s", "kind": "subdomain", "items": []}))
    with pytest.raises(ValueError, match="schema"):
        CumulativeStore.load(Workspace(), "bad.json")

    path.write_text(json.dumps({"schema_version": 1, "stage": "s", "kind": "subdomain",
                                "items": [{"identity": 7, "data": {}, "sources": []}]}))
    with pytest.raises(ValueError, match="malformed"):
        CumulativeStore.load(Workspace(), "bad.json")


def test_convergence_does_not_treat_malformed_tool_output_as_empty_success():
    from security_analyzer.runtime.command_planner import PlannedTask
    from security_analyzer.runtime.convergence import INCOMPLETE, ConvergenceLoop, Limits, ToolRun

    from security_analyzer.runtime.result_merge import CumulativeStore

    task = PlannedTask("http_probing", "httpx", "initial", "httpx_initial",
                       "controlled", "planned", {}, (), (), "test", "initial")

    loop = ConvergenceLoop(
        stage="http_probing",
        store=CumulativeStore("http_probing", "http_probe"),
        execute=lambda *_: ToolRun(True, '{"url":broken', "ok"),
        initial_tasks=[task],
        followup_tasks=[],
        limits=Limits(max_rounds=1),
    )
    result = loop.run()
    assert result.state == INCOMPLETE
    assert any(row["category"] == "parse_failed" for row in result.unfinished)


def test_parser_coverage_matches_all_registered_scanners():
    from security_analyzer.runtime.tool_registry import default_tool_specs

    from security_analyzer.runtime.result_merge import validate_parser_coverage

    assert validate_parser_coverage(default_tool_specs()) == []


@pytest.mark.parametrize(
    ("kind", "data"),
    [
        ("redirect_target", {"source_url": "https://a.test/x", "target_url": "https://b.test/y", "status": 302}),
        ("redirect_chain", {"chain": ["https://a.test/", "https://b.test/", "https://c.test/"]}),
        ("business_logic", {"workflow_id": "checkout", "action": "submit", "actor": "user", "object_id": "order-1"}),
        ("verification_evidence", {"finding_id": "F-1", "verifier": "replay", "evidence_type": "http_response"}),
        ("threat_hypothesis", {"hypothesis_id": "H-1", "target": "https://a.test/"}),
        ("source_runtime_correlation", {"source_file": "app.py", "symbol": "get_user", "endpoint": "https://a.test/user", "relation": "maps_to"}),
        ("security_header", {"target": "https://a.test/", "header": "content-security-policy", "finding": "missing"}),
        ("configuration_finding", {"rule_id": "CFG-1", "config_path": "deploy/app.yaml"}),
    ],
)
def test_internal_stage_finding_identity_contracts(kind, data):
    item = make_item(kind, data)
    assert item is not None
    assert item.kind == kind
    assert item.identity


# ============================================================================
# merged from test_step6_result_merge.py
# ============================================================================

import pytest  # noqa: E402

from security_analyzer.runtime.result_merge import (  # noqa: E402
    normalize_host,
    normalize_url,
    parse_httpx,
    parse_nuclei,
    parse_subdomains,
    parse_urls,
)


def hosts(n, start=0):
    return "\n".join(f"h{i}.example.test" for i in range(start, start + n))


def test_normalizers():
    assert normalize_host("*.API.Example.Test.") == "api.example.test"
    assert normalize_host("https://A.test:8443/x") == "a.test"
    assert normalize_host("not a host") is None and normalize_host("bad..test") is None
    assert normalize_url("HTTPS://Example.test:443//a//b#f") == "https://example.test/a/b"
    assert normalize_url("ftp://x.test") is None


def test_same_host_from_two_tools_is_one_record_with_two_sources():
    s = CumulativeStore("domain_enumeration", "subdomain")
    s.merge(1, "subfinder", parse_subdomains("API.example.test\nb.example.test"))
    d = s.merge(1, "amass", parse_subdomains("api.example.test."))
    snap = s.snapshot()
    assert len(s) == 2 and d.new_count == 0 and d.duplicate == 1
    rec = next(i for i in snap["items"] if i["identity"] == "api.example.test")
    assert [x["tool"] for x in rec["sources"]] == ["amass", "subfinder"]


def test_hundred_then_hundred_plus_five_reports_exactly_five_new():
    s = CumulativeStore("domain_enumeration", "subdomain")
    d1 = s.merge(1, "subfinder", parse_subdomains(hosts(100)))
    d2 = s.merge(2, "subfinder", parse_subdomains(hosts(105)))
    assert d1.new_count == 100 and d2.new_count == 5 and d2.duplicate == 100
    assert len(s) == 105 and s.new_in_round(2) == tuple(sorted(f"h{i}.example.test" for i in range(100, 105)))


def test_compares_against_whole_history_not_just_last_round():
    s = CumulativeStore("st", "subdomain")
    s.merge(1, "t", parse_subdomains("a.example.test"))
    s.merge(2, "t", parse_subdomains("b.example.test"))
    d = s.merge(3, "t", parse_subdomains("a.example.test"))   # seen in round 1, absent in round 2
    assert d.new_count == 0 and len(s) == 2


def test_malformed_lines_are_reported_and_excluded():
    r = parse_subdomains("ok.example.test\n{broken json\nnot a host!!\n{\"host\": \"x\"}")
    assert [i.identity for i in r.items] == ["ok.example.test"]
    assert len(r.malformed) == 3
    s = CumulativeStore("st", "subdomain")
    d = s.merge(1, "subfinder", r)
    assert d.malformed == 3 and s.snapshot()["malformed_total"] == 3


def test_bbot_events_and_json_hosts():
    out = "\n".join([json.dumps({"type": "DNS_NAME", "data": "e.example.test"}),
                     json.dumps({"type": "IP_ADDRESS", "data": "1.2.3.4"}),
                     json.dumps({"host": "d.example.test"})])
    r = parse_tool_output("bbot", out)
    assert sorted(i.identity for i in r.items) == ["d.example.test", "e.example.test"] and not r.malformed


def test_two_nuclei_findings_on_one_url_with_different_templates_are_both_kept():
    def line(t):
        return json.dumps({"template-id": t, "matched-at": "https://a.test/x", "info": {"severity": "low"}})
    s = CumulativeStore("nuclei_assessment", "nuclei")
    s.merge(1, "nuclei", parse_nuclei(line("t1") + "\n" + line("t2") + "\n" + line("t1")))
    assert len(s) == 2


def test_directory_identity_is_url_and_httpx_rows_merge_evidence():
    s = CumulativeStore("directory_discovery", "directory")
    s.merge(1, "ffuf", parse_urls("https://A.test/admin\n200 https://a.test/login"))
    d = s.merge(1, "katana", parse_urls("https://a.test:443/admin#x"))
    assert len(s) == 2 and d.duplicate == 1
    h = parse_httpx(json.dumps({"url": "https://a.test/", "status_code": 200, "tech": ["b", "a"]}))
    assert h.items[0].data["tech"] == ["a", "b"]


def test_authorization_identity_is_endpoint_plus_identity_pair():
    a = make_item("authorization", {"method": "get", "endpoint": "https://a.test/u/1", "identity_a": "u1", "identity_b": "u2"})
    b = make_item("authorization", {"method": "GET", "endpoint": "https://a.test/u/1", "identity_a": "u2", "identity_b": "u1"})
    assert a.identity != b.identity
    assert make_item("authorization", {"method": "GET", "endpoint": "https://a.test/"}) is None


def test_merge_is_byte_identical_and_order_independent(tmp_path):
    def build(order):
        s = CumulativeStore("st", "subdomain")
        for rnd, tool, text in order:
            s.merge(rnd, tool, parse_subdomains(text))
        return s
    a = build([(1, "subfinder", "b.example.test\na.example.test"), (1, "amass", "a.example.test")])
    b = build([(1, "amass", "a.example.test"), (1, "subfinder", "a.example.test\nb.example.test")])
    assert a.to_json() == b.to_json() and a.fingerprint() == b.fingerprint()
    assert a.to_json() == build([(1, "subfinder", "b.example.test\na.example.test"), (1, "amass", "a.example.test")]).to_json()


def test_save_and_load_roundtrip_keeps_history(tmp_path):
    class WS:
        def resolve_path(self, r): return tmp_path / r
        def write_json_atomic(self, r, v):
            p = tmp_path / r; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(json.dumps(v))  # noqa: E702
    s = CumulativeStore("st", "subdomain")
    s.merge(1, "t", parse_subdomains(hosts(3)))
    s.save(WS(), "analysis/merge/st.json")
    s2 = CumulativeStore.load(WS(), "analysis/merge/st.json")
    d = s2.merge(2, "t", parse_subdomains(hosts(4)))
    assert d.new_count == 1 and len(s2) == 4 and s2.fingerprint() != s.fingerprint()


def test_wrong_kind_and_unknown_tool_fail_loudly():
    s = CumulativeStore("st", "subdomain")
    with pytest.raises(ValueError):
        s.merge(1, "t", [make_item("directory", {"url": "https://a.test/"})])
    with pytest.raises(KeyError):
        parse_tool_output("nope", "x")


# ==========================================================================
# Source section 3/3: test_step2_response_semantics.py
# ==========================================================================
from requests import Response  # noqa: E402

from security_analyzer.deep_checks.response_diff import ResponseFingerprint, compare_response_fingerprints  # noqa: E402


def _response(payload):
    response = Response()
    response.status_code = 200
    response.headers["Content-Type"] = "application/json"
    response._content = json.dumps(payload).encode()
    return response


def test_response_diff_detects_resource_ownership_state_and_sensitive_fields_without_values():
    left = ResponseFingerprint.from_response(
        identity_id="owner", url="https://target.test/api/doc/1", method="GET",
        response=_response({"id": "doc-1", "owner_id": "owner", "status": "draft"}),
    )
    right = ResponseFingerprint.from_response(
        identity_id="other", url="https://target.test/api/doc/1", method="GET",
        response=_response({"id": "doc-1", "owner_id": "owner", "status": "draft", "email": "x@example.test"}),
    )
    diff = compare_response_fingerprints(left, right)
    assert diff.newly_exposed_sensitive_fields == ["email"]
    assert not diff.changed_resource_id_fields
    assert not diff.changed_ownership_fields
    assert left.sensitive_fields == []


def test_response_diff_hashes_owner_and_state_values():
    left = ResponseFingerprint.from_response(
        identity_id="a", url="https://target.test/x", method="GET",
        response=_response({"id": "1", "owner_id": "a", "state": "pending"}),
    )
    right = ResponseFingerprint.from_response(
        identity_id="b", url="https://target.test/x", method="GET",
        response=_response({"id": "2", "owner_id": "b", "state": "approved"}),
    )
    diff = compare_response_fingerprints(left, right)
    assert diff.changed_resource_id_fields
    assert diff.changed_ownership_fields
    assert diff.changed_state_fields
    serialized = str(right.to_dict())
    assert "owner-b" not in serialized and "approved" not in serialized and '"2"' not in serialized


def test_arjun_no_parameters_message_is_a_valid_empty_result():
    result = parse_arjun(
        "\033[1;93m[!]\033[0m No parameters were discovered.\n"
    )
    assert result.status == "empty"
    assert result.items == []
    assert result.malformed == []


# ============================================================================
# Merged from legacy tests/test_30_tool_knowledge_and_binary_lookup.py
# ============================================================================
GO_HELP = """Usage:
  subfinder [flags]

Flags:
INPUT:
   -d, -domain string[]  domains to find subdomains for
   -dL, -list string     file containing list of domains

SOURCE:
   -s, -sources string[]  specific sources to use for discovery
   -all                   use all sources for enumeration (slow)

RATE-LIMIT:
   -rl, -rate-limit int   maximum number of http requests to send per second
   -t int                 number of concurrent goroutines (default 10)

OUTPUT:
   -o, -output string  file to write output to
   -oJ, -json          write output in JSONL(ines) format
   -update             update subfinder to latest version
"""

ARGPARSE_HELP = """usage: tool [-h] [-u URL] [--threads THREADS] [--mode {fast,deep}] [--brute-force]

options:
  -h, --help            show this help message and exit
  -u URL, --url URL     target url
  --threads THREADS     number of threads
  --mode {fast,deep}    scan mode
  --brute-force         brute force parameters
  -w WORDLIST, --wordlist WORDLIST
                        path to wordlist file
"""


def _row(name: str, version: str = "v1", available: bool = True):
    return SimpleNamespace(name=name, available=available, binary=f"/bin/{name}" if available else None,
                           version=version, version_verified=True)


def test_parse_go_style_flags_and_features():
    parsed = parse_help(GO_HELP)
    flags = {f["primary"]: f for f in parsed["flags"]}
    assert flags["-domain"]["takes_value"] and flags["-domain"]["value_type"] == "string_list"
    assert flags["-rate-limit"]["value_type"] == "int"
    assert flags["-all"]["takes_value"] is False
    assert flags["-update"]["risk"] == "state_changing"
    assert flags["-domain"]["group"] == "INPUT"
    assert {"rate_limit", "sources", "json_output", "output_file", "input_list"} <= set(parsed["features"])
    assert "jsonl" in parsed["output_modes"]
    assert "single_target" in parsed["input_modes"] and "list_file" in parsed["input_modes"]


def test_parse_argparse_style_choices_and_multiline():
    parsed = parse_help(ARGPARSE_HELP)
    flags = {f["primary"]: f for f in parsed["flags"]}
    assert flags["--mode"]["choices"] == ["fast", "deep"]
    assert flags["--brute-force"]["risk"] == "intrusive"
    assert flags["--wordlist"]["value_type"] == "path"
    assert "wordlist" in flags["--wordlist"]["description"]
    assert "wordlist" in parsed["features"]


def test_incomplete_help_is_partial_not_guessed(tmp_path):
    path = tmp_path / "k.json"
    rep = ensure_tool_knowledge(path, availability={"x": _row("x")},
                                help_collector=lambda n, b: ("no flags here", ("--help",)))
    rec = json__30_tool_knowledge_and_bina.loads(path.read_text())["tools"]["x"]
    assert rec["status"] == "partial" and rec["flags"] == [] and "x" in rep.partial


def test_first_run_creates_second_run_skips(tmp_path):
    path = tmp_path / "k.json"
    rows = {"subfinder": _row("subfinder"), "ffuf": _row("ffuf")}
    calls = []

    def collector(name, binary):
        calls.append(name)
        return GO_HELP, ("-h",)

    first = ensure_tool_knowledge(path, availability=rows, help_collector=collector)
    assert sorted(first.created) == ["ffuf", "subfinder"] and not first.skipped_extraction
    before = path.read_bytes()
    second = ensure_tool_knowledge(path, availability=rows, help_collector=collector)
    assert second.skipped_extraction and sorted(second.unchanged) == ["ffuf", "subfinder"]
    assert path.read_bytes() == before  # nothing rewritten when nothing changed
    assert json__30_tool_knowledge_and_bina.loads(before)["schema_version"] == SCHEMA_VERSION


def test_only_changed_tool_is_reextracted(tmp_path):
    path = tmp_path / "k.json"
    rows = {"a": _row("a"), "b": _row("b")}
    ensure_tool_knowledge(path, availability=rows, help_collector=lambda n, b: (GO_HELP, ("-h",)))
    rows["b"] = _row("b", version="v2")
    rep = ensure_tool_knowledge(path, availability=rows, help_collector=lambda n, b: (GO_HELP, ("-h",)))
    assert rep.updated == ["b"] and rep.unchanged == ["a"]
    changed_help = GO_HELP + "   -new-flag  something new\n"
    rep = ensure_tool_knowledge(path, availability=rows,
                                help_collector=lambda n, b: (changed_help if n == "a" else GO_HELP, ("-h",)))
    assert rep.updated == ["a"]
    assert ToolKnowledge.load(path).has_flag("a", "-new-flag")


def test_removed_tool_marked_unavailable_and_record_kept(tmp_path):
    path = tmp_path / "k.json"
    ensure_tool_knowledge(path, availability={"a": _row("a")}, help_collector=lambda n, b: (GO_HELP, ("-h",)))
    # A binary missing from the current registry is retained too, not silently dropped.
    rep = ensure_tool_knowledge(path, availability={}, help_collector=lambda n, b: ("", ()))
    rec = json__30_tool_knowledge_and_bina.loads(path.read_text())["tools"]["a"]
    assert rec["available"] is False and rec["status"] == "unavailable"
    assert rec["flag_count"] > 0 and rec["last_known_status"] == "ok"
    assert rep.unavailable == ["a"]

    ensure_tool_knowledge(path, availability={"a": _row("a")}, help_collector=lambda n, b: (GO_HELP, ("-h",)))
    rep = ensure_tool_knowledge(path, availability={"a": _row("a", available=False)},
                                help_collector=lambda n, b: ("", ()))
    rec = json__30_tool_knowledge_and_bina.loads(path.read_text())["tools"]["a"]
    assert rec["available"] is False and rec["status"] == "unavailable"
    assert rec["flag_count"] > 0 and rec["last_known_status"] == "ok"
    assert rep.unavailable == ["a"]


def test_force_refresh_and_corrupt_file_recovery(tmp_path):
    path = tmp_path / "k.json"
    rows = {"a": _row("a")}
    ensure_tool_knowledge(path, availability=rows, help_collector=lambda n, b: (GO_HELP, ("-h",)))
    assert ensure_tool_knowledge(path, availability=rows, force=True,
                                 help_collector=lambda n, b: (GO_HELP, ("-h",))).updated == ["a"]
    path.write_text("{not json")
    rep = ensure_tool_knowledge(path, availability=rows, help_collector=lambda n, b: (GO_HELP, ("-h",)))
    assert rep.created == ["a"] and (tmp_path / "k.json.corrupt").exists()


def test_collector_failure_for_one_tool_does_not_block_others(tmp_path):
    path = tmp_path / "k.json"

    def collector(name, binary):
        if name == "bad":
            raise RuntimeError("boom")
        return GO_HELP, ("-h",)

    rep = ensure_tool_knowledge(path, availability={"bad": _row("bad"), "good": _row("good")},
                                help_collector=collector)
    assert "good" in rep.created and "bad" in rep.partial


def test_read_only_view_returns_copies(tmp_path):
    path = tmp_path / "k.json"
    ensure_tool_knowledge(path, availability={"a": _row("a")}, help_collector=lambda n, b: (GO_HELP, ("-h",)))
    view = ToolKnowledge.load(path)
    view.record("a")["flags"].clear()
    assert view.has_flag("a", "-rate-limit") and view.flag_risk("a", "-update") == "state_changing"
    assert view.is_available("a") and not view.has_flag("a", "-nope")


# ============================================================================
# merged from test_step3_no_direct_binary_lookup.py
# ============================================================================
from pathlib import Path  # noqa: E402

PKG = Path(__file__).resolve().parents[1] / "src" / "security_analyzer"
# Files allowed to call shutil.which directly (registry itself, installers, non-scanner utilities).
ALLOWED = {
    "runtime/tool_registry.py",
    "runtime/binary_resolver.py",
    "runtime/docker_runtime.py",
    "cli.py",
    "main.py",
    "core/dependency_manager.py",
    "scanners/dns_infrastructure_scanner.py",  # dig is a system utility, not a registered scanner
}


def test_scanner_binary_returns_none_for_unknown_tool():
    from security_analyzer.runtime.binary_resolver import reset_binary_cache, scanner_binary
    reset_binary_cache()
    assert scanner_binary("definitely-not-a-registered-tool") is None


# ============================================================================
# Merged from legacy tests/test_32_sandbox_governance_quality_gate.py
# ============================================================================
def test_skill_loader_selects_existing_skills_deterministically(tmp_path: Path):
    root = tmp_path / "skills"
    (root / "frameworks").mkdir(parents=True)
    (root / "vulnerabilities").mkdir()
    (root / "scan_modes").mkdir()
    (root / "frameworks" / "fastapi.md").write_text("# FastAPI\n", encoding="utf-8")
    (root / "vulnerabilities" / "ssrf.md").write_text("# SSRF\n", encoding="utf-8")
    (root / "scan_modes" / "deep.md").write_text("# Deep\n", encoding="utf-8")

    loader = SkillLoader(root)
    selected = loader.select(
        technologies=["FastAPI"],
        vulnerability_classes=["server-side request forgery"],
        scan_mode="deep",
    )
    assert list(selected) == ["scan_modes/deep", "vulnerabilities/ssrf", "frameworks/fastapi"][:3]
    assert loader.validate_catalog()["invalid_count"] == 0


def test_skill_loader_rejects_string_signal_and_invalid_limit(tmp_path: Path):
    root = tmp_path / "skills"
    root.mkdir()
    loader = SkillLoader(root)
    with pytest__32_sandbox_governance_qual.raises(ValueError):
        loader.select(technologies="fastapi")
    with pytest__32_sandbox_governance_qual.raises(ValueError):
        loader.select(limit=6)


def test_sarif_does_not_invent_source_locations_for_network_findings():
    report = {
        "scan_id": "scan-1",
        "confirmed_findings": [{
            "finding_id": "f-1",
            "category": "ssrf",
            "title": "Potential SSRF",
            "severity": "HIGH",
            "verdict": "CONFIRMED",
            "description": "Verified network finding",
            "metadata": {"target_url": "https://example.test/fetch"},
        }],
    }
    result = SarifRenderer().render(report)["runs"][0]["results"][0]
    assert "locations" not in result
    assert result["kind"] == "fail"
    assert result["properties"]["verdict"] == "CONFIRMED"
    assert result["partialFingerprints"]["riftavyrFindingId/v1"] == "f-1"


def test_run_history_redacts_target_credentials_and_query(tmp_path: Path):
    output = tmp_path / "output"
    scan = output / "scan-123"
    scan.mkdir(parents=True)
    (scan / "scan_state.json").write_text(json__30_tool_knowledge_and_bina.dumps({
        "scan_id": "scan-123",
        "target": "https://user:password@example.test/app?token=secret",
        "overall_status": "PARTIAL",
        "stages": {"one": {"status": "SUCCESS"}},
    }), encoding="utf-8")
    rows = RunHistory(output).list_runs()
    assert rows[0]["target"] == "https://example.test/app"
    assert "password" not in rows[0]["target"]
    assert "secret" not in rows[0]["target"]


class _Workspace:
    scan_id = "scan-1"

    def __init__(self, path: Path):
        self.path = path

    def resolve_path(self, relative: str) -> Path:
        return self.path / relative


def test_usage_tracker_bounds_and_validates_usage_rows(tmp_path: Path):
    path = tmp_path / "agent_runtime"
    path.mkdir()
    (path / "llm_requests.jsonl").write_text(
        "\n".join([
            json__30_tool_knowledge_and_bina.dumps({
                "scan_id": "scan-1", "outcome": "success",
                "input_tokens": 10, "output_tokens": 20, "total_tokens": 30,
                "cost_usd": 0.001, "agent_id": "root", "model": "model-a",
            }),
            json__30_tool_knowledge_and_bina.dumps({
                "scan_id": "scan-1", "outcome": "success",
                "input_tokens": True, "output_tokens": 20, "total_tokens": 20,
                "cost_usd": 0.001,
            }),
            "{invalid",
        ]) + "\n",
        encoding="utf-8",
    )
    result = UsageTracker().summarize(_Workspace(tmp_path))
    assert result["calls"] == 1
    assert result["total_tokens"] == 30
    assert result["malformed_rows"] == 2
    assert result["known_cost_usd"] == 0.001


def _release_fixture(root: Path, *, include_lock: bool) -> None:
    (root / "src/security_analyzer").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "docs").mkdir()
    (root / "secrets").mkdir()
    (root / "src/security_analyzer/__init__.py").write_text("__version__ = '1.2.3'\n")
    (root / "pyproject.toml").write_text(
        '[project]\nname="riftavyr"\nversion="1.2.3"\nrequires-python=">=3.11"\n'
        '[project.scripts]\nriftavyr="security_analyzer.cli:main"\n'
        'attack="security_analyzer.cli:main"\n'
        'security-analyzer="security_analyzer.cli:main"\n'
        '[tool.setuptools.package-data]\nsecurity_analyzer=["**/*.md"]\n'
    )
    for relative in (
        "README.md", "CHANGELOG.md", "docs/architecture.md",
        "docs/integrations.md", "docs/reference.md",
    ):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# placeholder\n", encoding="utf-8")
    ignore_text = "\n".join((".env", "secrets/", "output/", "__pycache__/")) + "\n"
    (root / ".gitignore").write_text(ignore_text, encoding="utf-8")
    (root / ".dockerignore").write_text(ignore_text, encoding="utf-8")
    (root / ".env.example").write_text(
        "\n".join(("USER_A_PASSWORD=", "USER_B_TOKEN=", "RIFTAVYR_PROXY_PROVIDER=native")) + "\n",
        encoding="utf-8",
    )
    if include_lock:
        (root / "uv.lock").write_text(
            'version = 1\nrevision = 3\nrequires-python = ">=3.11"\n'
            '[[package]]\nname = "pyyaml"\nversion = "6.0.2"\n',
            encoding="utf-8",
        )


def test_project_verifier_release_gate_blocks_missing_lock_and_generated_bytecode(tmp_path: Path):
    _release_fixture(tmp_path, include_lock=False)
    cache = tmp_path / "src/security_analyzer/__pycache__"
    cache.mkdir()
    (cache / "bad.pyc").write_bytes(b"bad")
    checks = ProjectVerifier(tmp_path).release_hygiene_checks()
    failed = {row["id"] for row in checks if row["status"] == "FAILED"}
    assert "release_dependency_lock" in failed
    assert "release_generated_artifacts" in failed


def test_project_verifier_release_gate_passes_clean_locked_tree(tmp_path: Path):
    _release_fixture(tmp_path, include_lock=True)
    checks = ProjectVerifier(tmp_path).release_hygiene_checks()
    failed = [row for row in checks if row["status"] == "FAILED"]
    assert failed == []


@pytest.mark.skipif(__import__("importlib.util").util.find_spec("weasyprint") is None, reason="WeasyPrint (reporting extra) is not installed")
def test_pdf_includes_evidence_references_without_unescaped_markup(tmp_path: Path):
    pytest__32_sandbox_governance_qual.importorskip("reportlab")
    from security_analyzer.reporting.pdf_renderer import PdfRenderer

    destination = tmp_path / "reports" / "report.pdf"
    report = {
        "scan_id": "scan-1",
        "target": "https://example.test",
        "overall_pipeline_status": "SUCCESS",
        "summary": {"confirmed_count": 1, "evidence_records_count": 1},
        "confirmed_findings": [{
            "finding_id": "f-1",
            "title": "Stored XSS <script>alert(1)</script>",
            "severity": "HIGH",
            "verdict": "CONFIRMED",
            "description": "Evidence-backed finding",
            "evidence_ids": ["ev-1"],
            "resolved_evidence": [{"integrity_verified": True, "sha256": "a" * 64}],
        }],
        "coverage": {},
        "incomplete_coverage": [],
        "coverage_ledger": [],
    }
    result = PdfRenderer().render(report, destination)
    assert Path(result).is_file()
    assert Path(result).stat().st_size > 100


def test_usage_tracker_discards_oversized_jsonl_record_without_parsing_its_tail(tmp_path: Path):
    path = tmp_path / "agent_runtime"
    path.mkdir()
    oversized = '{"scan_id":"scan-1","payload":"' + ("x" * (300 * 1024)) + '"}'
    valid = json__30_tool_knowledge_and_bina.dumps({
        "scan_id": "scan-1", "outcome": "success",
        "input_tokens": 1, "output_tokens": 2, "total_tokens": 3,
        "cost_usd": 0.0,
    })
    (path / "llm_requests.jsonl").write_text(oversized + "\n" + valid + "\n", encoding="utf-8")
    result = UsageTracker().summarize(_Workspace(tmp_path))
    assert result["calls"] == 1
    assert result["total_tokens"] == 3
    assert result["truncated"] is True


def test_pdf_renderer_redacts_credentials_and_query_values():
    from security_analyzer.reporting.pdf_renderer import _safe_url

    value = _safe_url("https://user:password@example.test/api?access_token=secret&page=2")
    assert value == "https://example.test/api?access_token=%5BREDACTED%5D&page=%5BREDACTED%5D"
    assert "password" not in value
    assert "secret" not in value


# ============================================================================
# merged from test_step7_sandbox_governance.py
# ============================================================================
import asyncio  # noqa: E402
import subprocess  # noqa: E402

from security_analyzer.runtime.policy_enforcer import (  # noqa: E402
    PolicyEnforcer,
    PolicyViolation,
    redact_secrets,
)

from security_analyzer.runtime.docker_runtime import DockerRuntimeBackend  # noqa: E402
from security_analyzer.runtime.resource_governor import (  # noqa: E402
    ResourceBudgetExceeded,
    ResourceGovernor,
)


class Workspace__32_sandbox_governance_qual:
    scan_id = "step7-scan"
    def __init__(self, root: Path):
        self.project_root = root
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
    def append_jsonl(self, relative, payload):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json__30_tool_knowledge_and_bina.dumps(payload) + "\\n")
    def resolve_path(self, relative):
        return self.root / relative


class ScopePolicy:
    excluded_paths = ()
    def fingerprint(self):
        return "scope-v1"


class Scope:
    policy = ScopePolicy()
    def __init__(self):
        self.checked = []
    def enforce_url(self, url, check_dns=True):
        self.checked.append((url, check_dns))
        return url


def test_secret_redaction_is_recursive_and_bounded():
    result = redact_secrets({
        "Authorization": "Bearer topsecret",
        "nested": {
            "api_key": "sensitive",
            "message": "token=abc123",
            "auth": "Authorization: Bearer jwtsecret",
            "url": "https://user:pass@example.test/path",
        },
    })
    serialized = json__30_tool_knowledge_and_bina.dumps(result)
    assert "topsecret" not in serialized
    assert "sensitive" not in serialized
    assert "abc123" not in serialized
    assert "jwtsecret" not in serialized
    assert "user:pass" not in serialized
    assert result["Authorization"] == "[REDACTED]"


def test_policy_enforcer_rejects_network_without_scope_and_stale_scope(tmp_path):
    policy = PolicyEnforcer(Workspace__32_sandbox_governance_qual(tmp_path))
    with pytest__32_sandbox_governance_qual.raises(PolicyViolation):
        policy.authorize_network(
            target="https://authorized.example", network_mode="scoped_proxy",
        )
    scope = Scope()
    assert policy.authorize_network(
        target="https://authorized.example/path", scope_engine=scope,
        target_fingerprint="scope-v1", network_mode="scoped_proxy",
    ) == "scoped_proxy"
    assert scope.checked == [("https://authorized.example/path", True)]
    with pytest__32_sandbox_governance_qual.raises(PolicyViolation):
        policy.authorize_network(
            target="https://authorized.example", scope_engine=scope,
            target_fingerprint="stale", network_mode="scoped_proxy",
        )


def test_policy_enforcer_rejects_workspace_traversal_and_symlink(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "link").symlink_to(tmp_path, target_is_directory=True)
    with pytest__32_sandbox_governance_qual.raises(PolicyViolation):
        PolicyEnforcer.validate_workspace_path(root, "../outside.txt")
    with pytest__32_sandbox_governance_qual.raises(PolicyViolation):
        PolicyEnforcer.validate_workspace_path(root, "link/outside.txt")


def test_policy_audit_logs_origin_not_path_or_query(tmp_path):
    workspace = Workspace__32_sandbox_governance_qual(tmp_path)
    enforcer = PolicyEnforcer(workspace)
    enforcer.audit_event(
        event="tool_started", actor_id="agent-1", agent_id="agent-1",
        tool_name="scanner", risk="controlled_test", status="started",
        target="https://authorized.example/path?token=secret",
        reason="password=hidden",
    )
    audit = (tmp_path / "agent_runtime/governance_audit.jsonl").read_text()
    assert "authorized.example" in audit
    assert "/path" not in audit
    assert "secret" not in audit
    assert "hidden" not in audit


def test_resource_governor_tracks_active_sessions_and_cancellation():
    async def run():
        governor = ResourceGovernor(max_scan_seconds=20, max_concurrency=1)
        async with governor.reserve(5):
            snapshot = governor.snapshot()
            assert snapshot.active_sessions == 1
            assert snapshot.peak_sessions == 1
        assert governor.snapshot().active_sessions == 0
        governor.cancel()
        assert governor.cancelled
        with pytest__32_sandbox_governance_qual.raises(ResourceBudgetExceeded):
            async with governor.reserve(1):
                pass
    asyncio.run(run())


def test_docker_backend_adds_isolation_and_resource_controls():
    class RecordingBackend(DockerRuntimeBackend):
        def __init__(self):
            super().__init__()
            self.calls = []
        def _run(self, args, **kwargs):
            self.calls.append(args)
            return subprocess.CompletedProcess(args, 0, "container-id\\n", "")

    backend = RecordingBackend()
    backend.create(
        session_id="d" * 32, script_path="/tmp/entrypoint.py",
        network_mode="none", timeout_sec=30, memory_mb=256,
        cpu_count=1.0, pids_limit=64,
    )
    args = backend.calls[-1]
    for flag in ("--read-only", "--cap-drop", "--security-opt", "--memory",
                 "--memory-swap", "--cpus", "--pids-limit", "--ipc",
                 "--cgroupns", "--restart"):
        assert flag in args
    assert "--oom-kill-disable=false" in args
    assert args[args.index("--network") + 1] == "none"
    assert args[args.index("--user") + 1] == "10001:10001"
    assert any(item.startswith("/output:rw") for item in args)


def test_sandbox_manager_wires_scan_budget_and_policy(tmp_path):
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.runtime.sandbox_manager import SandboxManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example", scan_id="step7-manager")
    manager = SandboxManager(
        workspace,
        settings={
            "limits": {"max_scan_duration_sec": 600},
            "agent_sandbox": {
                "default_timeout_sec": 30, "max_timeout_sec": 60,
                "memory_mb": 128, "cpu_count": 0.5, "pids_limit": 32,
                "max_concurrency": 1, "max_log_bytes": 4096,
            },
        },
        backend=object(),
    )
    assert manager.runtime.resource_governor is manager.resource_governor
    assert manager.runtime.policy_enforcer is manager.policy_enforcer
    assert manager.resource_governor.max_scan_seconds == 600
    assert manager.runtime.memory_mb == 128
