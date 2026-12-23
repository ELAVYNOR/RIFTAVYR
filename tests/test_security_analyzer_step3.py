"""Security Analyzer step 3: egress proxy, preflight checks and amass policy.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_08_egress_proxy_and_cancellation.py
- tests/test_09_preflight_checks.py
- tests/test_12_amass_timeout_policy.py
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
# Source section 1/2: test_egress_proxy_scoped_dns.py
# ==========================================================================
import ipaddress  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.discovery import domain_enumeration as de  # noqa: E402
from security_analyzer.egress_proxy import ScopedDNSHandler, load_dns_scope_engine  # noqa: E402
from security_analyzer.runtime import tool_schemas  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_08_egress_proxy_and_cancellation.py
# ============================================================================
class _FakeSocket:
    def __init__(self):
        self.response = None

    def sendto(self, response, _address):
        self.response = response


class _FakeScopeEngine:
    def _is_host_allowed(self, hostname):
        return hostname == "www.example.com" or hostname.endswith(".example.com")

    def _is_ip_permitted(self, address):
        if address == ipaddress.ip_address("93.184.216.34"):
            return True, ""
        return False, "address denied by test policy"


def _dns_query(hostname="www.example.com", qtype=1):
    labels = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in hostname.split(".")
    ) + b"\x00"
    question = labels + struct.pack("!HH", qtype, 1)
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question


def _run_handler(monkeypatch, hostname="www.example.com", qtype=1, records=None):
    fake_socket = _FakeSocket()
    request = (_dns_query(hostname, qtype), fake_socket)
    handler_type = type(
        "TestScopedDNSHandler",
        (ScopedDNSHandler,),
        {"scope_engine": _FakeScopeEngine()},
    )
    if records is not None:
        monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: records)
    handler_type(request, ("127.0.0.1", 53000), SimpleNamespace())
    return fake_socket.response


def test_scoped_dns_returns_only_scope_validated_a_records(monkeypatch):
    records = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
    ]
    response = _run_handler(monkeypatch, records=records)
    _ident, flags, _qd, answer_count, *_rest = struct.unpack_from("!HHHHHH", response, 0)
    assert flags & 0x000F == 0
    assert answer_count == 1
    assert response.endswith(ipaddress.ip_address("93.184.216.34").packed)


def test_scoped_dns_refuses_out_of_scope_hostname(monkeypatch):
    def unexpected_lookup(*_args, **_kwargs):
        raise AssertionError("out-of-scope hostname must not be resolved")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected_lookup)
    response = _run_handler(monkeypatch, hostname="not-example.invalid")
    _ident, flags, _qd, answer_count, *_rest = struct.unpack_from("!HHHHHH", response, 0)
    assert flags & 0x000F == 5
    assert answer_count == 0


def test_scoped_dns_refuses_private_or_unapproved_resolved_addresses(monkeypatch):
    records = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443)),
    ]
    response = _run_handler(monkeypatch, records=records)
    _ident, flags, _qd, answer_count, *_rest = struct.unpack_from("!HHHHHH", response, 0)
    assert flags & 0x000F == 5
    assert answer_count == 0


def test_dns_scope_combines_target_and_intelligence_allowlists(tmp_path: Path):
    target_scope = tmp_path / "scope.yaml"
    target_scope.write_text(
        "allowed_domains:\n  - myonne.com\n"
        "include_subdomains: true\n"
        "allowed_schemes: [https]\n"
        "allowed_ports: [443]\n"
        "allow_private_ips: false\n",
        encoding="utf-8",
    )
    intel_scope = tmp_path / "intel-scope.yaml"
    intel_scope.write_text(
        "allowed_domains:\n  - crt.sh\n  - publicsuffix.org\n"
        "  - raw.githubusercontent.com\n"
        "include_subdomains: true\n"
        "allowed_schemes: [https]\n"
        "allowed_ports: [443]\n"
        "allow_private_ips: false\n",
        encoding="utf-8",
    )

    engine = load_dns_scope_engine(target_scope, intel_scope)

    assert engine._is_host_allowed("myonne.com")
    assert engine._is_host_allowed("api.myonne.com")
    assert engine._is_host_allowed("crt.sh")
    assert engine._is_host_allowed("publicsuffix.org")
    assert engine._is_host_allowed("raw.githubusercontent.com")
    assert not engine._is_host_allowed("example.org")
    assert not engine._is_host_allowed("localhost")


def test_scope_proxy_health_endpoint_identifies_riftavyr_proxy():
    import http.client
    import json
    import threading
    from http.server import ThreadingHTTPServer

    from security_analyzer.core.egress import _scope_proxy_healthcheck
    from security_analyzer.egress_proxy import ScopedProxyHandler

    handler = type(
        "HealthTestHandler",
        (ScopedProxyHandler,),
        {"scope_engine": _FakeScopeEngine(), "active_scope_dir": None},
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.request("GET", "/__riftavyr_health__")
        response = connection.getresponse()
        payload = json.loads(response.read())
        connection.close()
        assert response.status == 200
        assert payload == {
            "ok": True,
            "service": "riftavyr-scope-aware-egress-proxy",
        }
        assert _scope_proxy_healthcheck(
            f"http://127.0.0.1:{server.server_port}"
        ) is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


# ==========================================================================
# Source section 2/2: test_cancel_sigint__egress_proxy_live.py
# ==========================================================================
# ============================================================================
# merged from test_cancel_sigint.py
# ============================================================================
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

# Both suites need real subprocesses, so they stay opt-in (``-m integration``).

ROOT = Path(__file__).resolve().parents[1]
_POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX signals")


@pytest.mark.integration
@_POSIX_ONLY
def test_sigint_stops_scan_and_children(tmp_path: Path) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text("allowed_domains:\n  - localhost\nallowed_cidrs:\n  - 127.0.0.1/32\n"
                     "allowed_ports:\n  - 9\nallowed_schemes:\n  - http\nallow_private_ips: true\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.Popen([sys.executable, "-m", "security_analyzer", "-u", "http://127.0.0.1:9/",
                             "--scope", str(scope), "--output-root", "out", "-n",
                             "--agents", "off", "--preflight", "off"], env=env, start_new_session=True, cwd=tmp_path,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pgid = os.getpgid(proc.pid)
    try:
        deadline = time.monotonic() + 45  # wait for the scan to create its run dir instead of a fixed sleep
        while time.monotonic() < deadline and proc.poll() is None and not list((tmp_path / "out").glob("*/")):
            time.sleep(0.5)
        time.sleep(3)
        os.killpg(pgid, signal.SIGINT)
        proc.wait(timeout=60)
        time.sleep(2)
        with pytest.raises(ProcessLookupError):
            os.killpg(pgid, 0)
        assert list((tmp_path / "out").glob("*/scan_state.json")), "scan state was not persisted"
    finally:
        if proc.poll() is None:
            os.killpg(pgid, signal.SIGKILL)
            proc.wait(timeout=10)


# ============================================================================
# merged from test_egress_proxy_live.py
# ============================================================================
def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def proxy(tmp_path):
    port = _free_port()
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.Popen([sys.executable, "-u", "-m", "security_analyzer.egress_proxy",
                             "--target", "https://example.com",
                             "--disable-dns",
                             "--port", str(port)], stdout=subprocess.PIPE, text=True, env=env)
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if "[READY]" in line:
                break
            if proc.poll() is not None:
                pytest.fail("proxy exited before becoming ready")
        else:
            pytest.fail("proxy did not become ready")
        yield port
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def _first_line(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(payload)
        return sock.recv(4096).split(b"\r\n", 1)[0]


@pytest.mark.integration
def test_connect_to_out_of_scope_host_is_denied(proxy: int) -> None:
    assert b" 403 " in _first_line(proxy, b"CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n")


@pytest.mark.integration
def test_plain_http_to_out_of_scope_host_is_denied(proxy: int) -> None:
    assert b" 403 " in _first_line(proxy, b"GET http://evil.com/ HTTP/1.1\r\nHost: evil.com\r\n\r\n")


# ============================================================================
# Merged from legacy tests/test_09_preflight_checks.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_intelligence__preflight_checks.py
# ==========================================================================
# ============================================================================
# merged from test_intelligence.py
# ============================================================================
"""Tests for RIFTAVYR intelligence helpers."""

import asyncio  # noqa: E402
from pathlib import Path as Path__09_preflight_checks  # noqa: E402

import pytest  # noqa: E402
from security_analyzer.governance.action_policy import ActionPolicy, AgentPermission  # noqa: E402
from security_analyzer.governance.permission_engine import PermissionEngine  # noqa: E402
from security_analyzer.tools.execution import ToolExecutor  # noqa: E402
from security_analyzer.tools.registry import ToolRegistry  # noqa: E402

from security_analyzer.agent_runtime.contracts import (  # noqa: E402
    AgentContext,
    AgentRole,
    ToolInvocation,
    ToolResult,
    ToolResultStatus,
    ToolRisk,
)
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.intelligence.agent_memory import AgentMemory  # noqa: E402
from security_analyzer.intelligence.context_budget import ContextBudget  # noqa: E402
from security_analyzer.intelligence.context_manager import ContextManager  # noqa: E402
from security_analyzer.intelligence.llm_logger import LLMRequestLogger  # noqa: E402
from security_analyzer.intelligence.notes import InvestigationNotes  # noqa: E402
from security_analyzer.intelligence.skill_loader import SkillLoader  # noqa: E402
from security_analyzer.intelligence.task_planner import TaskPlanner  # noqa: E402
from security_analyzer.tools.models import ToolDefinition  # noqa: E402


@pytest.fixture
def workspace(tmp_path):
    manager = WorkspaceManager(tmp_path)
    manager.init_scan("https://authorized.example")
    return manager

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
class Workspace:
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

def test_agent_memory_persists_and_is_scan_scoped(workspace):
    memory = AgentMemory(workspace)
    item = memory.add(agent_id="recon-agent", kind="observation",
                      content="Login endpoint observed", evidence_refs=("evidence-1",))
    assert memory.search("login")[0].memory_id == item.memory_id
    reloaded = AgentMemory(workspace)
    assert reloaded.search(agent_id="recon-agent")[0].evidence_refs == ("evidence-1",)

def test_notes_persist_and_enforce_authorship(workspace):
    notes = InvestigationNotes(workspace)
    item = notes.add(agent_id="api-agent", title="API lead", content="Review schema",
                     category="finding_lead", tags=("api",))
    assert InvestigationNotes(workspace).list(query="schema")[0]["note_id"] == item["note_id"]
    with pytest.raises(PermissionError):
        notes.delete(item["note_id"], requesting_agent="recon-agent")
    assert notes.delete(item["note_id"], requesting_agent="api-agent")

def test_task_planner_dependency_cycle_and_recovery(workspace):
    planner = TaskPlanner(workspace)
    planner.add(task_id="task-a", title="A", agent_id="recon-agent")
    planner.add(task_id="task-b", title="B", agent_id="api-agent", depends_on=("task-a",))
    with pytest.raises(ValueError):
        planner.add(task_id="task-c", title="C", agent_id="api-agent", depends_on=("unknown",))
    planner.transition("task-a", "running")
    assert TaskPlanner(workspace).list()[0]["status"] == "pending"
    planner.transition("task-a", "done")
    assert planner.next_tasks()[0]["task_id"] == "task-b"

def test_context_budget_reserves_output_and_truncates():
    budget = ContextBudget(context_window_tokens=200, reserved_output_tokens=40,
                           safety_margin_tokens=20)
    fitted = budget.fit_sections({"system": "x" * 1000, "later": "later"},
                                 priority=("system", "later"))
    assert "truncated" in fitted["system"]
    assert "later" not in fitted

def test_context_manager_compaction_and_threat_model(workspace):
    manager = ContextManager(workspace, budget=ContextBudget(4000, 500, 200))
    manager.memory.add(agent_id="recon-agent", kind="observation", content="Observed login route")
    snapshot = manager.build(agent_id="recon-agent", objective="Assess login")
    assert snapshot.scan_id == workspace.scan_id
    manager.compact(agent_id="recon-agent", summary="Login route requires verification.")
    model = manager.threat_model.generate(
        target="https://authorized.example", assets=[{"type": "web"}],
        entrypoints=[{"path": "/login"}],
    )
    assert model["status"] == "hypothesis_only"
    assert manager.threat_model.load()["scan_id"] == workspace.scan_id

def test_skill_loader_rejects_traversal_and_loads_markdown(tmp_path):
    root = tmp_path / "skills"
    root.mkdir()
    (root / "api.md").write_text("# API skill\nReview schemas.", encoding="utf-8")
    loader = SkillLoader(root)
    assert "Review schemas" in loader.load(["api"])["api"]
    with pytest.raises(ValueError):
        loader.load(["../outside"])

def test_llm_logger_tracks_usage_without_prompt_content(workspace):
    logger = LLMRequestLogger(workspace)
    logger.record(agent_id="api-agent", provider="local", model="test-model",
                  outcome="success", duration_ms=12, input_tokens=10,
                  output_tokens=5, cost_usd=0.001)
    path = workspace.resolve_path("agent_runtime/llm_requests.jsonl")
    raw = path.read_text()
    assert "prompt body" not in raw
    assert logger.usage_summary()["total_tokens"] == 15
    assert logger.usage_summary()["cost_usd"] == 0.001

def test_llm_retry_policy_is_owned_by_ai_agent():
    from ai_agent.providers.policy import is_retryable_status

    assert is_retryable_status(503) is True
    assert is_retryable_status(429) is True
    assert is_retryable_status(401) is False


def test_llm_logger_records_attempt_metadata_without_owning_retry_or_cost_calculation(workspace):
    logger = LLMRequestLogger(workspace)
    logger.record(agent_id="api-agent", provider="local", model="unit-test",
                  outcome="error", duration_ms=5, attempt=1, error=TimeoutError("private provider detail"))
    logger.record(agent_id="api-agent", provider="local", model="unit-test",
                  outcome="success", duration_ms=8, input_tokens=100, output_tokens=50,
                  cost_usd=0.0002, attempt=2)
    summary = logger.usage_summary()
    assert summary["calls"] == 2
    assert summary["errors"] == 1 and summary["successes"] == 1
    assert summary["total_tokens"] == 150
    assert summary["cost_usd"] == 0.0002
    raw = workspace.resolve_path("agent_runtime/llm_requests.jsonl").read_text()
    assert "private provider detail" not in raw


# ============================================================================
# merged from test_preflight_checks.py
# ============================================================================
from security_analyzer.core.preflight_checks import check_environment  # noqa: E402
from security_analyzer.main import execute_scan  # noqa: E402


def test_missing_scope_file_is_reported_with_a_fix(tmp_path: Path__09_preflight_checks) -> None:
    problems = check_environment(agents="off")
    assert all(problem.fix for problem in problems)


def test_agents_on_reports_docker_and_key_prerequisites(tmp_path: Path__09_preflight_checks, monkeypatch) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text("allowed_domains: [example.com]\n", encoding="utf-8")
    monkeypatch.delenv("RIFTAVYR_LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("META_API_KEY", raising=False)
    monkeypatch.setattr("shutil.which", lambda _name: None)
    # Forcing the docker backend must still demand a working Docker.
    from security_analyzer.runtime import runtime_mode
    runtime_mode.clear_cache()
    monkeypatch.setenv("RIFTAVYR_AGENT_RUNTIME_BACKEND", "docker")
    monkeypatch.setattr(runtime_mode, "docker_status", lambda *a, **k: (False, "daemon unreachable"))
    problems = check_environment(agents="on")
    runtime_mode.clear_cache()
    descriptions = " ".join(problem.what for problem in problems)
    assert "Docker" in descriptions and "API key" in descriptions


def test_agents_on_without_docker_falls_back_to_local_sandbox(tmp_path: Path__09_preflight_checks, monkeypatch) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text("allowed_domains: [example.com]\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_LLM_API_KEY", "k")
    monkeypatch.delenv("RIFTAVYR_AGENT_RUNTIME_BACKEND", raising=False)
    monkeypatch.delenv("RIFTAVYR_AGENT_ALLOW_LOCAL_FALLBACK", raising=False)
    from security_analyzer.runtime import runtime_mode
    runtime_mode.clear_cache()
    monkeypatch.setattr(runtime_mode, "docker_status", lambda *a, **k: (False, "daemon unreachable"))
    problems = check_environment(agents="on")
    runtime_mode.clear_cache()
    assert not [p for p in problems if "sandbox" in p.what.lower() or "docker" in p.what.lower()]


def test_clean_local_environment_has_no_blocking_problem(tmp_path: Path__09_preflight_checks) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text("allowed_domains: [example.com]\n", encoding="utf-8")
    assert check_environment(agents="off") == []


def test_execute_scan_stops_before_doctor_when_scope_is_missing(tmp_path: Path__09_preflight_checks, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    from security_analyzer.core import preflight_checks
    monkeypatch.setattr(
        preflight_checks,
        "check_environment",
        lambda **_kw: [preflight_checks.Problem("environment problem", "fix it")],
    )
    code, state = execute_scan(
        target="https://example.com",
        preflight_profile=None,
    )
    assert code == 1
    assert "Environment check failed" in state["error"]

def test_agents_on_requires_isolated_sandbox_network(tmp_path: Path__09_preflight_checks, monkeypatch) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text("allowed_domains: [example.com]\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_LLM_API_KEY", "test-key")
    monkeypatch.setenv("RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK", "riftavyr-agent-internal")
    monkeypatch.setattr("security_analyzer.core.preflight_checks._module_available", lambda _name: True)
    from security_analyzer.runtime import runtime_mode
    monkeypatch.setenv("RIFTAVYR_AGENT_RUNTIME_BACKEND", "docker")
    def fake_status(image, *, require_network=True):
        if require_network and not os.environ.get("RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK"):
            return False, "the isolated sandbox network is not set"
        return True, "ok"
    monkeypatch.setattr(runtime_mode, "docker_status", fake_status)
    runtime_mode.clear_cache()
    assert not any("sandbox network" in item.what.lower()
                   for item in check_environment(agents="on"))
    monkeypatch.delenv("RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK")
    runtime_mode.clear_cache()
    problems = check_environment(agents="on")
    runtime_mode.clear_cache()
    assert any("sandbox network" in item.what.lower() for item in problems)


# ============================================================================
# Merged from legacy tests/test_12_amass_timeout_policy.py
# ============================================================================
@pytest.fixture()
def captured(monkeypatch):
    calls = {}

    def fake_run_enumerator(tool, root_domain, timeout_sec, client, options=None, *, strategy_id=None):
        calls.update(
            tool=tool, root=root_domain, timeout=timeout_sec,
            options=dict(options or {}), strategy_id=strategy_id,
        )
        return True, [], ""

    from security_analyzer.runtime import tool_schemas
    monkeypatch.setattr(tool_schemas, "amass_is_legacy", lambda _binary: True)
    monkeypatch.setattr(de, "_run_enumerator", fake_run_enumerator)
    return calls


@pytest.mark.parametrize(
    "configured, minutes, kill_after",
    [(60, 1, 180), (120, 1, 180), (240, 2, 240), (600, 8, 600), (1200, 18, 1200), (5000, 81, 4980)],
)
def test_amass_honours_configured_timeout(captured, configured, minutes, kill_after) -> None:
    de._run_amass("example.com", configured, client=object())
    assert captured["tool"] == "amass"
    assert captured["options"] == {"max_time_min": minutes}
    assert captured["timeout"] == kill_after


def test_amass_kill_deadline_is_after_internal_limit(captured) -> None:
    for configured in range(60, 2000, 97):
        de._run_amass("example.com", configured, client=object())
        assert captured["timeout"] >= captured["options"]["max_time_min"] * 60 + 120


def test_amass_default_timeout_constant_present() -> None:
    assert de._DEFAULT_TOOL_TIMEOUTS["amass"] >= 240


def test_amass_is_optional_for_stage_completeness() -> None:
    required = de._REQUIRED_ENUMERATORS
    assert frozenset({"amass"}) == de._OPTIONAL_ENUMERATORS
    assert "amass" not in required
    assert de._enumeration_tools_complete(set(required) | {"amass"}, {"amass"}, set())


def test_amass_command_uses_minutes_flag(monkeypatch) -> None:
    monkeypatch.setattr(tool_schemas, "amass_is_legacy", lambda binary: False)
    argv = tool_schemas._amass("amass", "https://example.com/", {"max_time_min": 28}, None, {})
    assert argv[:3] == ["amass", "enum", "-passive"]
    assert argv[argv.index("-timeout") + 1] == "28"


def test_amass_minutes_operation_ceiling(monkeypatch) -> None:
    monkeypatch.setattr(tool_schemas, "amass_is_legacy", lambda binary: False)
    argv = tool_schemas._amass("amass", "https://example.com/", {"max_time_min": 1440}, None, {})
    assert argv[argv.index("-timeout") + 1] == "1440"
    with pytest.raises(ValueError):
        tool_schemas._amass("amass", "https://example.com/", {"max_time_min": 1441}, None, {})
    with pytest.raises(ValueError):
        tool_schemas._amass("amass", "https://example.com/", {"max_time_min": 0}, None, {})


def test_amass_legacy_command_has_no_timeout_flag(monkeypatch) -> None:
    monkeypatch.setattr(tool_schemas, "amass_is_legacy", lambda binary: True)
    argv = tool_schemas._amass("amass", "https://example.com/", {"max_time_min": 5}, None, {})
    assert "-timeout" not in argv
