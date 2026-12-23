"""QITO step 1: architecture, independence, budget authority and the native gateway.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_qito_architecture.py
- tests/test_qito_independent.py
- tests/test_qito_final.py
- tests/test_ai_budget_authority_qito.py
- tests/test_qito_step2.py
- tests/qito/test_native_gateway.py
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



@pytest.fixture
def project(tmp_path, monkeypatch):
    for name in ("RIFTAVYR_SCAN_ID", "RIFTAVYR_AI_BUDGET_DB"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    def write() -> Path:
        (tmp_path / "config").mkdir(exist_ok=True)
        (tmp_path / "config" / "settings.yaml").write_text("assessment: {}\n", encoding="utf-8")
        return tmp_path

    return write



@pytest.fixture
def wire(monkeypatch, offline_qito):
    import qito

    calls = []

    class RecordingTransport:
        async def generate(self, request):
            calls.append(request)
            return TransportReply('{"a": 1}', 5, 2, 0.6, finish_reason="stop")

    controller = offline_qito(RecordingTransport())
    monkeypatch.setattr(qito, "shared_controller", lambda: controller)
    return calls


import ast  # noqa: E402
import asyncio  # noqa: E402
import sqlite3  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402

from qito import QITO, NativeCall, NativeUsage, QitoRequest, QitoSettings, governance  # noqa: E402
from qito import QITO as QITO__native_gateway  # noqa: E402
from qito.adapters.riftavyr_evolution import EVOLUTION_ADAPTER  # noqa: E402
from qito.contracts import TaskType  # noqa: E402
from qito.policies import QitoConfig  # noqa: E402
from qito.receipt import STORE, OptimizationReceipt, fingerprint  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_qito_architecture.py
# ============================================================================
SRC = Path(__file__).resolve().parents[1] / "src"
from security_analyzer.ai.gateway import StructuredAIClient  # noqa: E402

from qito import ExecutionRequest, TransportReply  # noqa: E402
from qito import governance as gov  # noqa: E402

CONN = {"litellm_id": "openai/test", "model": "test", "provider": "openai", "key": "k"}


def request(**extra):
    return ExecutionRequest(
        request=QitoRequest(
            application="t",
            messages=[{"role": "user", "content": "hi"}],
            model="m",
            provider="p",
        ),
        project="t",
        **extra,
    )


class Fake:
    def __init__(self):
        self.calls = 0

    async def generate(self, _request):
        self.calls += 1
        return TransportReply("ok", 3, 1, 0.6)


def controller(offline_qito):
    fake = Fake()
    return offline_qito(fake), fake


def test_sync_and_stream_entry_points_exist(project, offline_qito):
    project()
    qito, fake = controller(offline_qito)
    assert qito.execute_sync(request()).response_original == "ok"
    assert fake.calls == 1
    assert callable(qito.stream(request()).__aiter__)


def test_usage_is_recorded_without_a_spend_limit(project, offline_qito):
    root = project()
    qito, fake = controller(offline_qito)
    for _ in range(4):
        qito.execute_sync(request())
    assert fake.calls == 4
    assert gov.usage_totals(root=root)["calls"] == fake.calls


def test_failed_paid_call_does_not_block_later_requests(project, offline_qito):
    project()

    class Broken:
        async def generate(self, _request):
            raise RuntimeError("timeout")

    qito = offline_qito(Broken())
    codes = []
    for _ in range(2):
        with pytest.raises(Exception) as error:
            qito.execute_sync(request())
        codes.append(error.value.code)
    assert codes == ["transport_failed", "transport_failed"]


def test_nested_scope_does_not_deadlock(project, offline_qito):
    project()
    qito, fake = controller(offline_qito)

    async def nested():
        async with gov.async_usage_request():
            return await qito.execute(request())

    assert asyncio.run(asyncio.wait_for(nested(), 20)).usage_reconciled
    assert fake.calls == 1


def test_analyzer_uses_scan_ledger_without_spend_limit(project, wire):
    root = project()
    client = StructuredAIClient(CONN, budget_root=str(root))

    async def run():
        for _ in range(4):
            await client.structured_completion_result(system="s", user="u")

    asyncio.run(asyncio.wait_for(run(), 60))
    assert len(wire) == 4
    assert gov.usage_totals(root=root)["calls"] == 4


def test_no_model_transport_or_budget_authority_outside_qito():
    wire_file = "ai_agent/providers/transport.py"
    for path in SRC.rglob("*.py"):
        if "tests" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rel = path.relative_to(SRC).as_posix()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "attr", getattr(node.func, "id", ""))
            full = ast.unparse(node.func)
            if full in {"litellm.acompletion", "litellm.completion"}:
                assert rel == wire_file, rel
            if name in {
                "record_spend",
                "record_usage",
                "mark_unpriced_request",
                "usage_request",
                "async_usage_request",
            }:
                assert rel.startswith("qito/"), f"{rel}: {full}"


# ============================================================================
# Merged from legacy tests/test_qito_independent.py
# ============================================================================
def test_qito_imports_without_applications():
    code = ("import sys, qito, qito.gateway, qito.engine, qito.context.budgeting, qito.recovery.overflow, "
            "qito.benchmark, qito.adapters\n"
            "bad=[m for m in sys.modules if m.split('.')[0] in ('security_analyzer','riftavyr_evolution')]\n"
            "assert not bad, bad\n"
            "from qito import QITO; QITO()\n"
            "from qito.provider_adapter import ProviderAdapter\n"
            "assert ProviderAdapter('unknown-x').context_window()>0")
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


# ============================================================================
# Merged from legacy tests/test_qito_final.py
# ============================================================================
KEY = "x" * 32
ENV = {**os.environ, "RIFTAVYR_QITO_RECEIPT_KEY": KEY, "PYTHONPATH": "src"}

_MAKE = (
    "from qito import receipt as rc;"
    "r=rc.record([{'role':'user','content':'a'}],[{'role':'user','content':'b'}],config='c',request_id='r1');"
    "print(r.to_token())"
)
_VERIFY = (
    "import sys;from qito import receipt as rc;"
    "r=rc.OptimizationReceipt.from_token(sys.argv[1]);"
    "print('OK' if r and r.request_id=='r1' else 'BAD')"
)


def _run(code, env=ENV, *args):
    return subprocess.run(
        [sys.executable, "-c", code, *args], env=env, capture_output=True, text=True,
    ).stdout.strip()


def test_cross_process_verify():
    token = _run(_MAKE)
    assert token
    assert _run(_VERIFY, ENV, token) == "OK"


def test_restart_is_deterministic():
    assert _run(_MAKE) == _run(_MAKE)


def test_wrong_key_rejected():
    token = _run(_MAKE)
    assert _run(_VERIFY, {**ENV, "RIFTAVYR_QITO_RECEIPT_KEY": "y" * 32}, token) == "BAD"


def test_tampered_rejected():
    token = _run(_MAKE)
    body, signature = token.rsplit(".", 1)
    assert _run(_VERIFY, ENV, body + "A." + signature) == "BAD"


def test_missing_key_in_required_mode():
    env = {key: value for key, value in ENV.items() if key != "RIFTAVYR_QITO_RECEIPT_KEY"}
    env["RIFTAVYR_QITO_RECEIPT_REQUIRE_SHARED"] = "1"
    result = subprocess.run(
        [sys.executable, "-c", _MAKE], env=env, capture_output=True, text=True,
    )
    assert result.returncode != 0


def test_same_process_without_key_still_verifies(monkeypatch):
    monkeypatch.delenv("RIFTAVYR_QITO_RECEIPT_KEY", raising=False)
    monkeypatch.delenv("RIFTAVYR_QITO_RECEIPT_REQUIRE_SHARED", raising=False)
    from qito import receipt as rc

    receipt = rc.record([{"content": "a"}], [{"content": "b"}], config="c", request_id="r")
    assert rc.OptimizationReceipt.from_token(receipt.to_token()) == receipt


@pytest.mark.parametrize("order", [
    "import qito, security_analyzer",
    "import security_analyzer, qito",
    "import qito",
])
def test_no_global_default_adapter(order):
    code = f"{order};from qito.adapters import hooks;print('*' in hooks._H)"
    assert _run(code) == "False"


def test_unscoped_request_ignores_sa_hooks():
    code = (
        "import security_analyzer;from qito.adapters import hooks;"
        "print(hooks.get_compactor(), hooks.get_live_bus())"
    )
    assert _run(code) == "None None"


def test_apps_use_own_engines():
    code = (
        "from qito.api import QITO;q=QITO();"
        "print(q.engine_for('security_analyzer') is not q.engine_for('riftavyr_evolution'))"
    )
    assert _run(code) == "True"


def test_concurrent_apps_isolated_telemetry():
    from qito.api import QITO

    qito = QITO()
    prompt = "\n".join(f"GET /api/items/{index % 3} 200 OK" for index in range(300))
    errors = []

    def optimize_for(application, count):
        try:
            for _ in range(count):
                qito.optimize_prompt(prompt, application=application, model="gpt-4o", stage=application)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=optimize_for, args=(app, count))
        for app, count in (("security_analyzer", 3), ("riftavyr_evolution", 5))
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    security_usage, evolution_usage = (
        qito.telemetry(app) for app in ("security_analyzer", "riftavyr_evolution")
    )
    assert security_usage != evolution_usage or security_usage == evolution_usage == {}


# ============================================================================
# Merged from legacy tests/test_ai_budget_authority_qito.py
# ============================================================================
def _project(root: Path) -> Path:
    config = root / "config"
    config.mkdir(parents=True, exist_ok=True)
    (config / "settings.yaml").write_text("assessment: {}\n", encoding="utf-8")
    return root


def test_usage_is_attributed_to_each_scan_without_loading_policy(tmp_path):
    root = _project(tmp_path / "project")
    governance.record_usage(
        8.5,
        input_tokens=100,
        output_tokens=50,
        root=root,
        scan_id="scan-a",
        request_id="call-1",
    )
    governance.record_usage(
        1.0,
        input_tokens=10,
        output_tokens=5,
        root=root,
        scan_id="scan-b",
        request_id="call-1",
    )

    scan_a = governance.usage_totals(root=root, scan_id="scan-a")
    scan_b = governance.usage_totals(root=root, scan_id="scan-b")
    assert (scan_a["calls"], scan_a["cost_usd"], scan_a["input_tokens"]) == (1, 8.5, 100)
    assert (scan_b["calls"], scan_b["cost_usd"], scan_b["output_tokens"]) == (1, 1.0, 5)


def test_usage_events_are_idempotent_and_unpriced_calls_do_not_latch(tmp_path):
    root = _project(tmp_path / "project")
    args = {"root": root, "scan_id": "scan-a", "request_id": "call-1"}
    for _ in range(2):
        governance.record_usage(2.0, input_tokens=4, output_tokens=3, **args)
    governance.record_usage(
        0.0,
        input_tokens=6,
        output_tokens=2,
        cost_known=False,
        request_id="unpriced-call",
        root=root,
        scan_id="scan-a",
    )
    totals = governance.usage_totals(root=root, scan_id="scan-a")
    assert totals == {
        "calls": 2,
        "cost_usd": 2.0,
        "input_tokens": 10,
        "output_tokens": 5,
        "unpriced_calls": 1,
    }


def test_usage_ledger_does_not_require_ai_budget_configuration(tmp_path):
    root = _project(tmp_path / "project")
    (root / "config" / "settings.yaml").write_text("assessment: {}\n", encoding="utf-8")
    governance.record_usage(0.25, root=root, scan_id="scan-a", request_id="call-1")

    assert governance.usage_totals(root=root, scan_id="scan-a")["cost_usd"] == 0.25


# ============================================================================
# Merged from legacy tests/test_qito_step2.py
# ============================================================================
BIG = "\n".join(f"GET /api/items/{i % 3} 200 OK 12ms" for i in range(600))


def msgs():
    return [{"role": "user", "content": BIG}] + [{"role": "user", "content": f"q{i}"} for i in range(10)]


def req(app="riftavyr_evolution", **kw):
    return QitoRequest(application=app, messages=msgs(), model="gpt-4o", provider="openai", **kw)


def make(tmp_path=None):
    return QITO(QitoConfig(), adapters=(EVOLUTION_ADAPTER,))


def test_validation():
    q = make()
    for bad in (dict(application=""), dict(model=""), dict(context_window=0),
                dict(context_window=1000, output_budget=2000), dict(optimization_policy="nope")):
        base = dict(application="a", messages=[], model="m")
        base.update(bad)
        with pytest.raises(ValueError):
            q.optimize(QitoRequest(**base))


def test_task_mapping():
    assert EVOLUTION_ADAPTER.classify_task("root_cause") is TaskType.TRIAGE
    assert EVOLUTION_ADAPTER.classify_task("hypothesis") is TaskType.BUSINESS_LOGIC
    assert EVOLUTION_ADAPTER.classify_task("plan_review") is TaskType.VERIFICATION
    assert EVOLUTION_ADAPTER.classify_task("summarize") is TaskType.REPORT
    assert EVOLUTION_ADAPTER.classify_task("codegen") is TaskType.GENERAL


@pytest.mark.xfail(strict=False, reason='needs the tiktoken vocabulary download; the offline test sandbox cannot fetch it, so QITO cannot measure savings')
def test_optimize_and_single_optimization():
    STORE.clear()
    q = make()
    r1 = q.optimize(req(task_type="root_cause"))
    assert r1.status == "optimized" and r1.saved_tokens > 0 and r1.integrity_ok
    assert STORE.find_output(r1.receipt.output_fingerprint, application="riftavyr_evolution") == r1.receipt
    # Provider boundary rebuilds messages: private flags are gone; same-app receipt is reused.
    rebuilt = [{"role": m["role"], "content": m["content"]} for m in r1.messages]
    r2 = q.optimize(QitoRequest(application="riftavyr_evolution", messages=rebuilt, model="gpt-4o",
                                provider="openai"))
    assert r2.status == "already_optimized" and r2.messages == rebuilt
    assert r2.receipt.output_fingerprint == fingerprint(rebuilt)
    assert q.telemetry("riftavyr_evolution")["requests"] == 1
    r3 = q.optimize(QitoRequest(application="security_analyzer", messages=rebuilt, model="gpt-4o",
                                provider="openai"))
    assert r3.status != "already_optimized"
    assert q.telemetry("security_analyzer")["requests"] == 1


def test_receipt_token_same_app_and_tamper():
    STORE.clear()
    q = make()
    r1 = q.optimize(req())
    STORE.clear()  # in-memory reset only; real cross-process coverage is in test_qito_receipt_isolation.py
    r2 = q.optimize(QitoRequest(application="riftavyr_evolution", messages=r1.messages, model="gpt-4o",
                                provider="openai", receipt=r1.receipt_token))
    assert r2.status == "already_optimized"
    assert OptimizationReceipt.from_token(r1.receipt_token[:-2] + "00") is None
    STORE.clear()
    r3 = q.optimize(QitoRequest(application="security_analyzer", messages=r1.messages, model="gpt-4o",
                                provider="openai", receipt=r1.receipt_token))
    assert r3.status != "already_optimized"


def test_isolation_and_concurrency(tmp_path):
    cfg = QitoConfig(evidence_dir=str(tmp_path))
    q = QITO(settings=QitoSettings(default=cfg, overrides={"b": {"mode": "aggressive"}}))
    assert q.engine_for("a") is not q.engine_for("b")
    assert q.engine_for("a").config.mode.value == "balanced" and q.engine_for("b").config.mode.value == "aggressive"
    assert q.engine_for("a").config.evidence_dir != q.engine_for("b").config.evidence_dir
    errs = []

    def run(app):
        try:
            for _ in range(5):
                STORE.clear()
                assert q.optimize(QitoRequest(application=app, messages=msgs(), model="gpt-4o")).application == app
        except Exception as e:  # noqa: BLE001
            errs.append(e)
    ts = [threading.Thread(target=run, args=(a,)) for a in ("a", "b") * 2]
    [t.start() for t in ts]; [t.join() for t in ts]  # noqa: E702
    assert not errs
    assert q.telemetry("a")["requests"] == 10 and q.telemetry("b")["requests"] == 10


def test_limit_override_and_independent():
    r = make().optimize(req(context_window=8000, output_budget=1000))
    assert r.context_window == 8000
    code = ("import sys, qito, qito.api; "
            "assert not [m for m in sys.modules if m.split('.')[0] in ('security_analyzer','riftavyr_evolution')]")
    assert subprocess.run([sys.executable, "-I", "-c", code]).returncode == 0


# ============================================================================
# Merged from legacy tests/qito/test_native_gateway.py
# ============================================================================
def _project__native_gateway(tmp_path: Path) -> Path:
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.yaml").write_text("assessment:\n  mode: inactive\n", encoding="utf-8")
    return tmp_path


@pytest.mark.asyncio
async def test_native_execution_uses_qito_executor_and_records_usage(tmp_path):
    root = _project__native_gateway(tmp_path)
    controller = QITO__native_gateway(settings_path=root / "config" / "settings.yaml")
    meta = NativeCall(
        application="agent_engine",
        provider="test-provider",
        model="test-model",
        project_root=root,
        scan_id="native-execution",
    )
    called = []

    async def call():
        called.append(True)
        return {"text": "native response"}

    result = await controller.execute_native(
        meta,
        call,
        lambda _: NativeUsage(input_tokens=7, output_tokens=3, cost_usd=0.012),
    )

    assert result == {"text": "native response"}
    assert called == [True]
    totals = governance.usage_totals(root=root, scan_id="native-execution")
    assert totals["calls"] == 1
    assert totals["input_tokens"] == 7
    assert totals["output_tokens"] == 3
    assert totals["cost_usd"] == pytest.approx(0.012)
    db = root / "output" / "state" / "ai_budget.sqlite3"
    with sqlite3.connect(db) as connection:
        digest = connection.execute(
            "SELECT response_sha256 FROM ai_usage_events WHERE scan_id = ?",
            ("native-execution",),
        ).fetchone()[0]
    assert len(digest) == 64


@pytest.mark.asyncio
async def test_native_stream_records_final_usage_once(tmp_path):
    root = _project__native_gateway(tmp_path)
    controller = QITO__native_gateway(settings_path=root / "config" / "settings.yaml")
    meta = NativeCall(
        application="agent_engine",
        provider="test-provider",
        model="test-model",
        project_root=root,
        scan_id="native-stream",
    )

    async def stream():
        yield {"type": "response.output_text.delta", "delta": "hello"}
        yield {"type": "response.completed", "usage": {"input_tokens": 4, "output_tokens": 2}}

    events = []

    def usage_of(event):
        if event["type"] == "response.completed":
            return NativeUsage(input_tokens=4, output_tokens=2, cost_usd=0.004)
        return None

    async for event in controller.stream_native(meta, stream, usage_of):
        events.append(event)

    totals = governance.usage_totals(root=root, scan_id="native-stream")
    assert len(events) == 2
    assert totals["calls"] == 1
    assert totals["input_tokens"] == 4
    assert totals["output_tokens"] == 2
    db = root / "output" / "state" / "ai_budget.sqlite3"
    with sqlite3.connect(db) as connection:
        digest = connection.execute(
            "SELECT response_sha256 FROM ai_usage_events WHERE scan_id = ?",
            ("native-stream",),
        ).fetchone()[0]
    assert len(digest) == 64


@pytest.mark.asyncio
async def test_native_stream_records_incomplete_usage_when_cancelled(tmp_path):
    root = _project__native_gateway(tmp_path)
    controller = QITO__native_gateway(settings_path=root / "config" / "settings.yaml")
    meta = NativeCall(
        application="agent_engine",
        provider="test-provider",
        model="test-model",
        project_root=root,
        scan_id="native-incomplete",
    )

    async def stream():
        yield {"type": "response.output_text.delta", "delta": "partial"}
        raise RuntimeError("stream interrupted")

    with pytest.raises(RuntimeError, match="stream interrupted"):
        async for _ in controller.stream_native(meta, stream, lambda _: None):
            pass

    totals = governance.usage_totals(root=root, scan_id="native-incomplete")
    assert totals["calls"] == 1
    assert totals["unpriced_calls"] == 1


@pytest.mark.asyncio
async def test_native_usage_adapter_failure_is_recorded_and_propagated(tmp_path):
    root = _project__native_gateway(tmp_path)
    controller = QITO__native_gateway(settings_path=root / "config" / "settings.yaml")
    meta = NativeCall(
        application="agent_engine",
        provider="test-provider",
        model="test-model",
        project_root=root,
        scan_id="native-usage-error",
    )

    async def call():
        return {"text": "response"}

    with pytest.raises(Exception, match="native usage reconciliation failed"):
        await controller.execute_native(meta, call, lambda _: (_ for _ in ()).throw(ValueError("bad usage")))

    totals = governance.usage_totals(root=root, scan_id="native-usage-error")
    assert totals["calls"] == 1
    assert totals["unpriced_calls"] == 1


@pytest.mark.asyncio
async def test_native_stream_that_fails_after_usage_event_is_recorded_incomplete(tmp_path):
    root = _project__native_gateway(tmp_path)
    controller = QITO__native_gateway(settings_path=root / "config" / "settings.yaml")
    meta = NativeCall(
        application="agent_engine",
        provider="test-provider",
        model="test-model",
        project_root=root,
        scan_id="native-stream-late-failure",
    )

    async def stream():
        yield {"type": "response.completed"}
        raise RuntimeError("late stream failure")

    def usage_of(event):
        if event["type"] == "response.completed":
            return NativeUsage(input_tokens=5, output_tokens=2, cost_usd=0.005)
        return None

    with pytest.raises(RuntimeError, match="late stream failure"):
        async for _ in controller.stream_native(meta, stream, usage_of):
            pass

    totals = governance.usage_totals(root=root, scan_id="native-stream-late-failure")
    assert totals["calls"] == 1
    assert totals["unpriced_calls"] == 0
    assert totals["input_tokens"] == 5
    assert totals["output_tokens"] == 2
    assert totals["cost_usd"] == pytest.approx(0.005)
