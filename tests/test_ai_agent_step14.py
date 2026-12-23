"""AI agent step 14: append-only agent memory and synchronous bridge.

New tests written against the current implementation (no legacy source).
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
import time  # noqa: E402

from ai_agent.integrations.sync_bridge import SyncBridge, default_bridge, run_sync  # noqa: E402
from ai_agent.memory.agent_memory import AgentMemory  # noqa: E402


class MemWorkspace:
    scan_id = "scan-m"

    def __init__(self, root):
        self.root = root

    def resolve_path(self, rel):
        return self.root / rel

    def append_jsonl(self, rel, payload):
        path = self.resolve_path(rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")


@pytest.fixture
def mem(tmp_path):
    return AgentMemory(MemWorkspace(tmp_path))


def add(mem, **kw):
    base = dict(agent_id="a1", kind="observation", content="saw something")
    return mem.add(**{**base, **kw})


# --- append-only agent memory -------------------------------------------------------------------------------
class TestAgentMemory:
    def test_requires_initialized_workspace(self):
        with pytest.raises(ValueError):
            AgentMemory(None)

    def test_secrets_are_redacted_before_persisting(self, mem, tmp_path):
        rec = add(mem, content="Authorization: Bearer abc.def.ghi and password=hunter2 end")
        assert "abc.def.ghi" not in rec.content and "hunter2" not in rec.content
        raw = (tmp_path / "agent_runtime/memory.jsonl").read_text()
        assert "hunter2" not in raw and "abc.def.ghi" not in raw

    def test_custom_redactor_non_string_result_is_coerced(self, tmp_path):
        m = AgentMemory(MemWorkspace(tmp_path), redactor=lambda v: 123)
        assert add(m).content == "123"

    @pytest.mark.parametrize("kwargs", [
        dict(kind="bogus"), dict(confidence="certain"), dict(visibility="public"),
        dict(content=" "), dict(content="x" * 8001), dict(agent_id=""),
        dict(importance=0), dict(importance=True), dict(tags=("",)),
        dict(tags=tuple(f"t{i}" for i in range(21))),
        dict(evidence_refs=("",)), dict(endpoint_id="bad\nid"),
    ])
    def test_invalid_fields_rejected(self, mem, kwargs):
        with pytest.raises(ValueError):
            add(mem, **kwargs)

    def test_decision_requires_reason_and_evidence(self, mem):
        with pytest.raises(ValueError, match="explain the reason"):
            add(mem, kind="decision", content="short", evidence_refs=("e1",))
        with pytest.raises(ValueError, match="evidence_refs"):
            add(mem, kind="decision", content="x" * 60)
        assert add(mem, kind="decision", content="x" * 60, evidence_refs=("e1", "e1")).evidence_refs == ("e1",)

    def test_supersedes_must_exist(self, mem):
        with pytest.raises(ValueError, match="does not exist"):
            add(mem, supersedes_memory_id="ghost")
        first = add(mem)
        assert add(mem, supersedes_memory_id=first.memory_id).supersedes_memory_id == first.memory_id

    def test_private_records_hidden_from_other_agents(self, mem):
        add(mem, agent_id="a1", content="secret plan", visibility="private")
        add(mem, agent_id="a2", content="shared note")
        assert [r.content for r in mem.search(agent_id="a2")] == ["shared note"]
        assert len(mem.search(agent_id="a1")) == 2
        assert len(mem.search(include_private=True)) == 2

    def test_search_filters_and_orders_by_importance(self, mem):
        add(mem, content="alpha", importance=2, tags=("net",), endpoint_id="e1")
        add(mem, content="beta", importance=5, tags=("web",), task_id="t1")
        assert [r.content for r in mem.search()] == ["beta", "alpha"]
        assert [r.content for r in mem.search("ALP")] == ["alpha"]
        assert [r.content for r in mem.search(tags=("WEB",))] == ["beta"]
        assert [r.content for r in mem.search(endpoint_id="e1")] == ["alpha"]
        assert [r.content for r in mem.search(task_id="t1")] == ["beta"]

    @pytest.mark.parametrize("limit", [0, 101, True])
    def test_search_limit_bounds(self, mem, limit):
        with pytest.raises(ValueError):
            mem.search(limit=limit)

    def test_checkpoint_is_shared_and_max_importance(self, mem):
        rec = mem.checkpoint(agent_id="a1", content="resume here", task_id="t")
        assert (rec.kind, rec.visibility, rec.importance) == ("checkpoint", "shared", 5)

    def test_summary_never_contains_content(self, mem):
        add(mem, content="classified", evidence_refs=("e1", "e2"))
        s = mem.summary()
        assert s["record_count"] == 1 and s["evidence_reference_count"] == 2
        assert s["contains_memory_content"] is False and "classified" not in json.dumps(s)

    def test_records_persist_and_reload(self, tmp_path):
        add(AgentMemory(MemWorkspace(tmp_path)), content="persisted")
        assert [r.content for r in AgentMemory(MemWorkspace(tmp_path)).search()] == ["persisted"]

    def test_other_scan_records_are_not_loaded(self, tmp_path):
        add(AgentMemory(MemWorkspace(tmp_path)))
        other = MemWorkspace(tmp_path)
        other.scan_id = "different"
        assert AgentMemory(other).search() == ()

    def test_corrupt_persisted_memory_fails_closed(self, tmp_path):
        ws = MemWorkspace(tmp_path)
        add(AgentMemory(ws))
        with (tmp_path / "agent_runtime/memory.jsonl").open("a") as fh:
            fh.write("{not json\n")
        with pytest.raises(ValueError, match="invalid persisted agent memory"):
            AgentMemory(ws)

    def test_record_limit_is_enforced(self, mem, monkeypatch):
        monkeypatch.setattr(AgentMemory, "MAX_RECORDS", 1)
        add(mem)
        with pytest.raises(ValueError, match="limit reached"):
            add(mem)


# --- sync bridge ----------------------------------------------------------------------------------------------
@pytest.fixture
def bridge():
    b = SyncBridge()
    yield b
    b.close()


class TestSyncBridge:
    def test_runs_coroutine_on_background_thread(self, bridge):
        async def where():
            return threading.current_thread().name
        assert bridge.run(where()) == "ai-agent-sync-bridge"

    def test_exceptions_propagate(self, bridge):
        async def boom():
            raise KeyError("x")
        with pytest.raises(KeyError):
            bridge.run(boom())

    def test_timeout_raises_and_cancels(self, bridge):
        async def slow():
            await asyncio.sleep(30)
        with pytest.raises(TimeoutError, match="timed out"):
            bridge.run(slow(), timeout=0.05)

    def test_submit_returns_cancellable_future(self, bridge):
        async def slow():
            await asyncio.sleep(30)
        fut = bridge.submit(slow())
        time.sleep(0.05)
        assert fut.cancel() or fut.cancelled()

    def test_reentrant_call_from_bridge_loop_is_refused(self, bridge):
        async def inner():
            return 1

        async def outer():
            return bridge.run(inner())
        with pytest.raises(RuntimeError, match="cannot be called from the AI Agent bridge loop"):
            bridge.run(outer())

    def test_close_then_reuse_creates_fresh_loop(self, bridge):
        async def one():
            return 1
        assert bridge.run(one()) == 1
        bridge.close()
        assert bridge.run(one()) == 1

    def test_default_bridge_is_singleton(self):
        async def two():
            return 2
        assert default_bridge() is default_bridge()
        assert run_sync(two()) == 2


class TestLifecycleCleanup:
    def test_bridge_close_cancels_pending_tasks(self):
        flag = {}

        async def slow():
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                flag["cancelled"] = True
                raise

        b = SyncBridge()
        fut = b.submit(slow())
        time.sleep(0.2)
        b.close()
        assert flag == {"cancelled": True}
        assert fut.done()

    def test_stop_cleans_up_and_closes_when_drain_fails(self):
        from ai_agent.contracts.lifecycle import LifecycleState
        from ai_agent.main import AIAgentApp

        closed = []

        class Gateway:
            async def execute(self, *args, **kwargs):
                raise AssertionError("not used")

            async def aclose(self):
                closed.append(True)

        async def scenario():
            app = AIAgentApp({}, qito=Gateway())
            await app.start()

            async def boom(grace):
                raise RuntimeError("drain failed")

            app.orchestrator.drain = boom
            with pytest.raises(RuntimeError, match="drain failed"):
                await app.stop()
            assert app.state is LifecycleState.CLOSED and closed == [True] and not app._closers
            await app.stop()
            assert app.state is LifecycleState.CLOSED

        asyncio.run(scenario())

    def test_close_pool_stops_every_application_even_after_a_failure(self):
        from ai_agent.integrations import completion

        stopped = []

        class FakeApp:
            def __init__(self, name, fail):
                self.name, self.fail = name, fail

            async def stop(self):
                stopped.append(self.name)
                if self.fail:
                    raise RuntimeError("stop failed")

        completion._POOL.clear()
        completion._POOL["a"] = (FakeApp("a", True), None)
        completion._POOL["b"] = (FakeApp("b", False), None)
        try:
            with pytest.raises(RuntimeError, match="stop failed"):
                completion.close_pool()
        finally:
            completion._POOL.clear()
        assert stopped == ["a", "b"] and not completion._POOL


class TestQitoContractAndAccounting:
    @staticmethod
    def _request(**kw):
        from ai_agent.contracts.common import ProjectIdentity, TaskType
        from ai_agent.contracts.context import ModelExecution

        return ModelExecution(project=ProjectIdentity("proj"), task_type=TaskType.TRIAGE, request_id="r1",
                              messages=({"role": "user", "content": "hi"},), provider="qito", model="qito-configured",
                              **kw)

    def _run_client(self, result):
        from ai_agent.integrations.qito.client import QitoContextClient

        class Controller:
            async def execute(self, req):
                return result

        return asyncio.run(QitoContextClient(Controller()).execute(self._request()))

    def test_missing_metadata_is_mapped_without_fabricating_success(self):
        from types import SimpleNamespace

        from ai_agent.core.errors import ProviderError

        out = self._run_client(SimpleNamespace(response_processed="ok", provider="p", model="m", input_tokens=3,
                                               output_tokens=2, cost_usd=None, cost_known=True, attempts=None,
                                               optimization=None, response_integrity=None))
        assert (out.text, out.attempts, out.context_status, out.cost_known, out.response_sha256) == (
            "ok", 1, "unknown", False, "")
        assert not out.integrity_ok and not out.usage_reconciled
        for bad in (None, 5):
            with pytest.raises(ProviderError):
                self._run_client(SimpleNamespace(response_processed=bad, provider="p", model="m"))

    def test_qito_error_codes_stay_identifiable(self):
        from ai_agent.core.errors import ConfigurationError, ProviderError, QitoUnavailableError
        from ai_agent.integrations.qito.client import _map_error
        from qito import QitoExecutionError

        assert isinstance(_map_error(QitoExecutionError("controller_closed", "x")), QitoUnavailableError)
        assert isinstance(_map_error(QitoExecutionError("configuration_error", "x")), ConfigurationError)
        mapped = _map_error(QitoExecutionError("transport_failed", "x", details={"k": 1}))
        assert type(mapped) is ProviderError and mapped.details == {"k": 1}

    def _app_run(self, text, cost_usd=0.5, cost_known=True, schema=None):
        from ai_agent.contracts.common import AIRequest, ProjectIdentity, TaskType
        from ai_agent.contracts.context import ModelOutcome
        from ai_agent.main import AIAgentApp

        class Gateway:
            async def execute(self, request):
                return ModelOutcome(text=text, provider="p", model="m", input_tokens=10, output_tokens=5,
                                    cost_usd=cost_usd, cost_known=cost_known)

            async def aclose(self):
                return None

        async def scenario():
            app = await AIAgentApp({}, qito=Gateway()).start()
            try:
                req = AIRequest(project=ProjectIdentity("proj"),
                                task_type=TaskType.STRUCTURED if schema else TaskType.TRIAGE,
                                prompt="hi", output_schema=schema)
                try:
                    response, error = await app.execute(req), None
                except Exception as exc:  # noqa: BLE001
                    response, error = None, exc
                return response, error, app.usage.summary(), app.status(req.request_id)
            finally:
                await app.stop()

        return asyncio.run(scenario())

    def test_empty_reply_is_failed_not_completed_but_usage_is_kept(self):
        from ai_agent.contracts.common import ExecutionState
        from ai_agent.core.errors import InvalidModelOutputError

        response, error, summary, status = self._app_run("  ")
        assert response is None and isinstance(error, InvalidModelOutputError)
        assert status.state is ExecutionState.FAILED
        assert summary["attempts"]["failed"] == 1 and summary["attempts"]["successful"] == 0
        assert summary["input_tokens"] == 10 and summary["output_tokens"] == 5

    def test_schema_failure_is_counted_as_failed_attempt(self):
        from ai_agent.core.errors import InvalidModelOutputError

        schema = {"type": "object", "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}
        response, error, summary, _ = self._app_run('{"ok":"yes"}', schema=schema)
        assert isinstance(error, InvalidModelOutputError)
        assert summary["attempts"] == {"attempted": 1, "successful": 0, "failed": 1, "retried": 0}

    def test_unknown_cost_is_not_reported_as_known_zero(self):
        response, error, summary, _ = self._app_run("fine", cost_usd=None, cost_known=True)
        assert error is None and response.usage.cost_known is False
        assert summary["cost_complete"] is False and summary["by_model"]["p/m"]["cost_complete"] is False
        response, error, summary, _ = self._app_run("fine", cost_usd=0.5, cost_known=True)
        assert response.usage.cost_known is True and summary["cost_complete"] is True and summary["cost_usd"] == 0.5

    def test_usage_totals_keep_cost_known_flag(self):
        from ai_agent.contracts.common import AIRequest, ProjectIdentity, TaskType, Usage
        from ai_agent.governance.usage import UsageService

        svc = UsageService()
        req = AIRequest(project=ProjectIdentity("proj"), task_type=TaskType.TRIAGE, prompt="x")
        svc.record(req, "p", "m", Usage(1, 1, 0.0, cost_known=False))
        assert next(iter(svc._totals.values())).cost_known is False
