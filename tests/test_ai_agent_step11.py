"""AI agent step 11: scoped SQLite memory, task planner, price overrides and provider host catalog.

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

from ai_agent.contracts.memory import MemoryScope  # noqa: E402
from ai_agent.core.errors import InvalidRequestError  # noqa: E402
from ai_agent.memory.sqlite_store import SQLiteMemoryStore  # noqa: E402
from ai_agent.models import price_overrides  # noqa: E402
from ai_agent.models.provider_catalog import (  # noqa: E402
    LOCAL_HOSTS,
    PROVIDERS,
    allowed_ai_hosts,
    provider_for_host,
    resolve_custom_host,
)
from ai_agent.planning.task_planner import TaskPlanner  # noqa: E402


def run(coro):
    return asyncio.run(coro)


# --- SQLite scoped memory -----------------------------------------------------------------------------
@pytest.fixture
def store(tmp_path):
    return SQLiteMemoryStore(tmp_path / "mem" / "m.db", max_records_per_scope=3)


SCOPE = MemoryScope("proj", "t1", "run1", "agentA")


class TestSQLiteMemoryStore:
    def test_put_get_round_trip_with_metadata(self, store):
        rec = run(store.put(SCOPE, "k", {"a": [1, 2]}, {"src": "unit"}))
        got = run(store.get(SCOPE, "k"))
        assert got.value == {"a": [1, 2]} and got.metadata == {"src": "unit"}
        assert got.key == rec.key == "k"

    def test_put_overwrites_same_key(self, store):
        run(store.put(SCOPE, "k", 1))
        run(store.put(SCOPE, "k", 2))
        assert run(store.get(SCOPE, "k")).value == 2
        assert len(run(store.search(SCOPE))) == 1

    def test_scopes_are_isolated(self, store):
        other = MemoryScope("proj", "t2", "run1", "agentA")
        run(store.put(SCOPE, "k", "mine"))
        assert run(store.get(other, "k")) is None
        assert run(store.search(other)) == []

    def test_scope_requires_project_and_key(self, store):
        with pytest.raises(InvalidRequestError):
            run(store.put(MemoryScope(""), "k", 1))
        with pytest.raises(InvalidRequestError):
            run(store.put(SCOPE, "", 1))
        with pytest.raises(InvalidRequestError):
            run(store.get("not-a-scope", "k"))

    def test_non_json_value_is_rejected(self, store):
        with pytest.raises(InvalidRequestError, match="JSON serializable"):
            run(store.put(SCOPE, "k", {"x": object()}))

    def test_search_matches_key_and_value_case_insensitively(self, store):
        run(store.put(SCOPE, "Alpha", {"note": "SQL injection"}))
        run(store.put(SCOPE, "beta", {"note": "xss"}))
        assert [r.key for r in run(store.search(SCOPE, "sql"))] == ["Alpha"]
        assert [r.key for r in run(store.search(SCOPE, "BETA"))] == ["beta"]

    def test_search_limit_validation(self, store):
        run(store.put(SCOPE, "a", 1))
        assert run(store.search(SCOPE, limit=0)) == []
        for bad in (-1, True, "3"):
            with pytest.raises(InvalidRequestError):
                run(store.search(SCOPE, limit=bad))

    def test_record_cap_evicts_oldest(self, store, monkeypatch):
        clock = iter(range(100, 200))
        monkeypatch.setattr("ai_agent.memory.sqlite_store.time.time", lambda: float(next(clock)))
        for i in range(5):
            run(store.put(SCOPE, f"k{i}", i))
        assert {r.key for r in run(store.search(SCOPE))} == {"k2", "k3", "k4"}

    def test_delete_and_clear(self, store):
        run(store.put(SCOPE, "a", 1))
        run(store.put(SCOPE, "b", 2))
        assert run(store.delete(SCOPE, "a")) is True
        assert run(store.delete(SCOPE, "a")) is False
        assert run(store.clear(SCOPE)) == 1
        assert run(store.search(SCOPE)) == []

    def test_data_persists_across_instances(self, tmp_path):
        path = tmp_path / "p.db"
        run(SQLiteMemoryStore(path).put(SCOPE, "k", "v"))
        assert run(SQLiteMemoryStore(path).get(SCOPE, "k")).value == "v"

    def test_minimum_cap_is_one(self, tmp_path):
        assert SQLiteMemoryStore(tmp_path / "c.db", max_records_per_scope=0).max_records_per_scope == 1


# --- task planner ---------------------------------------------------------------------------------------------
class FakeWorkspace:
    scan_id = "scan-1"

    def __init__(self):
        self.files = {}

    def read_json(self, rel):
        if rel not in self.files:
            raise FileNotFoundError(rel)
        return json.loads(self.files[rel])

    def write_json_atomic(self, rel, data):
        self.files[rel] = json.dumps(data)


@pytest.fixture
def planner():
    return TaskPlanner(FakeWorkspace())


class TestTaskPlanner:
    def test_requires_initialized_workspace(self):
        with pytest.raises(ValueError):
            TaskPlanner(None)

        class Blank:
            scan_id = ""
        with pytest.raises(ValueError):
            TaskPlanner(Blank())

    def test_add_validates_inputs(self, planner):
        planner.add(task_id="a", title="t", agent_id="x")
        for kwargs in (
            dict(task_id="", title="t", agent_id="x"),
            dict(task_id="b", title="  ", agent_id="x"),
            dict(task_id="b", title="t", agent_id=""),
            dict(task_id="b", title="t", agent_id="x", priority="urgent"),
            dict(task_id="a", title="t", agent_id="x"),
            dict(task_id="b", title="t", agent_id="x", depends_on=("b",)),
            dict(task_id="b", title="t", agent_id="x", depends_on=("ghost",)),
            dict(task_id="b", title="t", agent_id="x", depends_on=("a", "a")),
        ):
            with pytest.raises(ValueError):
                planner.add(**kwargs)

    def test_ready_requires_completed_dependencies(self, planner):
        planner.add(task_id="a", title="t", agent_id="x")
        planner.add(task_id="b", title="t", agent_id="x", depends_on=("a",))
        with pytest.raises(ValueError, match="not complete"):
            planner.transition("b", "ready")
        planner.transition("a", "done")
        assert planner.transition("b", "ready")["status"] == "ready"

    def test_invalid_status_rejected(self, planner):
        planner.add(task_id="a", title="t", agent_id="x")
        with pytest.raises(ValueError, match="invalid task status"):
            planner.transition("a", "exploded")

    def test_next_tasks_orders_by_priority_and_dependencies(self, planner):
        planner.add(task_id="low", title="t", agent_id="x", priority="low")
        planner.add(task_id="crit", title="t", agent_id="x", priority="critical")
        planner.add(task_id="child", title="t", agent_id="x", priority="critical", depends_on=("low",))
        assert [t["task_id"] for t in planner.next_tasks()] == ["crit", "low"]
        planner.transition("low", "done")
        assert "child" in [t["task_id"] for t in planner.next_tasks()]

    @pytest.mark.parametrize("limit", [0, 101, -1])
    def test_next_tasks_limit_bounds(self, planner, limit):
        with pytest.raises(ValueError):
            planner.next_tasks(limit=limit)

    def test_running_tasks_recover_to_pending_on_reload(self):
        ws = FakeWorkspace()
        first = TaskPlanner(ws)
        first.add(task_id="a", title="t", agent_id="x")
        first.transition("a", "running")
        second = TaskPlanner(ws)
        (task,) = second.list()
        assert task["status"] == "pending" and "recovered_at" in task

    def test_state_from_other_scan_is_ignored(self):
        ws = FakeWorkspace()
        TaskPlanner(ws).add(task_id="a", title="t", agent_id="x")
        ws.scan_id = "scan-2"
        assert TaskPlanner(ws).list() == ()


# --- price overrides & provider catalog -------------------------------------------------------------------
class TestPriceOverrides:
    def test_builtin_override_and_prefix_stripping(self, monkeypatch):
        monkeypatch.delenv("RIFTAVYR_PRICE_OVERRIDES_FILE", raising=False)
        assert price_overrides.lookup_override_price("llama-4-scout") == (0.11, 0.03, 0.34)
        assert price_overrides.lookup_override_price("litellm/vendor/llama-4-scout") == (0.11, 0.03, 0.34)
        assert price_overrides.lookup_override_price("unknown-model") is None
        assert price_overrides.lookup_override_price("") is None

    def test_external_file_extends_and_rejects_bad_rows(self, tmp_path, monkeypatch):
        f = tmp_path / "p.yaml"
        f.write_text(
            "good: {input_cost_per_million: 1, output_cost_per_million: 2}\n"
            "neg: {input_cost_per_million: -1, output_cost_per_million: 2}\n"
            "nan: {input_cost_per_million: .nan, output_cost_per_million: 2}\n"
            "partial: {input_cost_per_million: 1}\n"
        )
        monkeypatch.setenv("RIFTAVYR_PRICE_OVERRIDES_FILE", str(f))
        price_overrides._external_overrides.cache_clear()
        assert price_overrides.lookup_override_price("good") == (1.0, 1.0, 2.0)
        for name in ("neg", "nan", "partial"):
            assert price_overrides.lookup_override_price(name) is None
        price_overrides._external_overrides.cache_clear()

    def test_unreadable_or_non_mapping_file_is_ignored(self, tmp_path):
        price_overrides._external_overrides.cache_clear()
        assert price_overrides._external_overrides(str(tmp_path / "nope.yaml")) == {}
        f = tmp_path / "list.yaml"
        f.write_text("- 1\n- 2\n")
        assert price_overrides._external_overrides(str(f)) == {}
        price_overrides._external_overrides.cache_clear()


class TestProviderCatalog:
    def test_loopback_always_allowed(self):
        assert allowed_ai_hosts() >= LOCAL_HOSTS

    def test_every_provider_host_is_allowed_and_resolves_back(self):
        hosts = allowed_ai_hosts()
        for _name, spec in PROVIDERS.items():
            for h in spec.hosts:
                assert h in hosts
                assert provider_for_host(h) is not None

    def test_provider_for_host_normalizes_and_rejects_unknown(self):
        assert provider_for_host("API.OpenAI.com.") == "openai"
        assert provider_for_host("evil.example") is None
        assert provider_for_host("") is None

    def test_custom_hosts_only_widen_for_custom_provider(self):
        assert resolve_custom_host("openai", ("x.example",)) == frozenset()
        assert resolve_custom_host("custom", ("X.Example.",)) == frozenset({"x.example"})


class TestMemoryRecordOwnership:
    def test_sqlite_nonfinite_values_rejected_and_connections_closed(self, store):
        with pytest.raises(InvalidRequestError):
            run(store.put(SCOPE, "n", float("nan")))
        assert run(store.get(SCOPE, "n")) is None

    def test_sqlite_put_returns_what_get_returns(self, store):
        value = {"a": [1]}
        rec = run(store.put(SCOPE, "k", value, {"m": {"x": 1}}))
        value["a"].append(2)
        rec.value["a"].append(3)
        got = run(store.get(SCOPE, "k"))
        assert got.value == {"a": [1]} and got.metadata == {"m": {"x": 1}}

    def test_sqlite_corrupted_row_is_reported(self, store):
        import sqlite3

        from ai_agent.core.errors import ContractValidationError

        run(store.put(SCOPE, "k", {"a": 1}))
        with sqlite3.connect(store.path) as db:
            db.execute("UPDATE ai_agent_memory SET value_json='{broken'")
        with pytest.raises(ContractValidationError):
            run(store.get(SCOPE, "k"))

    def test_in_memory_store_isolates_nested_values(self):
        from ai_agent.memory.store import InMemoryMemoryStore

        mem = InMemoryMemoryStore()
        value, meta = {"a": {"b": [1]}}, {"m": {"x": 1}}
        rec = run(mem.put(SCOPE, "k", value, meta))
        value["a"]["b"].append(2)
        meta["m"]["x"] = 9
        rec.value["a"]["b"].append(3)
        got = run(mem.get(SCOPE, "k"))
        assert got.value == {"a": {"b": [1]}} and got.metadata == {"m": {"x": 1}}
        got.value["a"]["b"].append(4)
        got.metadata["m"]["x"] = 7
        hit = run(mem.search(SCOPE, "k"))[0]
        assert hit.value == {"a": {"b": [1]}} and hit.metadata == {"m": {"x": 1}}
        hit.value["a"]["b"].append(5)
        assert run(mem.get(SCOPE, "k")).value == {"a": {"b": [1]}}

    def test_in_memory_store_rejects_uncopyable_values_and_keeps_scope_isolation(self):
        import threading

        from ai_agent.memory.store import InMemoryMemoryStore

        mem = InMemoryMemoryStore()
        with pytest.raises(InvalidRequestError):
            run(mem.put(SCOPE, "k", threading.Lock()))
        run(mem.put(SCOPE, "k", "v"))
        assert run(mem.get(MemoryScope("proj", "t2", "run1", "agentA"), "k")) is None


class TestTaskPlannerStateConsistency:
    def test_failed_save_rolls_back_add_and_transition(self):
        ws = FakeWorkspace()
        planner = TaskPlanner(ws)
        planner.add(task_id="a", title="A", agent_id="x")
        real = ws.write_json_atomic

        def broken(rel, data):
            raise OSError("disk")

        ws.write_json_atomic = broken
        with pytest.raises(OSError):
            planner.add(task_id="b", title="B", agent_id="x")
        with pytest.raises(OSError):
            planner.transition("a", "done")
        assert [t["task_id"] for t in planner.list()] == ["a"]
        assert planner.list()[0]["status"] == "pending"
        ws.write_json_atomic = real
        assert planner.add(task_id="b", title="B", agent_id="x")["status"] == "pending"

    def test_returned_records_do_not_alias_internal_state(self):
        planner = TaskPlanner(FakeWorkspace())
        planner.add(task_id="a", title="A", agent_id="x")
        added = planner.add(task_id="b", title="B", agent_id="x", depends_on=("a",))
        added["depends_on"].append("zz")
        planner.list()[1]["depends_on"].append("zz")
        planner.next_tasks()[0]["title"] = "changed"
        assert planner.list()[1]["depends_on"] == ["a"]
        assert planner.list()[0]["title"] == "A"
        planner.add(task_id="c", title="C", agent_id="x")

    def test_corrupted_persisted_records_are_reported(self):
        ws = FakeWorkspace()
        TaskPlanner(ws).add(task_id="a", title="A", agent_id="x")
        data = json.loads(ws.files["agent_runtime/todos.json"])
        data["tasks"]["z"] = {"task_id": "z", "status": "weird", "priority": "normal", "depends_on": ["nope"], "created_at": "t"}
        ws.files["agent_runtime/todos.json"] = json.dumps(data)
        with pytest.raises(ValueError, match="corrupted"):
            TaskPlanner(ws)

    def test_cycle_rejection_leaves_no_partial_task(self):
        planner = TaskPlanner(FakeWorkspace())
        planner.add(task_id="a", title="A", agent_id="x")
        with pytest.raises(ValueError):
            planner.add(task_id="a2", title="A", agent_id="x", depends_on=("missing",))
        assert [t["task_id"] for t in planner.list()] == ["a"]


class TestEmbeddingResponses:
    def test_malformed_embedding_responses_raise_provider_error(self, monkeypatch):
        import io

        from ai_agent.core.errors import ProviderError
        from ai_agent.providers import embeddings

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def serve(payload):
            monkeypatch.setattr(embeddings.transport, "urlopen", lambda req, timeout: Resp(json.dumps(payload).encode()))

        for payload in ([1, 2], {}, {"embedding": []}, {"embedding": "abc"}, {"embedding": ["x"]}, {"embedding": [None]}):
            serve(payload)
            with pytest.raises(ProviderError):
                embeddings.ollama_embed("http://localhost:11434", "m", "hello", timeout=1.0)
