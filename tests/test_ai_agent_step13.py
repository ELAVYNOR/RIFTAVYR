"""AI agent step 13: delegation scheduler lifecycle, concurrency, confirmation and snapshot safety.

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

import hashlib  # noqa: E402

from ai_agent.orchestration.delegation import DelegationError, DelegationScheduler  # noqa: E402

DIGEST = hashlib.sha256(b"result").hexdigest()


@pytest.fixture
def sched(monkeypatch):
    def no_registry():
        raise RuntimeError("registry disabled for determinism")
    try:
        import ai_agent.engine.agent_engine.specialists.registry as reg
        monkeypatch.setattr(reg, "default_registry", no_registry)
    except ImportError:
        pass
    return DelegationScheduler(budget=5, scan_id="s1", category_worker={"sqli": "sql_agent"},
                               max_active_per_specialist=1)


def propose(s, cat="sqli", ep="/a", **kw):
    return s.propose(category=cat, endpoint=ep, finding_id=kw.pop("finding_id", "f1"), **kw)


class TestDelegationScheduler:
    @pytest.mark.parametrize("budget", [0, -1, True, 1.5, "3"])
    def test_budget_must_be_positive_int(self, budget):
        with pytest.raises(ValueError):
            DelegationScheduler(budget=budget)

    def test_propose_is_idempotent_and_maps_specialist(self, sched):
        a, b = propose(sched), propose(sched)
        assert a == b and a["specialist"] == "sql_agent" and a["status"] == "pending"
        assert a["task_id"].startswith("dt_") and len(sched.tasks) == 1

    def test_unmapped_category_goes_to_miscellaneous(self, sched):
        assert propose(sched, cat="weird")["specialist"] == "miscellaneous"

    def test_category_required_and_prerequisites_validated(self, sched):
        with pytest.raises(DelegationError, match="category is required"):
            propose(sched, cat=" ")
        with pytest.raises(DelegationError, match="task IDs"):
            propose(sched, prerequisites=(1,))
        with pytest.raises(DelegationError, match="unknown prerequisite"):
            propose(sched, prerequisites=("dt_missing",))

    def test_budget_is_enforced(self, sched):
        for i in range(5):
            propose(sched, ep=f"/e{i}")
        with pytest.raises(DelegationError, match="budget exhausted"):
            propose(sched, ep="/overflow")

    def test_ready_respects_prerequisites_and_priority(self, sched):
        first = propose(sched, ep="/1", priority=1)
        propose(sched, ep="/2", priority=9, prerequisites=(first["task_id"],))
        low = propose(sched, ep="/3", priority=5)
        assert [t["task_id"] for t in sched.ready()] == [low["task_id"], first["task_id"]]

    def test_start_requires_worker_and_known_task(self, sched):
        t = propose(sched)
        with pytest.raises(DelegationError, match="worker_id"):
            sched.start(t["task_id"], worker_id=" ")
        with pytest.raises(DelegationError, match="unknown"):
            sched.start("dt_nope", worker_id="w")

    def test_task_cannot_be_claimed_twice(self, sched):
        t = propose(sched)
        sched.start(t["task_id"], worker_id="w1")
        with pytest.raises(DelegationError, match="already claimed"):
            sched.start(t["task_id"], worker_id="w2")

    def test_concurrency_limit_queues_then_promotes_on_completion(self, sched):
        a, b = propose(sched, ep="/a"), propose(sched, ep="/b")
        sched.start(a["task_id"], worker_id="w")
        with pytest.raises(DelegationError, match="concurrency limit"):
            sched.start(b["task_id"], worker_id="w2")
        assert sched.tasks[b["task_id"]]["status"] == "queued"
        sched.complete(a["task_id"], confirmed_by="verifier", confirmed=True, result_digest=DIGEST)
        assert sched.tasks[b["task_id"]]["status"] == "pending"

    def test_cannot_start_before_prerequisites_complete(self, sched):
        a = propose(sched, ep="/a")
        b = propose(sched, cat="other", ep="/b", prerequisites=(a["task_id"],))
        with pytest.raises(DelegationError, match="prerequisites are incomplete"):
            sched.start(b["task_id"], worker_id="w")

    def test_agent_cannot_confirm_its_own_hypothesis(self, sched):
        t = propose(sched, creator="agentX")
        sched.start(t["task_id"], worker_id="w")
        with pytest.raises(DelegationError, match="own hypothesis"):
            sched.complete(t["task_id"], confirmed_by="agentX", confirmed=True)
        done = sched.complete(t["task_id"], confirmed_by="agentX", confirmed=False)
        assert done["verdict"] == "inconclusive"

    def test_complete_requires_running_and_valid_digest(self, sched):
        t = propose(sched)
        with pytest.raises(DelegationError, match="must be running"):
            sched.complete(t["task_id"], confirmed_by="v", confirmed=False)
        sched.start(t["task_id"], worker_id="w")
        with pytest.raises(DelegationError, match="SHA-256"):
            sched.complete(t["task_id"], confirmed_by="v", confirmed=False, result_digest="zz")

    def test_terminal_states_are_final(self, sched):
        t = propose(sched)
        failed = sched.fail(t["task_id"], reason="x" * 1000)
        assert failed["status"] == "failed" and len(failed["failure_reason"]) == 300
        with pytest.raises(DelegationError, match="terminal"):
            sched.cancel(t["task_id"])
        with pytest.raises(DelegationError, match="cannot start"):
            sched.start(t["task_id"], worker_id="w")

    def test_cancel_records_reason(self, sched):
        t = propose(sched)
        assert sched.cancel(t["task_id"], reason="scope changed")["status"] == "cancelled"

    def test_on_change_receives_snapshots(self, sched):
        seen = []
        sched.set_on_change(seen.append)
        t = propose(sched)
        sched.start(t["task_id"], worker_id="w")
        assert [s["tasks"][t["task_id"]]["status"] for s in seen] == ["pending", "running"]

    def test_snapshot_restore_round_trip_resets_running(self, sched):
        t = propose(sched)
        sched.start(t["task_id"], worker_id="w")
        restored = DelegationScheduler.restore(sched.snapshot(), scan_id="s1")
        row = restored.tasks[t["task_id"]]
        assert row["status"] == "pending" and "worker_id" not in row
        assert restored.budget == 5

    def test_restore_rejects_foreign_or_corrupt_snapshots(self, sched):
        t = propose(sched)
        snap = sched.snapshot()
        with pytest.raises(DelegationError, match="another scan"):
            DelegationScheduler.restore(snap, scan_id="other")
        with pytest.raises(DelegationError):
            DelegationScheduler.restore("nope")
        bad = {**snap, "tasks": {t["task_id"]: {**snap["tasks"][t["task_id"]], "status": "weird"}}}
        with pytest.raises(DelegationError, match="state"):
            DelegationScheduler.restore(bad)
        mismatch = {**snap, "tasks": {"dt_other": snap["tasks"][t["task_id"]]}}
        with pytest.raises(DelegationError, match="record"):
            DelegationScheduler.restore(mismatch)
        {**snap, "budget": 1, "tasks": {**snap["tasks"]}}
        propose(sched, ep="/2")
        two = sched.snapshot()
        with pytest.raises(DelegationError, match="budget"):
            DelegationScheduler.restore({**two, "budget": 1})


class TestDelegationRecordOwnership:
    def test_returned_and_snapshot_records_do_not_alias_internal_state(self, sched):
        first = propose(sched, ep="/a")
        second = propose(sched, ep="/b", prerequisites=(first["task_id"],))
        second["prerequisites"].append("evil")
        sched.ready()[0]["prerequisites"].append("evil")
        snap = sched.snapshot()
        snap["tasks"][second["task_id"]]["prerequisites"].clear()
        assert sched.tasks[second["task_id"]]["prerequisites"] == [first["task_id"]]
        raw = sched.snapshot()
        restored = DelegationScheduler.restore(raw, scan_id="s1")
        raw["tasks"][second["task_id"]]["prerequisites"].clear()
        assert restored.tasks[second["task_id"]]["prerequisites"] == [first["task_id"]]
