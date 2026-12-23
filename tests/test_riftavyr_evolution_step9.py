"""RIFTAVYR Evolution step 9: patch-set rendering, path guards and the candidate ledger.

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

from evolution import patchset  # noqa: E402
from evolution.ledger import Ledger  # noqa: E402
from evolution.patchset import PatchSetError  # noqa: E402

SPEC = {"task_id": "t1", "opportunity_id": "opp-1", "hypothesis_id": "h1", "kind": "rule", "target": "python/m.py"}


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "python").mkdir()
    (tmp_path / "python" / "m.py").write_text("def f():\n    return 1\n\ndef g():\n    return 2\n", encoding="utf-8")
    (tmp_path / "data.json").write_text('{"a": 1}', encoding="utf-8")
    return tmp_path


# --- path safety ----------------------------------------------------------------------------------
class TestPathGuards:
    @pytest.mark.parametrize("rel", ["../etc/passwd", "/abs/x", "a/../../b.py"])
    def test_unsafe_paths_are_rejected(self, tree, rel):
        with pytest.raises(PatchSetError, match="unsafe path"):
            patchset.check_path(tree, rel, "write")

    def test_safe_relative_path_is_accepted(self, tree):
        assert patchset.check_path(tree, "python/new.py", "create") is None

    def test_sha_matches_hashlib(self):
        assert patchset.sha(b"x") == hashlib.sha256(b"x").hexdigest()

    def test_public_names_ignores_private_symbols(self):
        assert patchset.public_names("def a(): pass\ndef _b(): pass\nclass C: pass", ".py") == {"a", "C"}


# --- render semantics --------------------------------------------------------------------------------
class TestRender:
    def test_empty_change_set_is_rejected(self, tree):
        with pytest.raises(PatchSetError, match="empty or too large"):
            patchset.render(tree, [])

    def test_create_new_file(self, tree):
        out = patchset.render(tree, [{"path": "python/new.py", "action": "create", "content": "X = 1\n"}])
        assert out["python/new.py"] == (None, "X = 1\n")

    def test_create_refuses_existing_file(self, tree):
        with pytest.raises(PatchSetError, match="already exists"):
            patchset.render(tree, [{"path": "python/m.py", "action": "create", "content": "X = 1\n"}])

    def test_write_requires_existing_file(self, tree):
        with pytest.raises(PatchSetError, match="does not exist"):
            patchset.render(tree, [{"path": "python/none.py", "action": "write", "content": "X = 1\n"}])

    def test_edit_replaces_single_exact_match(self, tree):
        change = {"path": "python/m.py", "action": "edit", "find": "return 1", "replace": "return 10"}
        before, after = patchset.render(tree, [change])["python/m.py"]
        assert "return 1\n" in before and "return 10" in after and "return 2" in after

    def test_edit_with_ambiguous_context_is_rejected(self, tree):
        change = {"path": "python/m.py", "action": "edit", "find": "return", "replace": "yield"}
        with pytest.raises(PatchSetError, match="exactly once"):
            patchset.render(tree, [change])

    def test_unknown_action_is_rejected(self, tree):
        with pytest.raises(PatchSetError, match="unknown action"):
            patchset.render(tree, [{"path": "python/m.py", "action": "explode"}])

    def test_stale_base_hash_is_rejected(self, tree):
        change = {"path": "python/m.py", "action": "write", "content": "X = 1\n", "base_sha256": "0" * 64}
        with pytest.raises(PatchSetError, match="stale source"):
            patchset.render(tree, [change])

    def test_matching_base_hash_is_accepted(self, tree):
        digest = patchset.sha((tree / "python" / "m.py").read_bytes())
        change = {"path": "python/m.py", "action": "write", "content": "def f():\n    return 1\n\ndef g():\n    return 3\n", "base_sha256": digest}
        assert "python/m.py" in patchset.render(tree, [change])

    def test_blank_result_is_rejected(self, tree):
        with pytest.raises(PatchSetError, match="invalid resulting content"):
            patchset.render(tree, [{"path": "python/m.py", "action": "write", "content": "   \n"}])

    def test_invalid_python_is_rejected(self, tree):
        with pytest.raises(PatchSetError):
            patchset.render(tree, [{"path": "python/m.py", "action": "write", "content": "def (:\n"}])

    def test_invalid_json_is_rejected(self, tree):
        with pytest.raises(PatchSetError):
            patchset.render(tree, [{"path": "data.json", "action": "write", "content": "{oops"}])

    def test_removing_a_public_function_is_rejected(self, tree):
        with pytest.raises(PatchSetError):
            patchset.render(tree, [{"path": "python/m.py", "action": "write", "content": "def f():\n    return 1\n"}])


# --- ledger -------------------------------------------------------------------------------------------
class TestLedger:
    def test_unknown_candidate_is_unseen(self, tmp_path):
        ledger = Ledger(tmp_path / "ledger.db")
        assert ledger.seen("c1") == "" and ledger.get("c1") == {}

    def test_record_and_read_back_status(self, tmp_path):
        ledger = Ledger(tmp_path / "ledger.db")
        ledger.record("c1", SPEC, "s1", "rejected", {"reasons": ["precision dropped"]})
        assert ledger.seen("c1") == "rejected"
        assert len(ledger.history()) == 1
        assert ledger.history()[0]["status"] == "rejected"

    def test_failed_approaches_only_list_rejections_for_that_opportunity(self, tmp_path):
        ledger = Ledger(tmp_path / "ledger.db")
        ledger.record("c1", SPEC, "tighten", "rejected", {"reasons": ["precision dropped"]})
        ledger.record("c2", SPEC, "loosen", "accepted", {"reasons": []})
        ledger.record("c3", dict(SPEC, opportunity_id="other"), "x", "rejected", {"reasons": ["no"]})
        assert ledger.failed_approaches("opp-1") == ["tighten: precision dropped"]

    def test_record_is_idempotent_per_candidate_id(self, tmp_path):
        ledger = Ledger(tmp_path / "ledger.db")
        ledger.record("c1", SPEC, "s", "pending", {})
        ledger.record("c1", SPEC, "s", "accepted", {})
        assert ledger.seen("c1") == "accepted" and len(ledger.history()) == 1

    def test_history_respects_limit(self, tmp_path):
        ledger = Ledger(tmp_path / "ledger.db")
        for i in range(5):
            ledger.record(f"c{i}", SPEC, "s", "pending", {})
        assert len(ledger.history(limit=2)) == 2
