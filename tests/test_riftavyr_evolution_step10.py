"""RIFTAVYR Evolution step 10: memory store, configuration contract and code index.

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

import shutil  # noqa: E402

import config_contract as cc  # noqa: E402
from context import code_index as ci  # noqa: E402
from memory import store as ms  # noqa: E402

EVO = Path(__file__).resolve().parents[1] / "src" / "riftavyr_evolution"


@pytest.fixture
def store(tmp_path):
    return ms.MemoryStore(tmp_path / "memory.db")


# --- memory store ------------------------------------------------------------------------------------
class TestMemoryStore:
    def test_remember_creates_then_versions_duplicates(self, store):
        first = store.remember("failure_pattern", "sql injection in login", vuln_class="sqli", confidence=0.9)
        again = store.remember("failure_pattern", "sql injection in login", vuln_class="sqli", confidence=0.9)
        assert first["created"] is True and first["version"] == 1
        assert again["created"] is False and again["id"] == first["id"] and again["version"] == 2
        assert store.stats()["total"] == 1

    def test_unknown_category_is_rejected(self, store):
        with pytest.raises(ValueError, match="unknown category"):
            store.remember("note", "text")

    def test_search_ranks_semantically_related_entries_first(self, store):
        store.remember("knowledge", "cross site scripting reflected in search", vuln_class="xss")
        sqli = store.remember("failure_pattern", "sql injection in login endpoint", vuln_class="sqli")
        hits = store.search("login injection")
        assert hits and hits[0]["id"] == sqli["id"]

    def test_search_filters_by_vuln_class(self, store):
        store.remember("knowledge", "reflected script payload", vuln_class="xss")
        store.remember("knowledge", "reflected token payload", vuln_class="sqli")
        assert {h["vuln_class"] for h in store.search("reflected payload", vuln_class="xss")} == {"xss"}

    def test_rejections_are_remembered_by_hypothesis_id(self, store):
        store.remember_rejection("h1", "statement", "no evidence")
        assert store.was_rejected("h1") is True
        assert store.was_rejected("h2") is False

    def test_record_outcome_updates_existing_entry(self, store):
        mem_id = store.remember("successful_reasoning", "chain a", confidence=0.6)["id"]
        store.record_outcome(mem_id, True)
        store.record_outcome(mem_id, False)
        assert store.stats()["total"] == 1

    def test_stats_counts_by_category(self, store):
        store.remember("knowledge", "one")
        store.remember("failure_pattern", "two")
        stats = store.stats()
        assert stats["total"] == 2
        assert stats["active_by_category"] == {"failure_pattern": 1, "knowledge": 1}

    def test_memory_persists_across_instances(self, tmp_path):
        ms.MemoryStore(tmp_path / "m.db").remember("knowledge", "durable fact")
        assert ms.MemoryStore(tmp_path / "m.db").stats()["total"] == 1


class TestEmbeddingMath:
    def test_cosine_cases(self):
        assert ms.cosine([1, 0], [1, 0]) == 1
        assert ms.cosine([1, 0], [0, 1]) == 0
        assert ms.cosine([0, 0], [1, 0]) == 0

    def test_hash_embedding_has_fixed_dimension_and_is_deterministic(self):
        assert len(ms.hash_embed("abc")) == ms.DIM == 256
        assert ms.hash_embed("same text") == ms.hash_embed("same text")

    def test_normalize_lowercases_and_strips_punctuation(self):
        assert ms.normalize("  Hello,  WORLD! ") == "hello world"


# --- configuration contract ------------------------------------------------------------------------------
class TestConfigContract:
    def test_load_control_parses_scalars_lists_and_comments(self, tmp_path):
        path = tmp_path / "c.yml"
        path.write_text("max_disk_mb: 512 # note\nallowed_tools: [a, b]\nexecutable_code_promotion: false\n", encoding="utf-8")
        assert cc.load_control(path) == {"max_disk_mb": 512, "allowed_tools": ["a", "b"], "executable_code_promotion": False}

    def test_duplicate_setting_is_rejected(self, tmp_path):
        path = tmp_path / "c.yml"
        path.write_text("autonomy_mode: review\nautonomy_mode: off\n", encoding="utf-8")
        with pytest.raises(ValueError, match="invalid or duplicate setting"):
            cc.load_control(path)

    def test_unknown_setting_is_rejected(self, tmp_path):
        path = tmp_path / "c.yml"
        path.write_text("bogus_key: 1\n", encoding="utf-8")
        with pytest.raises(ValueError, match="bogus_key"):
            cc.load_control(path)

    def test_contract_for_real_config_is_deterministic(self):
        a, b = cc.load_contract(EVO), cc.load_contract(EVO)
        assert a["fingerprint"] == b["fingerprint"] and len(a["fingerprint"]) == 64
        assert {"runtime", "control", "ai", "ai_providers"} <= set(a)

    def test_fingerprint_changes_when_control_file_changes(self, tmp_path):
        root = tmp_path / "evo"
        shutil.copytree(EVO / "config", root / "config")
        before = cc.load_contract(root)["fingerprint"]
        control = root / "config" / "settings.yml"
        control.write_text(control.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        assert cc.load_contract(root)["fingerprint"] == before  # whitespace only: unchanged
        text = control.read_text(encoding="utf-8").replace("autonomy_mode: review", "autonomy_mode: off")
        if text != control.read_text(encoding="utf-8"):
            control.write_text(text, encoding="utf-8")
            assert cc.load_contract(root)["fingerprint"] != before


# --- code index and knowledge --------------------------------------------------------------------------------
class TestCodeIndex:
    @pytest.fixture(scope="class")
    def index(self):
        return ci.build_index(EVO)

    def test_index_has_expected_sections(self, index):
        assert {"root", "files", "root_hash", "call_graph", "module_graph"} <= set(index)
        assert len(index["files"]) > 20

    def test_index_is_deterministic(self, index):
        assert ci.build_index(EVO)["root_hash"] == index["root_hash"]

    def test_save_index_writes_json(self, tmp_path, index):
        ci.save_index(tmp_path, index)
        assert any(tmp_path.rglob("code_index.json"))
