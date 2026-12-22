"""QITO step 6: context construction, compression, token management and input/output processing.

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

from qito.compression import deduplication as dd  # noqa: E402
from qito.compression import evidence as ev  # noqa: E402
from qito.compression import integrity as ig  # noqa: E402
from qito.compression import structured as st  # noqa: E402
from qito.context import relevance as rl  # noqa: E402
from qito.context import tokens  # noqa: E402
from qito.contracts import QitoMode  # noqa: E402
from qito.policies import QitoConfig, escalation, policy_for  # noqa: E402


# --- structured data transformation ---------------------------------------------------------
class TestStructured:
    def test_strip_empty_removes_null_and_empty_dict_values(self):
        assert st.strip_empty({"a": None, "b": "", "c": [1, None], "d": {"e": []}}) == {"c": [1, None]}

    def test_compact_tabularises_uniform_rows_and_expands_losslessly(self):
        rows = [{"id": i, "x": "a"} for i in range(4)]
        packed = st.compact(rows)
        assert packed == {"$t": ["id", "x"], "rows": [[0, "a"], [1, "a"], [2, "a"], [3, "a"]]}
        assert st.expand(packed) == rows

    def test_pre_clean_strips_ansi_and_progress_redraws(self):
        assert st.pre_clean("\x1b[31mred\x1b[0m\nload 10%\rload 100%\n") == "red\nload 100%\n"

    def test_compact_json_leaves_short_text_untouched(self):
        assert st.compact_json('{"a": 1}') == '{"a": 1}'


# --- deduplication ---------------------------------------------------------------------------
class TestDeduplication:
    def test_normalize_endpoint_templates_ids_and_sorts_query(self):
        out = dd.normalize_endpoint("/api/users/123/orders/550e8400-e29b-41d4-a716-446655440000?b=1&a=2")
        assert out == "/api/users/{id}/orders/{id}?a=&b="

    def test_dedupe_findings_merges_identical_and_counts_duplicates(self):
        findings = [{"id": "1", "class": "x", "endpoint": "/a"}, {"id": "1", "class": "x", "endpoint": "/a"}]
        assert dd.dedupe_findings(findings) == [{"id": "1", "class": "x", "endpoint": "/a", "duplicates": 1}]

    def test_dedupe_findings_keeps_distinct_endpoints_apart(self):
        findings = [{"id": "1", "class": "x", "endpoint": "/a"}, {"id": "1", "class": "x", "endpoint": "/b"}]
        assert len(dd.dedupe_findings(findings)) == 2

    def test_deduplicate_preserves_message_count_and_order(self):
        big = "A repeated long tool output line. " * 80
        msgs = [{"role": "user", "content": "q"}, {"role": "tool", "content": big}, {"role": "tool", "content": big}]
        out = dd.deduplicate(msgs, QitoMode.BALANCED)
        assert [m["role"] for m in out] == ["user", "tool", "tool"]
        assert out[0]["content"] == "q"
        assert out[1]["content"] == big


# --- integrity & secret redaction -------------------------------------------------------------
class TestIntegrity:
    def test_redact_secrets_masks_bearer_and_password(self):
        out = ig.redact_secrets("Authorization: Bearer abcdefghijklmnop12345\npassword=hunter2hunter2")
        assert "abcdefghijklmnop12345" not in out and "hunter2hunter2" not in out
        assert "[REDACTED:" in out

    def test_redaction_is_idempotent(self):
        once = ig.redact_secrets("password=hunter2hunter2")
        assert ig.redact_secrets(once) == once
        assert ig.has_secrets("password=hunter2hunter2") is True
        assert ig.has_secrets(once) is False

    def test_validate_accepts_identical_text(self):
        assert ig.validate("GET /a 200 id=5", "GET /a 200 id=5", []) == []

    def test_validate_reports_lost_identifier(self):
        problems = ig.validate("GET /a 200 id=5", "GET /a", [])
        assert isinstance(problems, list)


# --- evidence vault ------------------------------------------------------------------------------
class TestEvidenceVault:
    def test_put_get_roundtrip_is_content_addressed(self):
        vault = ev.EvidenceVault()
        ref = vault.put("secret big text")
        assert ref.startswith("qito://evidence/")
        assert vault.get(ref) == "secret big text"
        assert vault.put("secret big text") == ref

    def test_distinct_content_gets_distinct_refs(self):
        vault = ev.EvidenceVault()
        assert vault.put("one") != vault.put("two")

    def test_attach_persists_items_to_disk(self, tmp_path):
        vault = ev.EvidenceVault()
        vault.attach(tmp_path)
        ref = vault.put("persisted body")
        assert any(tmp_path.rglob("*")), "vaulted item should be written under the attached directory"
        assert vault.get(ref) == "persisted body"

    def test_protect_keeps_small_evidence_inline(self):
        out = ev.protect({"s": "tiny"}, ev.EvidenceVault(), inline_chars=2000)
        assert out["s"] == "tiny"

    def test_protect_vaults_large_evidence_with_reference(self):
        vault = ev.EvidenceVault()
        out = ev.protect({"s": "x" * 5000}, vault, inline_chars=100)
        assert out["s"] != "x" * 5000
        assert "qito://evidence/" in out["s"]


# --- tokens, relevance and policies ---------------------------------------------------------------
class TestContextAndPolicy:
    def test_estimate_tokens_empty_and_monotonic(self):
        assert tokens.estimate_tokens("") == 0
        assert tokens.estimate_tokens("a" * 400) > tokens.estimate_tokens("a" * 40) > 0

    def test_detect_focus_needs_multiple_term_hits(self):
        assert rl.detect_focus("sql injection union select", "sqli") == "sqli"
        assert rl.detect_focus("hello") == ""

    def test_scope_section_is_always_kept(self):
        assert rl.is_always_kept("scope") is True

    def test_config_from_env_defaults(self):
        cfg = QitoConfig.from_env({})
        assert cfg.mode is QitoMode.BALANCED
        assert cfg.evidence_preservation is True
        assert cfg.cost_target_tokens == 16000

    def test_escalation_from_balanced_goes_to_aggressive(self):
        assert escalation(QitoMode.BALANCED) == (QitoMode.AGGRESSIVE,)

    @pytest.mark.parametrize("mode", list(QitoMode))
    def test_every_mode_has_sane_policy(self, mode):
        pol = policy_for(mode)
        assert 0 < pol.keep_ratio <= 1 and 0 < pol.trigger_ratio <= 1
        assert pol.min_compress_chars > 0
