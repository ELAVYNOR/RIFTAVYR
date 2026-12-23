"""QITO step 7: governance ledger, provider adapter, receipts, benchmark and the public API contract.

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

from qito import benchmark as bench  # noqa: E402
from qito import governance as gov  # noqa: E402
from qito import receipt  # noqa: E402
from qito.api import QITO, shared_controller  # noqa: E402
from qito.provider_adapter import detect_provider, normalize_provider  # noqa: E402


@pytest.fixture
def ledger(tmp_path):
    return {"root": tmp_path, "scan_id": "scan-1", "db_path": tmp_path / "usage.db"}


# --- governance: usage ledger --------------------------------------------------------------------
class TestUsageLedger:
    def test_empty_ledger_has_zero_spend(self, ledger):
        assert gov.total_spend(**ledger) == 0.0

    def test_record_usage_accumulates_cost_and_tokens(self, ledger):
        gov.record_usage(0.25, input_tokens=10, output_tokens=5, **ledger)
        gov.record_usage(0.75, input_tokens=1, output_tokens=2, **ledger)
        totals = gov.usage_totals(**ledger)
        assert totals["calls"] == 2
        assert totals["cost_usd"] == pytest.approx(1.0)
        assert totals["input_tokens"] == 11 and totals["output_tokens"] == 7
        assert totals["unpriced_calls"] == 0

    def test_scans_are_isolated(self, ledger):
        gov.record_usage(1.0, **ledger)
        other = dict(ledger, scan_id="scan-2")
        assert gov.total_spend(**other) == 0.0

    @pytest.mark.parametrize("bad", [-1, "abc", float("nan"), float("inf")])
    def test_invalid_cost_is_rejected(self, ledger, bad):
        with pytest.raises(ValueError, match="finite and non-negative"):
            gov.record_usage(bad, **ledger)
        assert gov.usage_totals(**ledger)["calls"] == 0

    def test_ledger_persists_across_connections(self, ledger):
        gov.record_usage(0.5, **ledger)
        assert gov.total_spend(**ledger) == pytest.approx(0.5)

    def test_project_root_honours_environment_override(self, tmp_path, monkeypatch):
        (tmp_path / "config").mkdir()
        (tmp_path / "config" / "settings.yaml").write_text("assessment: {}\n", encoding="utf-8")
        monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
        assert gov.project_root() == tmp_path.resolve()

    def test_explicit_root_must_be_a_directory(self, tmp_path):
        with pytest.raises(gov.AIUsageError, match="not a directory"):
            gov.project_root(tmp_path / "missing")


# --- provider adapter ------------------------------------------------------------------------------
class TestProviderAdapter:
    @pytest.mark.parametrize(
        "provider,model,expected",
        [("OpenAI", "", "openai"), (None, "claude-3-5-sonnet", "anthropic"), (None, "gemini-1.5-pro", "gemini")],
    )
    def test_normalize_provider(self, provider, model, expected):
        assert normalize_provider(provider, model) == expected

    def test_detect_provider_from_model_names(self):
        assert detect_provider("gpt-4o") == "openai"
        assert detect_provider("gemini-1.5-pro") == "gemini"


# --- receipts ----------------------------------------------------------------------------------------
class TestReceipts:
    def test_fingerprint_is_stable_and_content_sensitive(self):
        a = [{"role": "user", "content": "hi"}]
        assert receipt.fingerprint(a) == receipt.fingerprint([{"role": "user", "content": "hi"}])
        assert receipt.fingerprint(a) != receipt.fingerprint([{"role": "user", "content": "ho"}])

    def test_garbage_token_does_not_verify(self):
        assert receipt.verify_token("garbage", application="app") is None

    def test_controller_rejects_garbage_receipt(self):
        assert QITO().verify_receipt("garbage", application="a") in (None, False)

    def test_receipt_store_find_output_misses_unknown_fingerprint(self):
        assert receipt.ReceiptStore().find_output("nope", "app") is None


# --- benchmark and public API ---------------------------------------------------------------------
class TestBenchmarkAndApi:
    def test_benchmark_reports_counts_and_neutral_ratio_without_compression_gain(self):
        out = bench.benchmark(["hello world " * 50, "other text " * 40])
        assert out["requests"] == 2
        assert out["input_tokens_before"] > 0
        assert out["compression_ratio"] <= 1.0

    def test_shared_controller_is_process_singleton(self):
        assert shared_controller() is shared_controller()

    def test_new_controller_has_no_transports(self):
        assert QITO().transport_names() == []
