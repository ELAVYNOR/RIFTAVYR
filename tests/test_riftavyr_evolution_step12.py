"""RIFTAVYR Evolution step 12: Go-Python worker protocol, strict ingestion and metrics.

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

import json  # noqa: E402

import worker  # noqa: E402
from evaluation import metrics  # noqa: E402
from ingest import result_ingestor as ri  # noqa: E402

REQ = {"version": "1.0", "request_id": "r1", "operation": "health_check", "payload": {}}


def line(**overrides):
    return json.dumps({**REQ, **overrides})


# --- Go <-> Python worker protocol --------------------------------------------------------------------
class TestWorkerProtocol:
    def test_valid_request_round_trips(self):
        assert worker.parse_strict_request(line())["request_id"] == "r1"

    @pytest.mark.parametrize("raw,match", [
        ("", "Empty request"),
        ("   ", "Empty request"),
        ("[]", "must be a JSON object"),
        ('{"version": "1.0"}', "Missing required request fields"),
    ])
    def test_malformed_requests_are_rejected(self, raw, match):
        with pytest.raises(ValueError, match=match):
            worker.parse_strict_request(raw)

    def test_unknown_fields_are_rejected(self):
        with pytest.raises(ValueError, match="Unknown request fields"):
            worker.parse_strict_request(line(extra=1))

    def test_wrong_protocol_version_is_rejected(self):
        with pytest.raises(ValueError, match="Unsupported protocol version"):
            worker.parse_strict_request(line(version="9.9"))

    @pytest.mark.parametrize("field,value,match", [
        ("request_id", "", "request_id"),
        ("request_id", 7, "request_id"),
        ("operation", " ", "operation"),
        ("payload", [], "payload"),
    ])
    def test_field_type_validation(self, field, value, match):
        with pytest.raises(ValueError, match=match):
            worker.parse_strict_request(line(**{field: value}))

    def test_duplicate_keys_are_rejected(self):
        with pytest.raises(ValueError):
            worker.parse_strict_request('{"version":"1.0","version":"1.0","request_id":"a","operation":"x","payload":{}}')

    def test_non_standard_constants_are_rejected(self):
        with pytest.raises(ValueError):
            worker.parse_strict_request('{"version":"1.0","request_id":"a","operation":"x","payload":{"v":NaN}}')

    def test_oversized_message_is_rejected(self):
        with pytest.raises(ValueError, match="exceeds max size"):
            worker.parse_strict_request(line(payload={"blob": "x" * (worker.MAX_MESSAGE_BYTES + 1)}))

    def test_health_check_lists_supported_operations(self):
        out = worker.handle_request(REQ)
        assert out["status"] == "ok" and out["request_id"] == "r1"
        assert out["result"]["worker_ready"] is True
        assert "analyze_observations" in out["result"]["supported_operations"]

    def test_unknown_operation_returns_structured_error(self):
        out = worker.handle_request({**REQ, "operation": "nope"})
        assert out["status"] == "error"
        assert out["error"]["code"] == "UNSUPPORTED_OPERATION"

    def test_every_response_echoes_request_id_and_version(self):
        out = worker.handle_request({**REQ, "request_id": "abc-123", "operation": "nope"})
        assert out["request_id"] == "abc-123" and out["version"] == worker.PROTOCOL_VERSION


# --- strict ingestion -------------------------------------------------------------------------------------
class TestStrictIngestion:
    @pytest.mark.parametrize("raw,match", [
        (b"{bad", "invalid JSON"),
        (b'{"a":1,"a":2}', "duplicate JSON key: a"),
        (b"NaN", "non-standard JSON constant"),
    ])
    def test_load_strict_json_rejects(self, raw, match):
        with pytest.raises(ri.IngestError, match=match):
            ri.load_strict_json(raw)

    def test_load_strict_json_accepts_str_and_bytes(self):
        assert ri.load_strict_json('{"a": 1}') == ri.load_strict_json(b'{"a": 1}') == {"a": 1}

    def test_scan_result_must_match_schema(self):
        with pytest.raises(ri.IngestError):
            ri.normalize_scan_result({"unexpected": True})

    def test_ground_truth_must_match_schema(self):
        with pytest.raises(ri.IngestError):
            ri.normalize_ground_truth([])

    def test_load_scan_result_file_rejects_missing_file(self, tmp_path):
        with pytest.raises((ri.IngestError, OSError)):
            ri.load_scan_result_file(tmp_path / "absent.json")


# --- metrics ------------------------------------------------------------------------------------------------
class TestMetrics:
    def test_ratio_handles_zero_denominator(self):
        assert metrics.ratio(1, 0) is None
        assert metrics.ratio(3, 4) == 0.75

    def test_classification_metrics_confusion_counts(self):
        out = metrics.classification_metrics(
            [True, True, False, False], [True, False, True, False],
            evidence_scores=[1, 1, 1, 1], runtime_ms=[1, 2, 3, 4], resource_units=[1, 1, 1, 1], completed=[True] * 4,
        )
        flat = json.dumps(out)
        assert out is not None and "precision" in flat and "recall" in flat
