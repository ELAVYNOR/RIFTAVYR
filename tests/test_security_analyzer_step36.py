"""Security Analyzer step 36: redacted agent timeline and message readers.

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

from security_analyzer.ui import agent_timeline as tl  # noqa: E402


class Ws:
    scan_id = "scan-t"

    def __init__(self, root):
        self.root = root

    def resolve_path(self, rel):
        return self.root / rel


def write(tmp_path, name, rows):
    p = tmp_path / "agent_runtime" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"\n".join(r if isinstance(r, bytes) else json.dumps(r).encode() for r in rows) + b"\n")
    return Ws(tmp_path)


class TestSafeProjection:
    def test_sensitive_keys_are_redacted_case_and_dash_insensitively(self):
        out = tl._safe({"Authorization": "Bearer x", "Cookie": "s", "API_KEY": "k", "ok": "fine"})
        assert out["Authorization"] == out["Cookie"] == out["API_KEY"] == "[REDACTED]"
        assert out["ok"] == "fine"

    def test_set_cookie_header_is_redacted(self):
        for key in ("Set-Cookie", "set_cookie", "SET-COOKIE"):
            assert tl._safe({key: "sid=abc"})[key] == "[REDACTED]"

    def test_nested_redaction_and_depth_limit(self):
        assert tl._safe({"a": {"password": "p"}})["a"]["password"] == "[REDACTED]"
        deep = cur = {}
        for _ in range(8):
            cur["n"] = {}
            cur = cur["n"]
        assert "[MAX_DEPTH]" in json.dumps(tl._safe(deep))

    def test_collections_are_bounded(self):
        assert len(tl._safe(list(range(100)))) == 30
        assert len(tl._safe({str(i): i for i in range(100)})) == 30

    def test_unknown_types_are_omitted_not_serialized(self):
        assert tl._safe(object()) == "[OMITTED object]"
        assert tl._safe(None) is None and tl._safe(3) == 3

    def test_long_keys_are_truncated(self):
        assert len(next(iter(tl._safe({"k" * 200: 1})))) == 80


class TestReaders:
    def test_events_filtered_by_scan_and_redacted(self, tmp_path):
        ws = write(tmp_path, "events.jsonl", [
            {"scan_id": "scan-t", "event_type": "x", "token": "secret"},
            {"scan_id": "other", "event_type": "y"},
            b"{broken", b"[1]",
        ])
        (ev,) = tl.read_agent_timeline(ws)
        assert ev["event_type"] == "x" and ev["token"] == "[REDACTED]"

    def test_messages_content_is_redacted(self, tmp_path):
        ws = write(tmp_path, "messages.jsonl", [{"scan_id": "scan-t", "from": "a", "content": "private"}])
        (msg,) = tl.read_agent_messages(ws)
        assert msg["content"] == "[REDACTED]" and msg["from"] == "a"

    def test_limit_returns_most_recent(self, tmp_path):
        ws = write(tmp_path, "events.jsonl", [{"scan_id": "scan-t", "n": i} for i in range(6)])
        assert [e["n"] for e in tl.read_agent_timeline(ws, limit=2)] == [4, 5]

    @pytest.mark.parametrize("fn,bad", [
        ("read_agent_timeline", 0), ("read_agent_timeline", 1001), ("read_agent_timeline", True),
        ("read_agent_messages", 0), ("read_agent_messages", 501), ("read_agent_messages", "1"),
    ])
    def test_limit_validation(self, tmp_path, fn, bad):
        with pytest.raises(ValueError):
            getattr(tl, fn)(Ws(tmp_path), limit=bad)

    def test_missing_and_oversized_files_yield_nothing(self, tmp_path, monkeypatch):
        assert tl.read_agent_timeline(Ws(tmp_path)) == ()
        ws = write(tmp_path, "events.jsonl", [{"scan_id": "scan-t"}])
        monkeypatch.setattr(tl, "_MAX_FILE_BYTES", 1)
        assert tl.read_agent_timeline(ws) == () and tl.read_agent_messages(ws) == ()

    def test_oversized_line_is_skipped(self, tmp_path, monkeypatch):
        ws = write(tmp_path, "events.jsonl", [{"scan_id": "scan-t", "pad": "x" * 200}, {"scan_id": "scan-t", "ok": 1}])
        monkeypatch.setattr(tl, "_MAX_LINE_BYTES", 100)
        assert [e.get("ok") for e in tl.read_agent_timeline(ws)] == [1]
