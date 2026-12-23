"""Security Analyzer step 34: durable artifact records, abandoned-workspace detection and execution-history projections.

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
import json  # noqa: E402

from security_analyzer.runtime.durability import artifact_recovery as ar  # noqa: E402
from security_analyzer.ui import execution_history as eh  # noqa: E402


class Ws:
    scan_id = "scan-d"

    def __init__(self, root, json_files=None):
        self.root = root
        self.json_files = json_files or {}

    def resolve_path(self, rel):
        return self.root / rel if rel not in (".", "") else self.root

    def file_sha256(self, rel):
        return hashlib.sha256(self.resolve_path(rel).read_bytes()).hexdigest()

    def read_json(self, rel):
        if rel not in self.json_files:
            raise FileNotFoundError(rel)
        return self.json_files[rel]


class Ledger:
    def __init__(self, rows):
        self.rows = rows

    def row(self, task_id):
        if task_id == "boom":
            raise RuntimeError("ledger down")
        return self.rows.get(task_id)


# --- per-agent artifact records -----------------------------------------------------------------------------
class TestArtifactRecords:
    def make(self, tmp_path, body=b"data"):
        (tmp_path / "out.txt").write_bytes(body)
        ws = Ws(tmp_path)
        rec = ar.build_agent_artifact_record(ws, relative_path="out.txt", producing_agent="a1",
                                             stage_id="s", execution_id="e", task_id="t")
        return ws, rec

    def test_record_is_content_addressed_and_verifies(self, tmp_path):
        ws, rec = self.make(tmp_path)
        assert rec["sha256"] == hashlib.sha256(b"data").hexdigest()
        assert rec["artifact_id"].startswith("art_") and rec["schema_version"] == ar.SCHEMA_VERSION
        assert ar.verify_agent_artifact(ws, rec) == []

    def test_artifact_id_is_deterministic_and_content_sensitive(self, tmp_path):
        _, a = self.make(tmp_path)
        _, b = self.make(tmp_path)
        _, c = self.make(tmp_path, b"other")
        assert a["artifact_id"] == b["artifact_id"] != c["artifact_id"]

    def test_tampering_is_detected(self, tmp_path):
        ws, rec = self.make(tmp_path)
        (tmp_path / "out.txt").write_bytes(b"tampered")
        assert any("sha256 mismatch" in p for p in ar.verify_agent_artifact(ws, rec))

    def test_missing_symlinked_and_bad_schema_are_reported(self, tmp_path):
        ws, rec = self.make(tmp_path)
        (tmp_path / "link.txt").symlink_to(tmp_path / "out.txt")
        link_rec = {**rec, "path": "link.txt"}
        assert "artifact file missing" in ar.verify_agent_artifact(ws, link_rec)
        assert "artifact file missing" in ar.verify_agent_artifact(ws, {**rec, "path": "nope.txt"})
        problems = ar.verify_agent_artifact(ws, {**rec, "schema_version": "0", "producing_agent": ""})
        assert "unsupported artifact schema_version" in problems and "missing producing_agent" in problems


class TestAbandonedWorkspaces:
    def test_no_agents_dir(self, tmp_path):
        assert ar.detect_abandoned_workspaces(Ws(tmp_path), Ledger({})) == []

    def test_detects_missing_and_running_but_not_terminal_or_sealed(self, tmp_path):
        agents = tmp_path / ar.AGENTS_DIR_NAME
        for name in ("a__t_none", "a__t_run", "a__t_done", "a__t_sealed", "a__boom"):
            (agents / name).mkdir(parents=True)
        (agents / "a__t_sealed" / ar.SEALED_MARKER).write_text("{}")
        (agents / "stray.txt").write_text("x")
        ledger = Ledger({"t_run": {"state": "RUNNING"}, "t_done": {"state": "completed"}, "t_sealed": None})
        found = {r["task_id"]: r["reason"] for r in ar.detect_abandoned_workspaces(Ws(tmp_path), ledger)}
        assert found == {"t_none": "no ledger record",
                         "t_run": "ledger shows running with no terminal result",
                         "boom": "no ledger record"}


# --- execution-history projections ---------------------------------------------------------------------------
class TestExecutionHistory:
    def write(self, tmp_path, lines):
        p = tmp_path / "agent_runtime" / "tool_history.jsonl"
        p.parent.mkdir(parents=True)
        p.write_bytes(b"\n".join(lines) + b"\n")
        return Ws(tmp_path)

    def test_sensitive_keys_are_dropped_and_bad_lines_skipped(self, tmp_path):
        ws = self.write(tmp_path, [
            json.dumps({"tool": "nmap", "arguments": "-sV", "Token": "t", "password": "p", "ok": 1}).encode(),
            b"{broken", b"[1,2]", b"\xff\xfe",
        ])
        assert eh.read_tool_execution_history(ws) == ({"tool": "nmap", "ok": 1},)

    def test_limit_keeps_latest_rows(self, tmp_path):
        ws = self.write(tmp_path, [json.dumps({"n": i}).encode() for i in range(5)])
        assert [r["n"] for r in eh.read_tool_execution_history(ws, limit=2)] == [3, 4]

    def test_missing_file_and_oversized_file(self, tmp_path, monkeypatch):
        assert eh.read_tool_execution_history(Ws(tmp_path)) == ()
        ws = self.write(tmp_path, [b'{"a":1}'])
        monkeypatch.setattr(eh, "_MAX_FILE_BYTES", 1)
        assert eh.read_tool_execution_history(ws) == ()

    @pytest.mark.parametrize("limit", [0, 501, True, "5"])
    def test_limit_validation(self, tmp_path, limit):
        with pytest.raises(ValueError):
            eh.read_tool_execution_history(Ws(tmp_path), limit=limit)
        with pytest.raises(ValueError):
            eh.read_persisted_runtime_sessions(Ws(tmp_path), limit=limit)

    def test_runtime_sessions_expose_only_safe_fields(self):
        class SM:
            def list(self):
                return [{"session_id": "s", "status": "ok", "env": {"KEY": "v"}, "exit_code": 0}]
        (row,) = eh.read_runtime_sessions(SM())
        assert row["session_id"] == "s" and "env" not in row
        assert eh.read_runtime_sessions(None) == ()

    def test_persisted_sessions_require_matching_scan(self, tmp_path):
        good = {"scan_id": "scan-d", "sessions": [{"session_id": "s", "secret": "x"}, "junk"]}
        (row,) = eh.read_persisted_runtime_sessions(Ws(tmp_path, {"runtime/sessions.json": good}))
        assert row["session_id"] == "s" and "secret" not in row
        bad = {"scan_id": "other", "sessions": []}
        assert eh.read_persisted_runtime_sessions(Ws(tmp_path, {"runtime/sessions.json": bad})) == ()
        assert eh.read_persisted_runtime_sessions(Ws(tmp_path)) == ()

    def test_active_tool_executions_projection(self):
        events = [
            {"event_type": "tool_started", "task_id": "t", "agent_id": "a", "details": {"invocation_id": "i1", "tool_name": "nmap"}},
            {"event_type": "tool_started", "details": {"invocation_id": "i2"}},
            "junk", {"event_type": "tool_started"},
        ]
        rows = eh.active_tool_executions(events)
        assert {r["invocation_id"] for r in rows} == {"i1", "i2"}
        assert next(r for r in rows if r["invocation_id"] == "i1")["tool_name"] == "nmap"
