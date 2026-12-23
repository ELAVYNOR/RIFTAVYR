"""Security Analyzer step 35: CLI argument helpers and viewer email-verification state.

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

import argparse  # noqa: E402
import json  # noqa: E402
import stat  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402

from security_analyzer.agent_engine.interface import cli_args  # noqa: E402
from security_analyzer.agent_engine.interface.viewer import auth  # noqa: E402


# --- CLI argument helpers --------------------------------------------------------------------------------------
class TestCliArgHelpers:
    @pytest.mark.parametrize("raw,expected", [("1.5", 1.5), ("10", 10.0)])
    def test_positive_budget_accepts(self, raw, expected):
        assert cli_args._positive_budget(raw) == expected

    @pytest.mark.parametrize("raw", ["0", "-1", "nan", "inf", "abc", ""])
    def test_positive_budget_rejects(self, raw):
        with pytest.raises(argparse.ArgumentTypeError):
            cli_args._positive_budget(raw)

    @pytest.mark.parametrize("raw", ["0", "-3", "1.5", "x"])
    def test_positive_int_rejects(self, raw):
        with pytest.raises(argparse.ArgumentTypeError):
            cli_args._positive_int(raw)

    def test_positive_int_accepts(self):
        assert cli_args._positive_int("7") == 7

    def test_parse_skill_names_dedups_and_trims(self):
        assert cli_args.parse_skill_names(" a, b ,,a,c") == ["a", "b", "c"]
        assert cli_args.parse_skill_names(None) == [] == cli_args.parse_skill_names("")

    def test_fail_on_severities_are_ordered_most_severe_first(self):
        assert cli_args.FAIL_ON_SEVERITIES[0] == "critical" and cli_args.FAIL_ON_SEVERITIES[-1] == "info"

    def test_get_version_never_raises(self, monkeypatch):
        import importlib.metadata as md
        monkeypatch.setattr(md, "version", lambda name: (_ for _ in ()).throw(md.PackageNotFoundError(name)))
        assert cli_args.get_version() == "unknown"

    def test_terminal_attached_false_for_dumb_term_and_non_tty(self, monkeypatch):
        monkeypatch.setenv("TERM", "dumb")
        assert cli_args.terminal_attached() is False
        monkeypatch.setenv("TERM", "xterm")
        monkeypatch.setattr("sys.stdin", type("S", (), {"isatty": lambda self: False})())
        assert cli_args.terminal_attached() is False

    def test_resume_error_is_value_error(self):
        assert issubclass(cli_args.ResumeError, ValueError)

    def test_resume_message_without_runs(self, monkeypatch):
        monkeypatch.setattr(cli_args, "list_run_summaries", lambda: [])
        assert "There are no runs" in cli_args.resume_run_list_message("Lead.")

    def test_resume_message_lists_runs(self, monkeypatch):
        run = argparse.Namespace(run_name="r1", status="done", started_at="2026-01-01T00:00:00+00:00", target="t.test")
        monkeypatch.setattr(cli_args, "list_run_summaries", lambda: [run])
        msg = cli_args.resume_run_list_message("Lead.")
        assert "r1" in msg and "done" in msg and "t.test" in msg

    def test_load_resume_state_missing_run_is_reported(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cli_args, "run_dir_for", lambda name: tmp_path / name)
        with pytest.raises(cli_args.ResumeError, match="no such run"):
            cli_args.load_resume_state(argparse.Namespace(resume="ghost"))


# --- viewer auth (local state only, no network) ---------------------------------------------------------
@pytest.fixture
def auth_file(tmp_path, monkeypatch):
    path = tmp_path / "home" / "viewer-auth.json"
    monkeypatch.setattr(auth, "AUTH_PATH", path)
    return path


class TestViewerAuthState:
    def test_missing_or_corrupt_state_is_unverified(self, auth_file):
        assert auth.read_auth() is None and auth.is_verified() is False
        auth_file.parent.mkdir(parents=True)
        auth_file.write_text("{nope")
        assert auth.read_auth() is None
        auth_file.write_text("[]")
        assert auth.read_auth() is None
        auth_file.write_text(json.dumps({"email": "a@b.test", "token": ""}))
        assert auth.read_auth() is None

    def test_write_read_round_trip_with_private_permissions(self, auth_file):
        future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
        auth.write_auth("a@b.test", "tok", future)
        assert auth.read_auth()["email"] == "a@b.test" and auth.is_verified() is True
        assert stat.S_IMODE(auth_file.stat().st_mode) & 0o077 == 0

    def test_expired_token_is_not_verified(self, auth_file):
        auth.write_auth("a@b.test", "tok", (datetime.now(UTC) - timedelta(seconds=5)).isoformat())
        assert auth.is_verified() is False

    @pytest.mark.parametrize("raw", ["", "garbage", None])
    def test_unparseable_expiry_fails_closed(self, auth_file, raw):
        auth_file.parent.mkdir(parents=True, exist_ok=True)
        auth_file.write_text(json.dumps({"email": "a@b.test", "token": "t", "verified_at": raw}))
        assert auth.is_verified() is False

    def test_forget_removes_record_and_is_idempotent(self, auth_file):
        auth.write_auth("a@b.test", "tok", "2999-01-01T00:00:00Z")
        auth.forget()
        auth.forget()
        assert not auth_file.exists()

    def test_parse_expiry_formats(self):
        assert auth.parse_expiry(0) == datetime(1970, 1, 1, tzinfo=UTC)
        assert auth.parse_expiry("0") == datetime(1970, 1, 1, tzinfo=UTC)
        assert auth.parse_expiry("2030-01-01T00:00:00Z") == datetime(2030, 1, 1, tzinfo=UTC)
        assert auth.parse_expiry("2030-01-01T00:00:00").tzinfo is UTC
        assert auth.parse_expiry(True) is None
        assert auth.parse_expiry(1e30) is None
        assert auth.parse_expiry(["x"]) is None
