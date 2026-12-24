"""Command routing, native init and failure reasons."""
from __future__ import annotations

import argparse

import pytest

from security_analyzer import cli
from security_analyzer.main import _report_missing_tools


def test_every_parser_command_is_routed():
    parser = cli.build_parser()
    action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert set(action.choices) <= cli._COMMANDS


@pytest.mark.parametrize("command", ["fix", "apply", "init", "status"])
def test_command_is_not_treated_as_target(command):
    assert cli._normalize_argv([command])[0] == command


def test_bare_url_still_scans():
    assert cli._normalize_argv(["https://example.com"]) == ["attack", "--target", "https://example.com"]


def test_native_init_writes_config_without_template(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code = cli.main([
        "init", "--target", "https://example.com", "--yes", "--subdomains", "no",
        "--mode", "quick", "--non-interactive",
    ])
    assert code == 0
    assert (tmp_path / "config" / "scope.yaml").is_file()
    assert (tmp_path / ".env").is_file()


def test_failure_reason_is_printed(capsys):
    assert cli._explain_exit(1, {"error": "boom"}) == 1
    assert "Reason: boom" in capsys.readouterr().err


def test_missing_tools_are_listed(capsys):
    _report_missing_tools({"ready": False, "missing_required": ["nuclei"]})
    assert "nuclei" in capsys.readouterr().err
