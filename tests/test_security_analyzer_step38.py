"""Regression coverage for the local service's defensive boundaries."""
from pathlib import Path
from unittest.mock import Mock

import pytest

from browser.security.audit import main as audit_main
from qito.compression import semantic
from qito.server import _Handler
from security_analyzer import cli
from security_analyzer.core.egress import pick_free_loopback_port


def test_relay_validates_metadata_before_emitting_headers():
    handler = Mock(request_version="HTTP/1.1")
    response = Mock(status=200, length=0)
    response.getheaders.return_value = [
        ("Content-Type", "application/json"),
        ("Connection", "keep-alive"),
        ("Invalid Header", "invalid"),
        ("X-Invalid-Value", "contains\x00control"),
        ("X-Multiline", "not a single line\n"),
        ("X-Request-Id", "valid-123"),
    ]
    response.read1.return_value = b""
    _Handler._relay(handler, response)
    handler.send_response_only.assert_called_once_with(200)
    assert [call.args for call in handler.send_header.call_args_list] == [
        ("Content-Type", "application/json"),
        ("X-Request-Id", "valid-123"),
        ("Transfer-Encoding", "chunked"),
        ("Connection", "close"),
    ]


def test_code_classifier_limits_regex_candidate_length(monkeypatch):
    original = semantic._is_code_line

    def match(line):
        assert len(line) <= semantic._MAX_CODE_LINE_CHARS
        return original(line)

    monkeypatch.setattr(semantic, "_is_code_line", match)
    assert semantic.looks_like_code("import sys\nimport os\nimport json\n" + "a" * 10000)
    assert not semantic.looks_like_code("a" * 10000 + "\nb\nc")


@pytest.mark.parametrize("lines", [
    ["async def run(task):", "from\tcollections\timport Counter", "return result;"],
    ["export default function run() {", "const result = run();", "} else {"],
    ["package main", "func (r Receiver) Run() {", "if (ready) {"],
    ["for item in items; do", "if (ready)", "done"],
])
def test_code_classifier_retains_common_language_cues(lines):
    assert semantic.looks_like_code("\n".join(lines))


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.1"])  # noqa: S104
def test_port_allocator_rejects_non_loopback(host):
    with pytest.raises(ValueError, match="loopback"):
        pick_free_loopback_port(host)


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "127.0.0.2", "::1"])
def test_port_allocator_accepts_loopback_addresses(host):
    if host == "::1":
        import socket
        try:
            socket.socket(socket.AF_INET6, socket.SOCK_STREAM).close()
        except OSError:
            pytest.skip("IPv6 is not supported in this environment")
    assert 0 < pick_free_loopback_port(host) < 65536


def test_secret_audit_output_does_not_print_path(tmp_path: Path, capsys):
    report = tmp_path / "example-private-filename.txt"
    report.write_text("example configuration: api_key=" + "s" * 24, encoding="utf-8")
    assert audit_main([str(report)]) == 1
    message = capsys.readouterr().err
    assert "1 file" in message
    assert str(report) not in message and report.name not in message


def test_retention_audit_omits_absolute_paths(tmp_path: Path):
    import json
    import os
    import time

    from security_analyzer.core.retention import cleanup_expired

    output = tmp_path / "private-output"
    scan_dir = output / "example-run"
    scan_dir.mkdir(parents=True)
    state = scan_dir / "scan_state.json"
    state.write_text("{}", encoding="utf-8")
    past = time.time() - 3 * 86400
    os.utime(state, (past, past))
    result = cleanup_expired(output, tmp_path / "private-secrets", 1)
    audit = Path(result["audit_log"])
    row = json.loads(audit.read_text(encoding="utf-8"))
    assert row["area"] == "output" and "path" not in row
    if os.name == "posix":
        assert audit.stat().st_mode & 0o777 == 0o600


def test_cleanup_cli_reports_counts_without_paths(monkeypatch, capsys, tmp_path: Path):
    from security_analyzer.core import retention

    monkeypatch.setattr(retention, "cleanup_expired", lambda *args, **kwargs: {
        "executed": False,
        "max_age_days": 1,
        "candidate_scans": ["private-scan-name"],
        "affected_paths": [str(tmp_path / "private-output" / "scan")],
        "audit_log": str(tmp_path / "private-output" / "retention_audit.jsonl"),
    })
    assert cli.main([
        "cleanup", "--older-than-days", "1",
        "--output-root", str(tmp_path / "private-output"),
    ]) == 0
    output = capsys.readouterr().out
    assert "candidate_count" in output and "affected_count" in output
    assert "private-scan-name" not in output
    assert str(tmp_path) not in output and "audit_log" not in output
