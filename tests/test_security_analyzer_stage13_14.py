from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import requests

from security_analyzer.scanners.header_exposure_scanner import (
    _add_grouped_finding,
    _fetch_for_review,
    _redirect_request_key,
)
from security_analyzer.scanners import tls_posture_scanner


def test_header_review_redirects_are_cycle_detected_without_a_hop_ceiling():
    class Client:
        def __init__(self):
            self.requested = []

        def get(self, url, **_kwargs):
            self.requested.append(url)
            response = requests.Response()
            response.status_code = 302
            count = len(self.requested)
            response.headers["Location"] = f"/next/{count}" if count <= 7 else "/next/3"
            response.url = url
            return response

    class Scope:
        def evaluate_url(self, url, *, check_dns):
            return SimpleNamespace(allowed=True, normalized_url=url)

    client = Client()
    ctx = SimpleNamespace(scope_engine=Scope(), config={})

    response, external = _fetch_for_review(
        ctx, client, "https://example.test/start", "security_review", {},
    )

    assert external is None
    assert response.status_code == 302
    assert len(client.requested) > 5


def test_header_review_redirect_key_ignores_fragment_and_default_port():
    assert _redirect_request_key("https://EXAMPLE.test:443/a#one") == (
        _redirect_request_key("https://example.test/a#two")
    )
    assert _redirect_request_key("https://example.test/a?x=1") != (
        _redirect_request_key("https://example.test/a?x=2")
    )


def test_grouped_header_findings_preserve_all_affected_urls():
    groups = {}
    for index in range(40):
        _add_grouped_finding(groups, {
            "category": "missing_csp",
            "severity": "MEDIUM",
            "url": f"https://example.test/path/{index}",
        })
    finding = next(iter(groups.values()))
    assert finding["affected_count"] == 40
    assert len(finding["affected_urls"]) == 40


def test_tls_handshake_failure_is_not_reused_as_completed_cached_evidence(tmp_path):
    import json

    from security_analyzer.core.workspace import WorkspaceManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    workspace.append_jsonl("analysis/tls_posture_results.jsonl", {
        "scan_id": workspace.scan_id,
        "stage_id": "online_security_checks",
        "result": {
            "url": "https://example.test/",
            "certificate_valid": None,
            "certificate_error": "Connection timed out",
        },
    })

    rows = [
        json.loads(line)
        for line in workspace.resolve_path("analysis/tls_posture_results.jsonl").read_text().splitlines()
    ]
    result = rows[0]["result"]
    assert tls_posture_scanner._is_reusable_tls_result(result) is False
    assert tls_posture_scanner._is_reusable_tls_result({
        "certificate_valid": False,
        "testssl_status": "completed",
    }) is True
    assert tls_posture_scanner._is_reusable_tls_result({
        "certificate_valid": True,
        "testssl_status": "failed",
        "testssl_error": "tool timeout",
    }) is False


def test_testssl_wall_timeout_uses_configured_value_without_floor(monkeypatch, tmp_path):
    captured = {}

    class Proc:
        returncode = 0
        timed_out = False
        inactivity_timed_out = False
        cancelled = False
        output_truncated = False

    class Governor:
        def run_process(self, cmd, *, timeout_sec):
            captured["timeout_sec"] = timeout_sec
            output_index = cmd.index("--jsonfile") + 1
            Path(cmd[output_index]).write_text(
                '[{"id":"TLS1_2","severity":"OK","finding":"offered"}]',
                encoding="utf-8",
            )
            return Proc()

    monkeypatch.setattr(tls_posture_scanner, "scanner_binary", lambda _name: "/usr/bin/testssl.sh")
    monkeypatch.setattr(
        tls_posture_scanner, "_testssl_report_usable",
        lambda _items: (True, ""),
    )
    monkeypatch.setattr(tls_posture_scanner, "_map_testssl_findings", lambda *_args: [])

    findings, ok, error = tls_posture_scanner._run_testssl(
        "https://example.test/",
        proxy_url="http://127.0.0.1:8888",
        timeout_sec=12,
        governor=Governor(),
        existing_categories=set(),
    )

    assert ok is True
    assert error == ""
    assert findings == []
    assert captured["timeout_sec"] == 12.0


def test_wpscan_keeps_supported_enumeration_values_without_an_item_cap():
    from security_analyzer.runtime.tool_schemas import _wpscan, default_tool_specs

    enumeration = ["vp", "vt", "ap", "at", "cb", "dbe", "u", "m", "vp"]
    argv = _wpscan(
        "wpscan",
        "https://example.test/",
        {"enumerate": enumeration},
        None,
        {"max_command_timeout_sec": 3600},
    )

    assert argv[argv.index("--enumerate") + 1] == "vp,vt,ap,at,cb,dbe,u,m"
    specs = {spec.name: spec for spec in default_tool_specs()}
    assert "execution_timeout_sec" in specs["nikto"].option_keys
    assert "execution_timeout_sec" in specs["wpscan"].option_keys
