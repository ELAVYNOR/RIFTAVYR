from __future__ import annotations

from types import SimpleNamespace

from security_analyzer.tools.adapters import metasploit as stage


def test_stage_does_not_require_manual_metasploit_allowlists(monkeypatch):
    candidate = {
        "candidate_id": "candidate-1",
        "finding_id": "finding-1",
        "url": "https://app.example.test/vulnerable",
        "cves": ["CVE-2024-12345"],
        "service": "ExampleServer",
        "source_stages": ["nuclei_assessment"],
        "source_artifacts": ["analysis/nuclei_findings.json"],
        "evidence_refs": [],
        "auth_context_refs": [],
        "status": "PENDING",
        "reason": "",
    }
    captured = {}

    class Workspace:
        scan_id = "test-scan"

        def write_json_atomic(self, path, payload):
            captured["payload"] = payload

    class Scope:
        def enforce_url(self, url, check_dns=True):
            assert url == candidate["url"]

    class Context:
        workspace = Workspace()
        scope_engine = Scope()
        config = {
            "metasploit_enabled": True,
            "metasploit_non_destructive_only": True,
            "scanner_tools": {
                "require_egress_proxy": False,
                "allow_direct_network_tools": True,
            },
            "allow_direct_network_tools": True,
        }
        upstream_artifacts = {}

    monkeypatch.setattr(stage, "_collect_candidates", lambda ctx: ([candidate], 1))
    monkeypatch.setattr(stage, "_attach_service_context", lambda ctx, rows: None)
    monkeypatch.setattr(stage, "_burp_history", lambda ctx: ([], "not_configured"))
    monkeypatch.setattr(stage, "_attach_burp_context", lambda rows, history: 0)
    monkeypatch.setattr(stage, "resolve_binary", lambda name: ("/usr/bin/msfconsole", None))
    monkeypatch.setattr(
        stage, "discover_metasploit_modules",
        lambda *args, **kwargs: {
            "modules": ["exploit/multi/http/example_check"],
            "exit_code": 0,
            "timed_out": False,
        },
    )
    monkeypatch.setattr(
        stage, "inspect_metasploit_module",
        lambda *args, **kwargs: {
            "inspection_succeeded": True,
            "check_supported": True,
            "description": "ExampleServer CVE-2024-12345",
            "supports_proxy": False,
            "required_options": [],
        },
    )

    def fake_run(module, host, *, config, **kwargs):
        assert config["metasploit_approved_modules"] == [module]
        assert config["metasploit_approved_targets"] == [
            host, candidate["url"]
        ]
        return {
            "status": "SUCCESS",
            "exit_code": 0,
            "result": {
                "classification": "INCONCLUSIVE",
                "validation_id": "validation-1",
                "target": host,
                "port": 443,
                "mode": "native_authorized",
                "action": "check",
                "output_excerpt": "Check completed",
            },
            "metrics": {"duration_sec": 1},
        }

    monkeypatch.setattr(stage, "run_metasploit_module", fake_run)

    result = stage.run_metasploit_validation(
        Context(), SimpleNamespace(stage_id="metasploit_validation")
    )

    assert result.status.value == "SUCCESS"
    assert captured["payload"]["summary"]["attempted"] == 1
    assert captured["payload"]["validations"][0]["module"] == (
        "exploit/multi/http/example_check"
    )
