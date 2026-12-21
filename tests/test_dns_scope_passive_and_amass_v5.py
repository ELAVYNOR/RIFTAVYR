from types import SimpleNamespace

import dns.resolver

from security_analyzer.discovery import domain_enumeration
from security_analyzer.runtime import tool_schemas
from security_analyzer.scanners import dns_infrastructure_scanner


class _FakeAnswer:
    rrset = True

    def __iter__(self):
        return iter([SimpleNamespace(to_text=lambda: "203.0.113.10")])


class _FakeResolver:
    def __init__(self):
        self.timeout = None
        self.lifetime = None

    def resolve(self, *args, **kwargs):
        return _FakeAnswer()


def test_dns_metadata_resolution_does_not_apply_active_scope(monkeypatch):
    monkeypatch.setattr(dns.resolver, "Resolver", _FakeResolver)

    class RejectEveryHost:
        def evaluate_url(self, *args, **kwargs):
            raise AssertionError("passive DNS metadata must not invoke active scope validation")

    ips, error = dns_infrastructure_scanner._resolve_scoped_host(
        "dependency.example", RejectEveryHost(),
    )
    assert ips == ["203.0.113.10"]
    assert error == ""


def test_amass_v5_exports_names_from_persistent_database(monkeypatch):
    monkeypatch.setattr(tool_schemas, "amass_is_legacy", lambda _binary: False)

    class FakeClient:
        def __init__(self):
            self.calls = []

        def run(self, tool, target, options=None, **kwargs):
            self.calls.append((tool, target, options or {}, kwargs))
            if tool == "amass":
                return SimpleNamespace(ok=True, stdout="Session Scope", reason="", exit_code=0)
            return SimpleNamespace(
                ok=True,
                stdout="www.example.com\napi.example.com\n",
                reason="",
                exit_code=0,
            )

    client = FakeClient()
    ok, hosts, reason = domain_enumeration._run_amass(
        "example.com", 1200, client=client,
    )

    assert ok is True
    assert hosts == ["api.example.com", "www.example.com"]
    assert reason == ""
    assert [call[0] for call in client.calls] == ["amass", "amass-db"]
    assert client.calls[0][2]["database_dir"] == "agent_runtime/amass_db"
    assert client.calls[0][3]["strategy_id"] == "domain-enumeration:amass-v5-enum-v1"
    assert client.calls[1][3]["strategy_id"] == "domain-enumeration:amass-v5-db-v1"


def test_amass_v5_builder_uses_subs_and_rejects_paths_outside_workspace():
    spec = next(spec for spec in tool_schemas.default_tool_specs() if spec.name == "amass-db")
    command = spec.command_builder(
        "amass", "https://example.com/",
        {"database_dir": "agent_runtime/amass_db"}, None, {},
    )
    assert command == [
        "amass", "subs", "-names", "-d", "example.com", "-dir", "agent_runtime/amass_db",
    ]
    try:
        spec.command_builder(
            "amass", "https://example.com/",
            {"database_dir": "../../outside"}, None, {},
        )
    except ValueError as exc:
        assert "inside the scan workspace" in str(exc)
    else:
        raise AssertionError("path traversal must be rejected")


def test_amass_v5_uses_enumeration_output_when_database_export_is_empty(monkeypatch):
    monkeypatch.setattr(tool_schemas, "amass_is_legacy", lambda _binary: False)

    class FakeClient:
        def run(self, tool, target, options=None, **kwargs):
            if tool == "amass":
                return SimpleNamespace(
                    ok=True, stdout="www.example.com\n", reason="", exit_code=0,
                )
            return SimpleNamespace(ok=True, stdout="", reason="", exit_code=0)

    ok, hosts, reason = domain_enumeration._run_amass(
        "example.com", 1200, client=FakeClient(),
    )

    assert ok is True
    assert hosts == ["www.example.com"]
    assert reason == ""
