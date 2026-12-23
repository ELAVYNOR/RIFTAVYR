"""Security Analyzer step 6: packet analysis, credential audit, directory gates and JWT audit.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_15_network_packet_analysis_and_credential_audit.py
- tests/test_18_directory_discovery_gates_and_commands.py
- tests/test_47_jwt_oauth_auth_audit.py
- tests/test_stage1_deep_verifier.py
- tests/test_step5_completion_driven.py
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


# ==========================================================================
# Source section 1/2: test_packet_analysis_no_pcap.py
# ==========================================================================
import ast  # noqa: E402

# ==========================================================================
# Source section 1/1: test_jwt_audit_safety__oauth_auditor.py
# ==========================================================================
# ============================================================================
# merged from test_jwt_audit_safety.py
# ============================================================================
import base64  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import struct  # noqa: E402
from types import SimpleNamespace  # noqa: E402

# ==========================================================================
# Source section 1/3: test_directory_discovery_partial_gate.py
# ==========================================================================
from types import SimpleNamespace as SimpleNamespace__18_directory_discovery_gat  # noqa: E402

from security_analyzer.authentication.token_refresher import audit_jwt_token  # noqa: E402

from riftavyr_audit.stage_watcher import BLOCKER, WARNING, _is_reusable_directory_partial, evaluate_stage  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageStatus  # noqa: E402
from security_analyzer.core.stages import packet_analysis, packet_capture  # noqa: E402
from security_analyzer.core.stages.packet_capture import _host_urls, capture_settings  # noqa: E402
from security_analyzer.core.stages.pcap_reader import summarize_pcap  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.discovery.directory_discovery import _load_wordlist  # noqa: E402
from security_analyzer.models.finding import Verdict  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_15_network_packet_analysis_and_credential_audit.py
# ============================================================================
STAGE = next(s for s in STAGE_DEFINITIONS if s.stage_id == "network_packet_analysis")


def _ctx(tmp_path, config=None):
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://a.test/")
    ws.write_json_atomic("discovery/subdomains.json", {"hosts": [{"hostname": "a.test", "url": "https://a.test/"}]})
    engine = ScopeEngine(ScopePolicy(allowed_domains=["a.test"], allowed_ports=[443], allowed_schemes=["https"]))
    cov = CoverageTracker(ws)
    ctx = SimpleNamespace(config=config or {"scope": {"check_dns": False}}, workspace=ws, target="https://a.test/",
                          scope_engine=engine, coverage=cov, resource_governor=None)
    return ctx, ws, cov


def _evaluate(ws, cov, res, tmp_path):
    return evaluate_stage(workspace=ws, stage_def=STAGE, result=res, started_wall=0.0, log_offset=0,
                          coverage_before=cov.snapshot(), coverage_after=cov.snapshot(), project_root=tmp_path)


def test_tshark_missing_is_disclosed_not_blocking(tmp_path, monkeypatch):
    ctx, ws, cov = _ctx(tmp_path, {"scope": {"check_dns": False}, "packet_capture": {"enabled": True, "wire_fallback": False}})
    monkeypatch.setattr(packet_capture.shutil, "which", lambda _n: None)
    res = packet_analysis.run_network_packet_analysis(ctx, STAGE)
    assert res.status == StageStatus.SKIPPED and "tshark is not installed" in res.summary
    issues = _evaluate(ws, cov, res, tmp_path)
    assert not [i for i in issues if i.severity in (BLOCKER, WARNING)]
    assert any(i.code == "STAGE_NOT_APPLICABLE_NO_INPUT" for i in issues)


def test_capture_disabled_is_disclosed(tmp_path):
    ctx, ws, cov = _ctx(tmp_path, {"scope": {"check_dns": False}, "packet_capture": {"enabled": False}})
    res = packet_analysis.run_network_packet_analysis(ctx, STAGE)
    assert res.status == StageStatus.SKIPPED and "disabled" in res.summary


def test_capture_duration_is_operator_configured_without_hidden_upper_clamp():
    cfg = packet_capture.capture_settings({"packet_capture": {"duration_sec": 99999, "interface": "eth0; id"}})
    assert cfg["duration_sec"] == 99999 and cfg["interface"] == "any"


def test_normalize_capture_permissions_repairs_foreign_owner_when_sudo_succeeds(tmp_path, monkeypatch):
    if os.geteuid() != 0:
        import pytest
        pytest.skip("requires root to simulate a root-owned capture inode")
    path = tmp_path / "auto_capture.pcapng"
    path.write_bytes(b"pcap-data")
    os.chown(path, 0, 0)
    real_uid, real_gid = os.getuid(), os.getgid()
    monkeypatch.setattr(packet_capture.os, "getuid", lambda: real_uid + 12345)
    monkeypatch.setattr(packet_capture.os, "getgid", lambda: real_gid + 12345)
    calls = []

    def fake_sudo(argv, **kwargs):
        calls.append(argv)
        os.chown(path, real_uid + 12345, real_gid + 12345)
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(packet_capture.subprocess, "run", fake_sudo)
    error = packet_capture._normalize_capture_permissions(path, sudo_path="/usr/bin/sudo")
    assert error is None
    assert path.stat().st_uid == real_uid + 12345
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert calls and calls[0][1:4] == ["-n", "chown", f"{real_uid + 12345}:{real_gid + 12345}"]


def test_normalize_capture_permissions_reports_foreign_owner_without_sudo(tmp_path, monkeypatch):
    path = tmp_path / "auto_capture.pcapng"
    path.write_bytes(b"pcap-data")
    real_uid = os.getuid()
    monkeypatch.setattr(packet_capture.os, "getuid", lambda: real_uid + 12345)
    monkeypatch.setattr(packet_capture.shutil, "which", lambda _name: None)
    error = packet_capture._normalize_capture_permissions(path, sudo_path=None)
    assert error and "owned by uid" in error


def test_sudo_capture_cleanup_uses_privileged_signal_when_parent_cannot_signal(monkeypatch):
    calls = []

    class _Proc:
        pid = 4321

        def poll(self):
            return None

        def send_signal(self, sig):
            raise PermissionError(13, "Permission denied")

        def wait(self, timeout=None):
            calls.append(("wait", timeout))
            return 0

    def _run(argv, **kwargs):
        calls.append(("run", argv))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(packet_capture.subprocess, "run", _run)
    warning = packet_capture._stop_tshark(_Proc(), "/usr/bin/sudo", 40)

    assert warning is None
    assert ("run", ["/usr/bin/sudo", "-n", "kill", "-SIGINT", "4321"]) in calls
    assert ("wait", 10) in calls


def test_capture_cleanup_permission_error_does_not_escape(monkeypatch):
    class _Proc:
        pid = 9876

        def __init__(self):
            self.wait_calls = 0

        def poll(self):
            return None

        def send_signal(self, sig):
            raise PermissionError(13, "Permission denied")

        def wait(self, timeout=None):
            self.wait_calls += 1
            if self.wait_calls == 1:
                raise packet_capture.subprocess.TimeoutExpired("tshark", timeout)
            return 0

    # No sudo path: the process is allowed to finish under tshark's own
    # configured duration, and cleanup remains non-fatal.
    proc = _Proc()
    warning = packet_capture._stop_tshark(proc, None, 40)
    assert warning is None
    assert proc.wait_calls == 2


def test_prepare_capture_output_creates_user_owned_private_file(tmp_path):
    path = tmp_path / "analysis" / "capture" / "auto_capture.pcapng"

    assert packet_capture._prepare_capture_output(path) is None
    metadata = path.stat()
    assert metadata.st_uid == os.getuid()
    assert stat.S_IMODE(metadata.st_mode) == 0o600
    assert packet_capture._normalize_capture_permissions(path) is None


def test_prepare_capture_output_rejects_symlink(tmp_path):
    target = tmp_path / "outside.pcapng"
    target.write_bytes(b"keep")
    path = tmp_path / "analysis" / "capture" / "auto_capture.pcapng"
    path.parent.mkdir(parents=True)
    path.symlink_to(target)

    reason = packet_capture._prepare_capture_output(path)
    assert reason and "symlink" in reason
    assert target.read_bytes() == b"keep"


# ==========================================================================
# Source section 2/2: test_stage_10_packet__20_credential.py
# ==========================================================================
from pathlib import Path  # noqa: E402

from security_analyzer.runtime.stage_tool_client import StageToolResult  # noqa: E402

from security_analyzer.core.orchestrator import ExecutionContext  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stages.credential_audit import summarize_credential_run  # noqa: E402
from security_analyzer.tools.adapters.credential_audit import CredentialAuditAdapter  # noqa: E402
from security_analyzer.tools.adapters.packet_analysis import PacketAnalysisAdapter  # noqa: E402


def _ctx__2(tmp_path: Path, config: dict | None = None) -> ExecutionContext:
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.com")
    engine = ScopeEngine(ScopePolicy(allowed_domains=["example.com"]))
    return ExecutionContext(
        target="https://example.com",
        workspace=workspace,
        scope_engine=engine,
        coverage=CoverageTracker(workspace),
        config=config or {},
    )


def _definition(stage_id: str):
    return next(item for item in STAGE_DEFINITIONS if item.stage_id == stage_id)


def test_adapters_are_bound_to_canonical_stage_ids():
    assert PacketAnalysisAdapter.stage_id == "network_packet_analysis"
    assert CredentialAuditAdapter.stage_id == "credential_security_audit"


def test_network_packet_analysis_is_skipped_without_supplied_pcap(tmp_path):
    # Hermetic: no supplied PCAP, automatic capture and the wire-metadata fallback both disabled.
    ctx = _ctx__2(tmp_path, {"packet_capture": {"enabled": False, "wire_fallback": False}})

    result = PacketAnalysisAdapter().run(ctx, _definition("network_packet_analysis"))

    assert result.status == StageStatus.SKIPPED
    assert "No PCAP supplied" in result.summary
    skipped_artifact = ctx.workspace.read_json("analysis/network_packet_analysis.json")
    assert skipped_artifact["status"] == "SKIPPED"
    assert skipped_artifact["reason"] == "no_pcap_available"


def test_network_packet_analysis_writes_artifact_for_successful_tshark(tmp_path, monkeypatch):
    ctx = _ctx__2(tmp_path, {"supplied_pcap_path": "captures/session.pcap"})
    capture = tmp_path / "captures" / "session.pcap"
    capture.parent.mkdir(parents=True, exist_ok=True)
    capture.write_bytes(b"\\xd4\\xc3\\xb2\\xa1" + b"\\x00" * 20)
    fake_client = SimpleNamespace(
        run=lambda tool, target, options=None, **kwargs: StageToolResult(
            True,
            "frame metadata",
            invocation_id="inv-tshark",
            executed_tool=tool,
            output_refs=("analysis/packet/session.txt",),
        )
    )
    monkeypatch.setattr(
        "security_analyzer.core.stages.packet_analysis.StageToolClient.from_context",
        classmethod(lambda cls, context, stage_id, **kwargs: fake_client),
    )

    result = PacketAnalysisAdapter().run(ctx, _definition("network_packet_analysis"))

    assert result.status == StageStatus.SUCCESS
    assert result.artifacts == ["analysis/network_packet_analysis.json"]
    payload = ctx.workspace.read_json("analysis/network_packet_analysis.json")
    assert payload["schema_version"] == "1.0"
    assert payload["scan_id"] == ctx.workspace.scan_id
    assert payload["stage_id"] == "network_packet_analysis"
    assert payload["status"] == "SUCCESS"
    assert payload["tools"]["tshark"]["status"] == "SUCCESS"
    assert payload["tools"]["tshark"]["invocation_id"] == "inv-tshark"
    # The supplied path itself must never be echoed into the artifact.
    assert payload["input"] == {"pcap_path": "[project-local capture/supplied file]"}


def test_network_packet_analysis_failed_tool_still_writes_governed_artifact(tmp_path, monkeypatch):
    ctx = _ctx__2(tmp_path, {"pcap_path": "captures/session.pcap"})
    capture = tmp_path / "captures" / "session.pcap"
    capture.parent.mkdir(parents=True, exist_ok=True)
    capture.write_bytes(b"\\xd4\\xc3\\xb2\\xa1" + b"\\x00" * 20)
    fake_client = SimpleNamespace(
        run=lambda tool, target, options=None, **kwargs: StageToolResult(
            False, "", "tshark binary not installed", "not_installed"
        )
    )
    monkeypatch.setattr(
        "security_analyzer.core.stages.packet_analysis.StageToolClient.from_context",
        classmethod(lambda cls, context, stage_id, **kwargs: fake_client),
    )

    result = PacketAnalysisAdapter().run(ctx, _definition("network_packet_analysis"))

    assert result.status == StageStatus.FAILED
    payload = ctx.workspace.read_json("analysis/network_packet_analysis.json")
    assert payload["status"] == "FAILED"
    assert payload["tools"]["tshark"]["status"] == "FAILED"


def test_credential_security_audit_is_skipped_without_approved_hash_inventory(tmp_path):
    ctx = _ctx__2(tmp_path)

    result = CredentialAuditAdapter().run(ctx, _definition("credential_security_audit"))

    assert result.status == StageStatus.SKIPPED
    assert "No approved hash inventory supplied" in result.summary


def test_credential_audit_missing_inventory_is_disclosed_and_non_blocking(tmp_path):
    ctx = _ctx__2(tmp_path)
    stage = _definition("credential_security_audit")

    result = CredentialAuditAdapter().run(ctx, stage)

    assert result.status == StageStatus.SKIPPED
    assert result.metrics["input_state"] == "hash_inventory_absent"
    issues = evaluate_stage(
        workspace=ctx.workspace, stage_def=stage, result=result,
        started_wall=0.0, log_offset=0,
        coverage_before=ctx.coverage.snapshot(),
        coverage_after=ctx.coverage.snapshot(), project_root=tmp_path,
    )
    assert any(issue.code == "STAGE_NOT_APPLICABLE_NO_INPUT" and issue.severity == "NOTE" for issue in issues)
    assert not [issue for issue in issues if issue.severity in (BLOCKER, WARNING)]


def test_summarize_credential_run_never_represents_recovered_plaintext():
    summary = summarize_credential_run(0, 3)

    assert summary == {
        "hashes_submitted": 3,
        "tool_exit_code": 0,
        "recovered_plaintext": "withheld",
    }
    assert summarize_credential_run(None, -2)["hashes_submitted"] == 0


def test_tshark_stages_private_copy_without_changing_original_permissions(tmp_path):
    path = tmp_path / "analysis_input.pcapng"
    path.write_bytes(b"pcap")
    path.chmod(0o600)
    staged, temp_dir = packet_analysis._stage_pcap_for_tshark(path)
    try:
        assert staged != path
        assert staged.read_bytes() == b"pcap"
        assert stat.S_IMODE(staged.stat().st_mode) == 0o600
        assert stat.S_IMODE(Path(temp_dir).stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


# ============================================================================
# Merged from legacy tests/test_18_directory_discovery_gates_and_commands.py
# ============================================================================
class _Workspace:
    def __init__(self, payload):
        self.payload = payload

    def read_json(self, _path):
        return self.payload


def _case():
    payload = {
        "bounded_partial": True,
        "targets_tested": 100,
        "host_failure_threshold": 3,
        "host_failures": [{
            "hostname": "slow.example.test",
            "reason": "consecutive_transport_failures",
            "failure_count": 3,
            "paths_skipped": 200,
        }],
        "paths": [{"url": "https://healthy.example.test/robots.txt"}],
    }
    result = SimpleNamespace__18_directory_discovery_gat(reusable_partial=True)
    metrics = {
        "targets_tested": 100,
        "targets_skipped": 200,
        "host_failures": 1,
        "request_failures": 3,
    }
    return payload, result, metrics


def test_bounded_directory_partial_can_continue_without_being_marked_success():
    payload, result, metrics = _case()
    assert _is_reusable_directory_partial(
        _Workspace(payload), "directory_discovery", result, "PARTIAL", metrics
    )


def test_directory_partial_is_rejected_when_host_failure_is_not_circuit_breaker():
    payload, result, metrics = _case()
    payload["host_failures"][0]["reason"] = "stage_budget_exhausted"
    assert not _is_reusable_directory_partial(
        _Workspace(payload), "directory_discovery", result, "PARTIAL", metrics
    )


def test_directory_partial_can_continue_when_completed_probes_found_no_paths():
    payload, result, metrics = _case()
    payload["paths"] = []
    payload["targets_tested"] = 100
    assert _is_reusable_directory_partial(
        _Workspace(payload), "directory_discovery", result, "PARTIAL", metrics
    )


def test_directory_partial_is_rejected_if_stage_budget_was_exhausted():
    payload, result, metrics = _case()
    payload["bounded_partial"] = False
    assert not _is_reusable_directory_partial(
        _Workspace(payload), "directory_discovery", result, "PARTIAL", metrics
    )


# ==========================================================================
# Source section 2/3: test_directory_discovery_runtime_progress.py
# ==========================================================================
from security_analyzer.discovery.directory_discovery import (  # noqa: E402
    _allocate_host_candidate_budget,
    _host_budget_seconds,
    _is_host_transport_failure,
    _stage_deadline_expired,
)


def test_candidate_budget_is_distributed_across_hosts() -> None:
    remaining = 2500
    quotas = []
    for hosts_remaining in range(11, 0, -1):
        quota = _allocate_host_candidate_budget(remaining, hosts_remaining)
        quotas.append(quota)
        remaining -= quota

    assert sum(quotas) == 2500
    assert max(quotas) - min(quotas) <= 1
    assert all(quota > 0 for quota in quotas)


def test_candidate_budget_handles_empty_or_exhausted_work() -> None:
    assert _allocate_host_candidate_budget(0, 11) == 0
    assert _allocate_host_candidate_budget(10, 0) == 0
    assert _allocate_host_candidate_budget(1, 11) == 1


def test_stage_deadline_is_checked_against_monotonic_clock(monkeypatch) -> None:
    monkeypatch.setattr(
        "security_analyzer.discovery.directory_discovery.time.monotonic",
        lambda: 100.0,
    )
    assert not _stage_deadline_expired(101.0)
    assert _stage_deadline_expired(100.0)


def test_host_budget_is_fair_and_never_exceeds_configured_cap(monkeypatch) -> None:
    monkeypatch.setattr("security_analyzer.discovery.directory_discovery.time.monotonic", lambda: 100.0)
    assert _host_budget_seconds(1000.0, 10, 240) == 90.0
    assert _host_budget_seconds(150.0, 2, 240) == 25.0
    assert _host_budget_seconds(100.0, 2, 240) == 0.0


def test_host_circuit_only_opens_for_transport_failures() -> None:
    import requests

    assert _is_host_transport_failure(requests.ReadTimeout("slow host"))
    assert _is_host_transport_failure(requests.ConnectTimeout("unreachable host"))
    assert _is_host_transport_failure(requests.ConnectionError("connection reset"))
    assert not _is_host_transport_failure(ValueError("bad configuration"))


# ==========================================================================
# Source section 3/3: test_dirsearch_command_v050.py
# ==========================================================================
from security_analyzer.runtime.tool_schemas import default_tool_specs  # noqa: E402

from security_analyzer.runtime.result_merge import parse_urls  # noqa: E402


def _dirsearch_builder():
    spec = next(item for item in default_tool_specs() if item.name == "dirsearch")
    return spec.command_builder


def test_dirsearch_v050_uses_supported_quiet_flags_and_stdout_format():
    argv = _dirsearch_builder()(
        "/usr/local/bin/dirsearch",
        "https://target.example/",
        {"wordlist": "/tmp/paths.txt", "threads": 4, "rate_limit": 3, "timeout_sec": 12},
        None,
        {},
    )

    assert argv == [
        "/usr/local/bin/dirsearch", "-u", "https://target.example/",
        "-w", "/tmp/paths.txt", "--quiet-mode", "--no-color", "--sync",
        "--threads", "4", "--max-rate", "3", "--timeout", "12",
    ]
    assert not any(arg.startswith("--format") for arg in argv)
    assert "--quiet" not in argv


def test_dirsearch_preserves_proxy_and_validated_extensions():
    argv = _dirsearch_builder()(
        "dirsearch", "https://target.example/",
        {"wordlist": "/tmp/paths.txt", "extensions": [".json", "html"]},
        "http://127.0.0.1:3128", {},
    )
    assert "-e" in argv
    assert argv[argv.index("-e") + 1] == "json,html"
    assert "--proxy=http://127.0.0.1:3128" in argv


def test_dirsearch_default_text_output_is_parseable_as_endpoint_evidence():
    parsed = parse_urls(
        "200 - 123B - https://target.example/admin\n"
        "403 - 0B - https://target.example/.env\n"
    )
    assert [item.data["url"] for item in parsed.items] == [
        "https://target.example/admin", "https://target.example/.env",
    ]


# ============================================================================
# Merged from legacy tests/test_47_jwt_oauth_auth_audit.py
# ============================================================================
def _jwt(payload, *, alg="none", signature=""):
    def enc(value):
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return f"{enc({'alg': alg, 'typ': 'JWT'})}.{enc(payload)}.{signature}"


def test_unverified_none_algorithm_is_not_marked_confirmed():
    findings = audit_jwt_token(_jwt({"sub": "user"}), identity_id="user_a")
    finding = next(item for item in findings if item["category"] == "jwt_alg_none")
    assert finding["verdict"] == Verdict.NEEDS_HUMAN_REVIEW.value
    assert finding["metadata"]["server_acceptance_verified"] is False
    assert finding["metadata"]["token_validation"] == "unverified"


def test_missing_expiration_is_a_review_candidate_not_confirmed():
    findings = audit_jwt_token(_jwt({"sub": "user"}, alg="HS256", signature="not-verified"))
    finding = next(item for item in findings if item["category"] == "jwt_missing_expiration")
    assert finding["verdict"] == Verdict.NEEDS_HUMAN_REVIEW.value
    assert finding["metadata"]["server_acceptance_verified"] is False


def test_malformed_expiration_is_reported_as_review_candidate():
    findings = audit_jwt_token(_jwt({"exp": "tomorrow"}, alg="HS256", signature="x"))
    finding = next(item for item in findings if item["category"] == "jwt_invalid_expiration_claim")
    assert finding["verdict"] == Verdict.NEEDS_HUMAN_REVIEW.value


# ============================================================================
# merged from test_oauth_auditor.py
# ============================================================================
from security_analyzer.authentication.oauth_auditor import audit_oauth_operations  # noqa: E402


def test_oauth_authorization_surface_is_passive_and_redacts_values():
    rows = audit_oauth_operations([{
        "operation_id": "oauth.authorize",
        "method": "GET",
        "url": "https://login.example.test/oauth/authorize?response_type=code&client_id=public&state=secret-value",
        "tags": ["oauth"],
        "query_params": ["response_type", "client_id", "state"],
    }])
    assert len(rows) == 1
    row = rows[0]
    assert row["request_performed"] is False
    assert row["verified"] is False
    assert row["requires_human_review"] is True
    assert "secret-value" not in str(row)
    assert "oauth_pkce_not_observed" in {item["category"] for item in row["issues"]}
    assert "oauth_state_not_observed" not in {item["category"] for item in row["issues"]}


def test_oauth_implicit_and_plain_pkce_are_review_candidates():
    rows = audit_oauth_operations([{
        "operation_id": "legacy.authorize",
        "method": "GET",
        "url": "https://login.example.test/authorize?response_type=token&code_challenge_method=plain",
        "query_params": ["response_type", "code_challenge_method"],
    }])
    categories = {item["category"] for item in rows[0]["issues"]}
    assert "oauth_implicit_flow_observed" in categories
    assert "oauth_pkce_plain_method_observed" in categories


def test_non_oauth_operations_are_ignored():
    assert audit_oauth_operations([{
        "operation_id": "profile.get",
        "method": "GET",
        "url": "https://api.example.test/profile",
        "query_params": ["page"],
    }]) == []


# ============================================================================
# Merged from legacy tests/test_stage1_deep_verifier.py
# ============================================================================
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from architecture_audit import load_module  # noqa: E402

verifier = load_module("deep")


def test_call_resolution_uses_import_identity_not_global_leaf_name():
    source_a = """
from security_analyzer.pkg.b import target as renamed

def caller(obj):
    renamed()
    obj.get()
"""
    source_b = """
def target():
    return None

def get():
    return None
"""
    tree_a = ast.parse(source_a)
    tree_b = ast.parse(source_b)
    symbols_a, modules_a = verifier.import_bindings(tree_a, "security_analyzer.pkg.a")
    symbols_b, modules_b = verifier.import_bindings(tree_b, "security_analyzer.pkg.b")
    collector_a = verifier.Collector("security_analyzer.pkg.a", "a.py", symbols_a, modules_a, source_a)
    collector_b = verifier.Collector("security_analyzer.pkg.b", "b.py", symbols_b, modules_b, source_b)
    collector_a.visit(tree_a)
    collector_b.visit(tree_b)

    edges, unresolved = verifier.resolve_calls(collector_a.rows + collector_b.rows, {})
    assert any(edge["callee"] == "security_analyzer.pkg.b:target" for edge in edges)
    # `obj.get()` must not be linked to the unrelated project function `get`.
    assert not any(edge["callee"].endswith(":get") for edge in edges)


def test_dynamic_finite_timeout_key_is_resolved():
    source = """
def run(ctx):
    timeouts = ctx.config.get("timeouts", {})
    enumeration_tools = (("assetfinder", run_assetfinder), ("bbot", run_bbot))
    for tool_name, runner in enumeration_tools:
        timeout = timeouts.get(f"{tool_name}_sec", 120)
"""
    rows = verifier.config_reads(ast.parse(source), "example", "example.py")
    settings = {row["setting_path"] for row in rows}
    assert "timeouts.assetfinder_sec" in settings
    assert "timeouts.bbot_sec" in settings
    assert all(row["access"] == "dynamic_finite_key" for row in rows if row["setting_path"].startswith("timeouts."))


def test_arbitrary_dict_get_is_not_assumed_to_be_yaml_config():
    source = """
def run(payload):
    return payload.get("targets", [])
"""
    rows = verifier.config_reads(ast.parse(source), "example", "example.py")
    assert rows == []


# ============================================================================
# Merged from legacy tests/test_step5_completion_driven.py
# ============================================================================
def test_directory_wordlist_ignores_legacy_entry_limit(tmp_path: Path):
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text("".join(f"path-{index}\n" for index in range(40000)), encoding="utf-8")
    stats: dict = {}
    words = _load_wordlist(str(wordlist), stats=stats)
    assert len(words) == 40000
    assert stats["truncated_entries_minimum"] == 0


def test_packet_capture_settings_have_no_legacy_coverage_caps():
    cfg = capture_settings({"packet_capture": {"enabled": True, "duration_sec": 720}})
    assert cfg["duration_sec"] == 720
    assert not {"max_filesize_kb", "max_hosts", "max_ips", "max_requests"}.intersection(cfg)


def test_packet_host_inventory_ignores_legacy_limit():
    class Workspace:
        def read_json(self, _path):
            return {"hosts": [{"url": f"https://host-{index}.example/"} for index in range(75)]}

    ctx = SimpleNamespace__18_directory_discovery_gat(workspace=Workspace(), target="https://example/")
    assert len(_host_urls(ctx, 2)) == 75


def test_builtin_pcap_reader_streams_beyond_legacy_packet_limit(tmp_path: Path):
    # Ethernet + IPv4 + UDP frame; repeat beyond the former 200,000-packet ceiling.
    frame = (
        b"\x00" * 12 + b"\x08\x00" + b"\x45\x00" + b"\x00\x1c"
        + b"\x00\x00\x00\x00" + b"\x40\x11\x00\x00"
        + b"\x7f\x00\x00\x01" + b"\x7f\x00\x00\x01"
        + struct.pack(">HHHH", 12345, 9999, 8, 0)
    )
    path = tmp_path / "many.pcap"
    with path.open("wb") as output:
        output.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
        record = struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
        for _ in range(200005):
            output.write(record)
    summary = summarize_pcap(path)
    assert summary is not None
    assert summary["packets"] == 200005


def test_resource_governor_streamed_stdout_is_not_subject_to_retained_output_quota():
    import sys

    from security_analyzer.core.resource_governor import ResourceGovernor

    governor = ResourceGovernor({
        "max_process_output_bytes": 4096,
        "max_concurrent_processes": 1,
        "max_concurrent_requests": 1,
    })
    lines: list[str] = []
    result = governor.run_process(
        [sys.executable, "-c", "for i in range(5000): print(i)"],
        timeout_sec=20,
        stdout_line_callback=lines.append,
        capture_stdout=False,
    )
    assert result.returncode == 0
    assert not result.output_truncated
    assert result.stdout == ""
    assert len(lines) == 5000


def test_directory_and_packet_stages_bypass_cumulative_request_quota_but_keep_slots():
    from security_analyzer.core.resource_governor import ResourceGovernor

    governor = ResourceGovernor({
        "max_total_requests": 1,
        "max_concurrent_requests": 1,
        "requests_per_host_per_sec": 1000,
    })
    with governor.stage_execution("directory_discovery"):
        for _ in range(3):
            governor.acquire_request("https://example.test/")
            governor.release_request()
    with governor.stage_execution("network_packet_analysis"):
        governor.acquire_request("https://example.test/")
        governor.release_request()


def test_builtin_pcapng_reader_streams_interface_and_packet_blocks(tmp_path: Path):
    frame = (
        b"\x00" * 12 + b"\x08\x00" + b"\x45\x00" + b"\x00\x1c"
        + b"\x00\x00\x00\x00" + b"\x40\x11\x00\x00"
        + b"\x7f\x00\x00\x01" + b"\x7f\x00\x00\x01"
        + struct.pack(">HHHH", 12345, 9999, 8, 0)
    )
    path = tmp_path / "one.pcapng"
    shb = struct.pack("<II I HH q I", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    idb = struct.pack("<II HH I I", 1, 20, 1, 0, 65535, 20)
    padded = frame + (b"\x00" * ((-len(frame)) % 4))
    block_length = 8 + 20 + len(padded) + 4
    epb = (
        struct.pack("<II IIIII", 6, block_length, 0, 0, 0, len(frame), len(frame))
        + padded + struct.pack("<I", block_length)
    )
    path.write_bytes(shb + idb + epb)
    summary = summarize_pcap(path)
    assert summary is not None
    assert summary["packets"] == 1
    assert summary["source_ips"] == ["127.0.0.1"]


def test_completion_driven_stage_convergence_has_no_task_or_duration_ceilings():
    from security_analyzer.runtime.convergence import _stage_limits_from_config

    config = {
        "enabled": True,
        "max_rounds": 3,
        "max_tasks": 3000,
        "max_tasks_per_item": 2,
        "max_seconds": 900,
        "max_items": 10000,
        "max_parallel": 3,
        "directory_discovery": {
            "max_rounds": None,
            "max_tasks": None,
            "max_tasks_per_item": None,
            "max_seconds": None,
            "max_items": None,
        },
    }
    limits = _stage_limits_from_config(config, "directory_discovery")
    assert limits.max_rounds is None
    assert limits.max_tasks is None
    assert limits.max_tasks_per_item is None
    assert limits.max_seconds is None
    assert limits.max_items is None
    assert limits.max_parallel == 3


def test_packet_ip_inventory_ignores_legacy_ip_cap(monkeypatch):
    import socket

    from security_analyzer.core.stages.packet_capture import _resolve_ips

    addresses = [f"198.51.100.{index}" for index in range(1, 101)]
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(None, None, None, None, (address, 80)) for address in addresses],
    )
    assert _resolve_ips("all-addresses.example", 80, 2) == addresses


def test_feroxbuster_recursive_depth_zero_means_unbounded(tmp_path: Path):
    from security_analyzer.runtime.tool_schemas import _feroxbuster

    wordlist = tmp_path / "directories.txt"
    wordlist.write_text("admin\napi\n", encoding="utf-8")
    config = {
        "wordlist_path": str(wordlist),
        "max_crawl_depth": 10,
        "max_threads": 20,
        "max_rate": 50,
        "max_timeout_sec": 600,
        "tool_settings": {},
    }
    argv = _feroxbuster("/usr/bin/feroxbuster", "https://example.test/", {}, None, config)
    assert argv[argv.index("--depth") + 1] == "0"


def test_supplied_pcap_configuration_has_no_file_size_ceiling(tmp_path: Path):
    from security_analyzer.runtime.tool_gateway import _load_configuration

    pcap = tmp_path / "large-supplied.pcapng"
    with pcap.open("wb") as output:
        output.truncate(513 * 1024 * 1024)
    config = _load_configuration(tmp_path, settings={"supplied_pcap_path": str(pcap)})
    assert config["supplied_pcap_path"] == str(pcap.resolve())
    assert "max_pcap_bytes" not in config


def test_directory_task_ledger_resumes_only_committed_terminal_tasks(tmp_path: Path):
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.discovery.directory_discovery import DirectoryTaskLedger

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    first = DirectoryTaskLedger(workspace, "scope-v1")
    first.mark("https://example.test", "admin", "in_progress", status_code=200)
    first.mark("https://example.test", "robots.txt", "failed", reason="policy excluded")
    first.commit_successful()
    first.close()

    resumed = DirectoryTaskLedger(workspace, "scope-v1")
    assert resumed.is_terminal("https://example.test", "admin")
    assert resumed.is_terminal("https://example.test", "robots.txt")
    assert not resumed.is_terminal("https://example.test", "api")
    assert DirectoryTaskLedger.RELATIVE_PATH.endswith("directory_task_ledger.sqlite3")
    assert resumed.path.stat().st_mode & 0o777 == 0o600
    resumed.close()

    changed_scope = DirectoryTaskLedger(workspace, "scope-v2")
    assert not changed_scope.is_terminal("https://example.test", "admin")
    changed_scope.close()


# ============================================================================
# Merged from tests/test_step5_completion_driven.py (completion-driven Stages 19-21)
# ============================================================================
def test_stages_19_to_21_are_completion_driven() -> None:
    from security_analyzer.core.stage_contracts import COMPLETION_DRIVEN_STAGE_IDS

    assert {
        "metasploit_validation",
        "authorization_idor",
        "business_logic_checks",
    } <= COMPLETION_DRIVEN_STAGE_IDS


def test_step5_coverage_quotas_are_absent_from_validated_defaults() -> None:
    from security_analyzer.core.config_validation import validate_settings

    config = validate_settings({})
    deep_checks = config["deep_checks"]
    assert not {
        "max_authz_endpoints",
        "max_authz_graphql_fields",
        "max_pagination_probe_value",
        "max_injected_pagination_probes",
    }.intersection(deep_checks)
    assert deep_checks["allow_state_changing_probes"] is False
    assert deep_checks["inject_pagination_probe"] is True


def test_step5_pagination_boundary_is_evidence_derived_not_fixed() -> None:
    from security_analyzer.deep_checks.business_logic import _evidence_derived_pagination_boundary

    assert _evidence_derived_pagination_boundary("10") == "100"
    assert _evidence_derived_pagination_boundary("250") == "2500"
    assert _evidence_derived_pagination_boundary("-40") == "400"
    assert _evidence_derived_pagination_boundary("cursor-token") is None


def test_stages_19_to_21_do_not_consume_cumulative_tool_call_quotas() -> None:
    from security_analyzer.tools.limits import ToolBudget

    budget = ToolBudget(max_calls_per_scan=1, max_calls_per_agent=1, max_calls_per_tool=1)
    for stage_id in (
        "metasploit_validation",
        "authorization_idor",
        "business_logic_checks",
    ):
        for _ in range(5):
            budget.reserve("scan", "agent", "tool", stage_id=stage_id)
    assert budget.snapshot("scan")["scan_calls"] == 0


def test_step5_scanner_record_limit_is_not_applied_to_stages_19_to_21() -> None:
    from security_analyzer.runtime.tool_gateway import _normalized_record_limit

    for stage_id in (
        "metasploit_validation",
        "authorization_idor",
        "business_logic_checks",
    ):
        assert _normalized_record_limit(stage_id, 5000) is None


def test_step5_settings_keep_state_change_policy_disabled_by_default() -> None:
    from security_analyzer.core.config_validation import validate_settings

    config = validate_settings({})
    assert config["deep_checks"]["allow_state_changing_probes"] is False
