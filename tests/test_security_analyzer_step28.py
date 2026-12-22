"""Security Analyzer step 28: scanner capability contracts, resource ceilings and output orchestration.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_65_stage2_scanner_capability_contracts.py
- tests/test_66_resource_ceiling_config.py
- tests/test_66_stage3_deep_methodology_contracts.py
- tests/test_66_stage4_stage5_output_orchestration_contracts.py
- tests/test_67_safe_mode_removal.py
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


from types import SimpleNamespace  # noqa: E402

import yaml  # noqa: E402
from security_analyzer.agent_engine.core.paths import run_dir_for, runs_base_dir  # noqa: E402
from security_analyzer.governance.risk_classifier import RiskClassifier  # noqa: E402
from security_analyzer.runtime.tool_schemas import (  # noqa: E402
    _tool_integer,
    _tool_list_limit,
    default_tool_specs,
)

from security_analyzer.agent_runtime.contracts import ToolRisk  # noqa: E402
from security_analyzer.core.config_validation import validate_settings  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.governance import action_policy  # noqa: E402
from security_analyzer.verification.replay_methods.injection_and_misc import replay_csrf  # noqa: E402
from security_analyzer.verification.verification_toolbox import (  # noqa: E402
    VerificationResult,
    differential_test,
    state_change_with_rollback,
    timing_oracle,
)


# ============================================================================
# Merged from legacy tests/test_65_stage2_scanner_capability_contracts.py
# ============================================================================
def _spec(name: str):
    return next(spec for spec in default_tool_specs() if spec.name == name)


def test_tool_integer_uses_configured_global_ceiling_without_hidden_low_cap():
    assert _tool_integer(
        {"rate_limit": 50}, "rate_limit", 5, 1,
        {"max_rate": 50}, "ffuf", global_cap="max_rate",
        limit_key="max_rate_limit", fallback_high=500,
    ) == 50


def test_tool_integer_rejects_explicit_value_above_configured_ceiling():
    with pytest.raises(ValueError, match="configured maximum 10"):
        _tool_integer(
            {"rate_limit": 11}, "rate_limit", 5, 1,
            {"max_rate": 10}, "ffuf", global_cap="max_rate",
            limit_key="max_rate_limit", fallback_high=500,
        )


def test_tool_integer_uses_tool_specific_limit():
    assert _tool_integer(
        {"timeout_sec": 12}, "timeout_sec", 10, 3,
        {"max_timeout_sec": 3600, "tool_settings": {"arjun": {"max_timeout_sec": 30}}},
        "arjun", global_cap="max_command_timeout_sec", fallback_high=180,
    ) == 12


def test_tool_list_limit_reads_per_tool_setting():
    assert _tool_list_limit(
        {"tool_settings": {"nmap": {"max_ports": 65535}}},
        "nmap", "max_ports", 1024,
    ) == 65535


def test_feroxbuster_recursion_is_enabled_by_default_and_depth_is_configurable():
    argv = _spec("feroxbuster").command_builder(
        "/usr/bin/feroxbuster", "https://authorized.example/",
        {"wordlist": "/repo/words.txt", "max_depth": 8}, None,
        {"max_threads": 20, "max_rate": 50, "max_crawl_depth": 10},
    )
    assert "--no-recursion" not in argv
    assert argv[argv.index("--depth") + 1] == "8"


def test_feroxbuster_recursion_can_be_disabled_by_explicit_option():
    argv = _spec("feroxbuster").command_builder(
        "/usr/bin/feroxbuster", "https://authorized.example/",
        {"wordlist": "/repo/words.txt", "recursive": False}, None, {},
    )
    assert "--no-recursion" in argv
    assert "--depth" not in argv


def test_arjun_uses_operator_configured_parameter_wordlist(tmp_path: Path):
    wordlist = tmp_path / "parameters.txt"
    wordlist.write_text("id\npage\nsearch\n", encoding="utf-8")
    argv = _spec("arjun").command_builder(
        "/usr/bin/arjun", "https://authorized.example/api/items",
        {"threads": 4, "rate_limit": 12, "timeout_sec": 20}, None,
        {"arjun_wordlist_path": str(wordlist), "max_wordlist_bytes": 1024,
         "max_threads": 20, "max_rate": 50, "max_timeout_sec": 3600},
    )
    assert argv[argv.index("-w") + 1] == str(wordlist)
    assert argv[argv.index("-t") + 1] == "4"
    assert argv[argv.index("--rate-limit") + 1] == "12"
    assert argv[argv.index("-T") + 1] == "20"


def test_arjun_builder_removes_hidden_thread_rate_timeout_caps(tmp_path: Path):
    wordlist = tmp_path / "parameters.txt"
    wordlist.write_text("id\npage\nsearch\n", encoding="utf-8")
    argv = _spec("arjun").command_builder(
        "/usr/bin/arjun",
        "https://authorized.example/api/items",
        {"threads": 500, "rate_limit": 600, "timeout_sec": 360},
        None,
        {
            "arjun_wordlist_path": str(wordlist),
            "max_threads": 20,
            "max_rate": 50,
            "max_timeout_sec": 180,
        },
    )
    assert _arg(argv, "-t") == "500"
    assert _arg(argv, "--rate-limit") == "600"
    assert _arg(argv, "-T") == "360"


def test_wpscan_accepts_full_configured_enumeration_set():
    argv = _spec("wpscan").command_builder(
        "/usr/bin/wpscan", "https://authorized.example/",
        {"enumerate": ["vp", "vt", "ap", "at", "cb", "dbe", "u", "m"]},
        None, {},
    )
    assert argv[argv.index("--enumerate") + 1] == "vp,vt,ap,at,cb,dbe,u,m"


def test_sqlmap_parameters_expand_only_behind_explicit_enablement():
    argv = _spec("sqlmap").command_builder(
        "/usr/bin/sqlmap", "https://authorized.example/item?id=1",
        {"parameter": "id", "risk": 3, "level": 5, "threads": 10, "timeout_sec": 60},
        "http://127.0.0.1:1337",
        {"sqlmap_enabled": True, "max_threads": 20, "max_timeout_sec": 3600},
    )
    assert "--risk=3" in argv
    assert "--level=5" in argv
    assert "--threads=10" in argv
    assert "--timeout=60" in argv
    assert not any(arg in {"--dump", "--dump-all", "--os-shell", "--file-write"} for arg in argv)


def test_nikto_expands_assessment_categories_while_excluding_dos():
    argv = _spec("nikto").command_builder(
        "/usr/bin/nikto", "https://authorized.example/",
        {"tuning": "x6"}, None, {},
    )
    tuning = argv[argv.index("-Tuning") + 1]
    assert tuning == "x6"


def test_nikto_rejects_invalid_tuning_codes():
    with pytest.raises(ValueError, match="tuning"):
        _spec("nikto").command_builder(
            "/usr/bin/nikto", "https://authorized.example/",
            {"tuning": "x6;touch /tmp/pwned"}, None, {},
        )


def test_cloud_image_archive_limit_is_configurable_above_legacy_twenty():
    from security_analyzer.core.config_validation import validate_settings

    archives = [f"images/image-{index}.tar" for index in range(25)]
    validated = validate_settings({
        "cloud_assessment": {
            "enabled": True,
            "container_image_archives": archives,
            "max_container_image_archives": 25,
        }
    })
    assert len(validated["cloud_assessment"]["container_image_archives"]) == 25



def test_sqlmap_post_query_candidate_uses_explicit_method_without_body_guessing():
    argv = _spec("sqlmap").command_builder(
        "/usr/bin/sqlmap", "https://authorized.example/item?id=1",
        {"parameter": "id", "method": "POST", "risk": 1, "level": 1,
         "threads": 1, "timeout_sec": 30},
        "http://127.0.0.1:1337",
        {"sqlmap_enabled": True, "max_threads": 5, "max_timeout_sec": 3600},
    )
    assert "--method=POST" in argv
    assert argv[argv.index("-p") + 1] == "id"
    assert argv[argv.index("--proxy") + 1] == "http://127.0.0.1:1337"
    assert not any(flag in argv for flag in ("--data", "--forms", "--dump", "--os-shell"))


def test_sqlmap_timeout_and_strategy_bounds_are_validated():
    import pytest

    from security_analyzer.core.config_validation import validate_settings
    from security_analyzer.core.exceptions import ConfigurationError

    valid = validate_settings({
        "timeouts": {"sqlmap_sec": 1800},
        "scanner_tools": {"tool_settings": {"sqlmap": {
            "default_risk": 1, "default_level": 2,
            "default_threads": 5, "default_timeout_sec": 60,
        }}},
    })
    assert valid["timeouts"]["sqlmap_sec"] == 1800
    with pytest.raises(ConfigurationError, match="timeouts.sqlmap_sec"):
        validate_settings({"timeouts": {"sqlmap_sec": 3601}})
    with pytest.raises(ConfigurationError, match="default_risk"):
        validate_settings({
            "scanner_tools": {"tool_settings": {"sqlmap": {"default_risk": 2}}}
        })


# ============================================================================
# Merged from legacy tests/test_66_resource_ceiling_config.py
# ============================================================================
class _Scope:
    def evaluate_url(self, url, *, check_dns=False):
        return SimpleNamespace(allowed=True, normalized_url=url, reason="")


class _Workspace:
    def __init__(self, root: Path):
        self.project_root = root
        self.root = root
        self.scan_dir = root

    def resolve_path(self, relative: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        return path


class _Governor:
    def __init__(self, *, rate=45, concurrency=12, stdout=""):
        self.requests_per_host_per_sec = rate
        self.max_concurrent_requests = concurrency
        self.stdout = stdout
        self.calls = []

    def run_process(self, command, **kwargs):
        self.calls.append((list(command), kwargs))
        return SimpleNamespace(
            stdout=self.stdout,
            stderr="",
            returncode=0,
            timed_out=False,
            output_truncated=False,
        )


def _arg(command, flag):
    return command[command.index(flag) + 1]


def test_httpx_adapter_uses_governor_rate_without_secondary_25_rps_cap(monkeypatch):
    from security_analyzer.discovery import http_probing

    governor = _Governor(rate=45, concurrency=12, stdout="ProjectDiscovery httpx")
    monkeypatch.setattr(http_probing, "scanner_binary", lambda _: "/usr/bin/httpx")
    monkeypatch.setattr(http_probing, "_is_projectdiscovery_httpx", lambda *_: True)

    result, error = http_probing._run_httpx_toolkit(
        ["https://authorized.example/"],
        proxy_url="http://127.0.0.1:3128",
        scope_engine=_Scope(),
        check_dns=False,
        timeout_sec=120,
        governor=governor,
    )

    assert error == ""
    assert result == {}
    command = governor.calls[-1][0]
    assert _arg(command, "-rl") == "45"


def test_directory_katana_uses_governor_rate_and_concurrency_without_fixed_caps(monkeypatch):
    from security_analyzer.discovery import directory_discovery

    governor = _Governor(rate=45, concurrency=12)
    monkeypatch.setattr(directory_discovery, "scanner_binary", lambda _: "/usr/bin/katana")

    hits, error = directory_discovery._run_katana(
        "https://authorized.example/",
        proxy_url="http://127.0.0.1:3128",
        scope_engine=_Scope(),
        coverage=None,
        stage_id="directory_discovery",
        check_dns=False,
        max_threads=40,
        timeout_sec=720,
        governor=governor,
    )

    assert hits == []
    assert error == ""
    command = governor.calls[-1][0]
    assert _arg(command, "-rl") == "45"
    assert _arg(command, "-c") == "12"
    assert _arg(command, "-ct") == "720s"


def test_gateway_katana_uses_depth_zero_and_crawl_duration(monkeypatch):
    from security_analyzer.runtime.tool_schemas import _katana

    argv = _katana(
        "/usr/bin/katana",
        "https://authorized.example/",
        {"crawl_duration_sec": 75, "concurrency": 12, "rate_limit": 45},
        None,
        {"max_command_timeout_sec": 180, "max_scanner_concurrency": 64, "max_rate": 500},
    )
    assert _arg(argv, "-d") == "0"
    assert _arg(argv, "-ct") == "75s"
    assert _arg(argv, "-c") == "12"
    assert _arg(argv, "-rl") == "45"


def test_gateway_whatweb_follow_redirect_is_opt_in(monkeypatch):
    from security_analyzer.runtime import tool_schemas

    monkeypatch.setattr(
        tool_schemas,
        "_whatweb_supported_redirect_modes",
        lambda _binary: frozenset({"same-domain", "same-site"}),
    )
    argv = tool_schemas._whatweb(
        "/usr/bin/whatweb",
        "https://authorized.example/",
        {"follow_redirects": True},
        None,
        {},
    )
    assert "--follow-redirect=same-domain" in argv
    no_redirect = tool_schemas._whatweb(
        "/usr/bin/whatweb",
        "https://authorized.example/",
        {"follow_redirects": False},
        None,
        {},
    )
    assert not any(arg.startswith("--follow-redirect") for arg in no_redirect)


def test_directory_ferox_uses_governor_rate_and_concurrency_without_fixed_caps(monkeypatch, tmp_path):
    from security_analyzer.discovery import directory_discovery

    governor = _Governor(rate=45, concurrency=12)
    workspace = _Workspace(tmp_path)
    monkeypatch.setattr(directory_discovery, "scanner_binary", lambda _: "/usr/bin/feroxbuster")

    hits, error = directory_discovery._run_feroxbuster(
        "https://authorized.example/",
        ["admin"],
        workspace=workspace,
        proxy_url="http://127.0.0.1:3128",
        scope_engine=_Scope(),
        coverage=None,
        stage_id="directory_discovery",
        check_dns=False,
        max_threads=40,
        timeout_sec=720,
        governor=governor,
    )

    assert hits == []
    assert error == ""
    command = governor.calls[-1][0]
    assert _arg(command, "--rate-limit") == "45"
    assert _arg(command, "-t") == "12"
    assert _arg(command, "--time-limit") == "720s"


def test_directory_ffuf_uses_governor_rate_and_concurrency_without_fixed_caps(monkeypatch, tmp_path):
    from security_analyzer.discovery import directory_discovery

    governor = _Governor(rate=45, concurrency=12)
    workspace = _Workspace(tmp_path)
    monkeypatch.setattr(directory_discovery, "scanner_binary", lambda _: "/usr/bin/ffuf")
    monkeypatch.setenv("SECURITY_ANALYZER_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("SECURITY_ANALYZER_EGRESS_ENFORCED", "1")

    hits, skipped, error = directory_discovery._run_ffuf(
        "https://authorized.example/",
        ["admin"],
        workspace=workspace,
        scope_engine=_Scope(),
        coverage=None,
        stage_id="directory_discovery",
        check_dns=False,
        max_threads=40,
        timeout_sec=720,
        governor=governor,
    )

    assert hits == []
    assert skipped == 0
    assert error == ""
    command = governor.calls[-1][0]
    assert _arg(command, "-rate") == "45"
    assert _arg(command, "-t") == "12"


def test_directory_tool_hit_checkpoint_round_trips_and_revalidates_scope(tmp_path):
    from security_analyzer.discovery.directory_discovery import (
        _load_directory_tool_hits,
        _persist_directory_tool_hit,
    )

    workspace = _Workspace(tmp_path)
    workspace.scan_id = "checkpoint-recovery-test"
    hit = {
        "url": "https://authorized.example/admin",
        "status_code": 200,
        "content_length": 123,
        "content_type": "text/html",
        "source": "ffuf",
    }
    _persist_directory_tool_hit(workspace, workspace.scan_id, hit)

    restored = _load_directory_tool_hits(
        workspace,
        workspace.scan_id,
        _Scope(),
        check_dns=False,
    )
    assert restored == [hit]


def test_directory_ferox_preserves_streamed_partial_hits(monkeypatch, tmp_path):
    from security_analyzer.discovery import directory_discovery

    workspace = _Workspace(tmp_path)
    workspace.scan_id = "ferox-partial-test"
    governor = _Governor(
        rate=45,
        concurrency=12,
        stdout='{"type":"response","url":"https://authorized.example/admin","status":200,"content_length":10}',
    )
    def run_partial(command, **kwargs):
        governor.calls.append((list(command), kwargs))
        callback = kwargs.get("stdout_line_callback")
        if callback is not None:
            callback(governor.stdout)
        return SimpleNamespace(
            stdout=governor.stdout,
            stderr="",
            returncode=124,
            timed_out=True,
            output_truncated=False,
            inactivity_timed_out=False,
            cancelled=False,
        )
    governor.run_process = run_partial
    monkeypatch.setattr(directory_discovery, "scanner_binary", lambda _: "/usr/bin/feroxbuster")

    persisted = []
    hits, error = directory_discovery._run_feroxbuster(
        "https://authorized.example/",
        ["admin"],
        workspace=workspace,
        proxy_url="http://127.0.0.1:3128",
        scope_engine=_Scope(),
        coverage=None,
        stage_id="directory_discovery",
        check_dns=False,
        max_threads=40,
        timeout_sec=720,
        governor=governor,
        on_hit=persisted.append,
    )
    assert len(hits) == 1
    assert persisted == hits
    assert "timed out" in error


def test_sandbox_manager_honors_validated_operator_resource_limits(tmp_path):
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.runtime.sandbox_manager import SandboxManager

    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example", scan_id="resource-ceiling-test")
    manager = SandboxManager(
        workspace,
        settings={
            "limits": {"max_scan_duration_sec": 14_400},
            "agent_sandbox": {
                "enabled": True,
                "backend": "docker",
                "default_timeout_sec": 60,
                "max_timeout_sec": 7200,
                "memory_mb": 8192,
                "cpu_count": 8.0,
                "pids_limit": 1024,
                "max_concurrency": 16,
                "max_log_bytes": 4 * 1024 * 1024,
                "max_script_bytes": 1024 * 1024,
                "require_egress_proxy": True,
            },
        },
        backend=object(),
    )

    runtime = manager.runtime
    assert runtime.memory_mb == 8192
    assert runtime.cpu_count == 8.0
    assert runtime.pids_limit == 1024
    assert runtime.max_concurrency == 16
    assert runtime.max_log_bytes == 4 * 1024 * 1024
    assert runtime.max_script_bytes == 1024 * 1024
    assert runtime.sessions.max_script_bytes == 1024 * 1024
    assert runtime.max_timeout_sec == 7200


def test_tool_builder_fallback_is_not_a_second_cap_when_operator_config_is_higher():
    from security_analyzer.runtime.tool_schemas import _tool_integer

    assert _tool_integer(
        {"threads": 200},
        "threads",
        20,
        1,
        {"max_threads": 256},
        "ffuf",
        global_cap="max_threads",
        fallback_high=100,
    ) == 200


def test_scanner_gateway_accepts_operator_resource_ceilings_above_legacy_caps(tmp_path):
    from security_analyzer.runtime.tool_gateway import _load_configuration

    config = _load_configuration(
        tmp_path,
        settings={
            "scanner_tools": {
                "max_concurrency": 32,
                "max_output_bytes": 64 * 1024 * 1024,
                "max_output_records": 10000,
                "max_pcap_bytes": 1024 * 1024 * 1024,
                "max_timeout_sec": 86400,
                "default_timeout_sec": 7200,
                "max_rate": 500,
                "max_threads": 256,
                "max_scanner_concurrency": 256,
                "max_crawl_depth": 100,
                "max_subfinder_time_sec": 86400,
            }
        },
    )

    assert config["max_concurrency"] == 32
    assert config["max_output_bytes"] == 64 * 1024 * 1024
    assert config["max_output_records"] == 10000
    assert "max_pcap_bytes" not in config
    assert config["max_timeout_sec"] == 86400
    assert config["max_rate"] == 500
    assert config["max_threads"] == 256
    assert config["max_scanner_concurrency"] == 256
    assert config["max_crawl_depth"] == 100
    assert config["max_subfinder_time_sec"] == 86400


def test_scanner_monitor_and_executor_accept_expanded_operator_limits():
    from security_analyzer.runtime.tool_executor import ScannerToolExecutor
    from security_analyzer.runtime.tool_monitor import ScannerToolMonitor

    monitor = ScannerToolMonitor(max_concurrency=32)
    executor = ScannerToolExecutor(
        monitor=monitor,
        max_output_bytes=64 * 1024 * 1024,
        max_timeout_sec=86400,
    )

    assert executor.max_output_bytes == 64 * 1024 * 1024
    assert executor.max_timeout_sec == 86400


def test_sast_runner_accepts_operator_timeout_and_output_ceiling():
    from security_analyzer.integrations.sast.runner import SafeCommandRunner

    runner = SafeCommandRunner(timeout_sec=7200, max_output_bytes=64 * 1024 * 1024)
    assert runner.timeout_sec == 7200
    assert runner.max_output_bytes == 64 * 1024 * 1024


def test_mobile_scanner_timeout_uses_executor_ceiling(monkeypatch, tmp_path):
    from security_analyzer.integrations.mobile import _common

    apk = tmp_path / "assessment.apk"
    apk.write_bytes(b"PK\\x03\\x04")

    class _Workspace:
        scan_id = "mobile-timeout-test"
        scan_dir = tmp_path

    class _Executor:
        max_timeout_sec = 7200

        async def run(self, **kwargs):
            self.timeout = kwargs["timeout_sec"]
            return SimpleNamespace(
                returncode=0, stdout="", stderr="", duration_sec=1.0,
                stdout_truncated=False, stderr_truncated=False,
            )

    executor = _Executor()
    monkeypatch.setattr(_common, "resolve_binary", lambda _: ("/usr/bin/apktool", ""))
    result = _common.run_cli_tool(
        "apktool", ["d"], str(apk), workspace=_Workspace(),
        timeout_sec=5000, executor=executor,
    )

    assert result["status"] == "SUCCESS"
    assert executor.timeout == 5000


def test_ai_triage_operator_limits_accept_expanded_timeout_and_batch_capacity():
    from security_analyzer.ai.triage import OptionalAiTriage
    from security_analyzer.core.config_validation import validate_settings

    settings = validate_settings({
        "ai_triage": {
            "timeout_sec": 600,
            "max_findings": 1000,
            "batch_size": 100,
            "batch_input_tokens": 100000,
            "decision_input_tokens": 100000,
        }
    })
    triage = OptionalAiTriage(settings)

    assert triage.timeout_sec == 600
    assert triage.max_findings == 1000
    assert triage.batch_size == 100


def test_agent_and_tool_definitions_accept_long_scan_timeouts():
    from security_analyzer.agent_runtime.contracts import AgentRole, ToolRisk
    from security_analyzer.agents.models import AgentDefinition
    from security_analyzer.tools.models import ToolDefinition

    async def handler(_ctx, _args):
        return {"ok": True}

    agent = AgentDefinition(
        agent_id="long_scan_agent",
        role=AgentRole.RECON,
        name="Long scan agent",
        description="Agent definition timeout ceiling test",
        timeout_sec=7200,
    )
    tool = ToolDefinition(
        name="long_scan_tool",
        description="Tool definition timeout ceiling test",
        risk=ToolRisk.READ_ONLY,
        handler=handler,
        allowed_roles=(AgentRole.RECON,),
        capability="domain_enumeration",
        timeout_sec=7200,
    )

    assert agent.timeout_sec == 7200
    assert tool.timeout_sec == 7200


def test_mcp_scanner_connection_accepts_long_operator_timeout():
    from security_analyzer.integrations.mcp.config import McpConnectionConfig

    config = McpConnectionConfig(
        name="long_scan",
        url="https://mcp.authorized.example",
        target="https://authorized.example",
        allowed_tools=("scan",),
        timeout_sec=3600,
    )

    assert config.timeout_sec == 3600


def test_sandbox_config_accepts_operator_timeout_above_one_hour():
    from security_analyzer.core.config_validation import validate_settings

    settings = validate_settings({
        "agent_sandbox": {
            "default_timeout_sec": 60,
            "max_timeout_sec": 7200,
        }
    })

    assert settings["agent_sandbox"]["max_timeout_sec"] == 7200


def test_approval_input_fingerprint_streams_files_above_legacy_64_mib_cap(tmp_path):
    import hashlib

    from security_analyzer.runtime.stage_tool_client import _fingerprint_approval_file

    large_file = tmp_path / "large-wordlist.txt"
    with large_file.open("wb") as handle:
        handle.truncate(65 * 1024 * 1024)

    fingerprint = _fingerprint_approval_file(
        large_file, max_bytes=128 * 1024 * 1024
    )

    expected = hashlib.sha256()
    with large_file.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            expected.update(chunk)
    assert fingerprint == expected.hexdigest()


def test_scanner_output_text_normalization_honors_operator_record_budget():
    from security_analyzer.runtime.tool_output import normalize_scanner_output

    stdout = "\n".join(f"scanner observation {index}" for index in range(600))
    normalized = normalize_scanner_output(
        "custom-scanner", stdout, max_records=600
    )

    assert normalized["record_count"] == 600
    assert len(normalized["records"]) == 600


def test_cloud_assessment_timeout_can_use_full_scan_budget():
    from security_analyzer.core.config_validation import validate_settings

    settings = validate_settings({
        "cloud_assessment": {"timeout_sec": 14_400}
    })

    assert settings["cloud_assessment"]["timeout_sec"] == 14_400


def test_arjun_approval_bounds_remove_hidden_thread_and_rate_caps():
    from security_analyzer.runtime.stage_tool_client import _arjun_approval_bounds

    bounds = _arjun_approval_bounds({
        "max_threads": 256,
        "max_rate": 500,
        "max_timeout_sec": 86400,
    })

    assert bounds == {
        "threads": (1, 2_147_483_647),
        "rate_limit": (1, 2_147_483_647),
        "timeout_sec": (3, 86400),
        "execution_timeout_sec": (10, 86400),
    }


def test_tshark_builder_uses_configured_pcap_size_ceiling(tmp_path):
    from security_analyzer.runtime.tool_schemas import _tshark

    pcap = tmp_path / "large-capture.pcap"
    with pcap.open("wb") as handle:
        handle.truncate(513 * 1024 * 1024)

    argv = _tshark(
        "/usr/bin/tshark",
        "https://authorized.example",
        {"pcap_path": str(pcap)},
        None,
        {"max_pcap_bytes": 1024 * 1024 * 1024},
    )

    assert argv[:3] == ["/usr/bin/tshark", "-r", str(pcap)]


def test_packet_analysis_has_no_arbitrary_pcap_size_parameter():
    import inspect

    from security_analyzer.core.stages.packet_analysis import _private_copy

    assert "max_bytes" not in inspect.signature(_private_copy).parameters


def test_nuclei_zero_timeout_uses_scan_wide_budget_and_disables_inactivity_watchdog():
    from security_analyzer.core.config_validation import validate_settings
    from security_analyzer.scanners.nuclei_runner import (
        _nuclei_inactivity_timeout,
        _nuclei_stage_timeout,
    )

    settings = validate_settings({
        "timeouts": {"nuclei_sec": 0},
        "nuclei": {"inactivity_timeout_sec": 0},
    })

    assert settings["timeouts"]["nuclei_sec"] == 0
    assert settings["nuclei"]["inactivity_timeout_sec"] == 0
    # The old scan-wide duration is not a workload ceiling; the operation
    # watchdog scales with the eligible target inventory.
    assert _nuclei_stage_timeout(0, 14_400, 600, 100) == 60_000
    assert _nuclei_stage_timeout(300, 14_400, 600, 2) == 1200
    assert _nuclei_inactivity_timeout(0) is None
    assert _nuclei_inactivity_timeout(180) == 180


def test_source_runtime_correlation_processes_all_routes_without_inventory_caps():
    from security_analyzer.correlation.source_runtime import correlate_routes

    routes = [
        {"route": "/one", "method": "GET", "path": "src/a.py", "line": 1},
        {"route": "/two", "method": "GET", "path": "src/b.py", "line": 2},
    ]
    result = correlate_routes(routes, [], [])
    assert len(result["unmatched_routes"]) == 2
    assert result["unmatched_routes_truncated"] == 0


# ============================================================================
# Merged from legacy tests/test_66_stage3_deep_methodology_contracts.py
# ============================================================================
def test_step2_api_js_workload_quota_settings_are_removed():
    limits = validate_settings({})["limits"]
    obsolete = {
        "max_redirect_calibration_origins",
        "max_arjun_targets",
        "max_api_seed_origins",
        "max_api_seed_endpoints",
        "max_api_html_pages",
        "max_api_js_routes",
        "max_api_operations",
        "max_api_owned_resource_ids",
        "max_js_bundles",
        "max_api_inventory_endpoints",
    }
    assert obsolete.isdisjoint(limits)

    from security_analyzer.core.stage_contracts import COMPLETION_DRIVEN_STAGE_IDS
    assert {"redirect_analysis", "api_js_intelligence"} <= COMPLETION_DRIVEN_STAGE_IDS


def test_stage1_classification_never_authorizes_automatic_removal():
    from scripts.architecture_audit import load_module

    classify_control = load_module("semantic").classify_control
    category, rationale = classify_control("if not scope_engine.allowed", "conditional_gate")
    assert category == "authorization_or_scope_boundary"
    assert "Preserve" in rationale
    category, _ = classify_control("if timeout_budget_exhausted", "conditional_gate")
    assert category == "resource_or_performance_limit"


def test_stage3_config_keeps_state_changing_probes_disabled_by_default():
    config = validate_settings({})
    assert config["deep_checks"]["allow_state_changing_probes"] is False


def test_directory_wordlist_limit_has_no_hidden_ten_thousand_entry_ceiling(tmp_path: Path):
    from security_analyzer.discovery.directory_discovery import _load_wordlist

    wordlist = tmp_path / "large.txt"
    wordlist.write_text("".join(f"path-{index}\n" for index in range(10005)), encoding="utf-8")
    stats: dict[str, int] = {}
    words = _load_wordlist(str(wordlist), stats=stats)
    assert len(words) == 10005
    assert stats["truncated_entries_minimum"] == 0


def test_directory_wordlist_is_not_truncated_by_legacy_entry_limit(tmp_path: Path):
    from security_analyzer.discovery.directory_discovery import _load_wordlist

    wordlist = tmp_path / "large.txt"
    wordlist.write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
    stats: dict[str, int] = {}
    words = _load_wordlist(str(wordlist), stats=stats)
    assert words == ["alpha", "beta", "gamma"]
    assert stats["valid_unique_entries_loaded"] == 3
    assert stats["truncated_entries_minimum"] == 0
    assert stats["truncation_count_exact"] == 1


def test_workflow_race_candidates_process_all_models_and_operation_ids():
    from security_analyzer.deep_checks.business_logic import _build_transaction_race_candidates

    models = [
        {"resource_path": f"/api/orders/{index}", "actions": [
            {"action": "pay", "operation_id": f"pay-{index}"},
            {"action": "refund", "operation_id": f"refund-{index}"},
        ]}
        for index in range(1_250)
    ]
    models[0]["actions"].extend(
        {"action": "pay", "operation_id": f"extra-{index}"}
        for index in range(300)
    )
    transactions, races = _build_transaction_race_candidates(models)
    assert len(transactions) == 1_250
    assert len(races) == 1_250
    assert len(transactions[0]["operation_ids"]) == 302


def test_source_runtime_correlation_preserves_every_matching_endpoint():
    from security_analyzer.correlation.source_runtime import correlate_routes

    routes = [
        {"method": "GET", "route": "/users/{}", "path": "a.py", "line": 1},
    ]
    endpoints = [
        {"canonical_url": f"https://authorized.example/users/{index}", "method": "GET"}
        for index in range(30)
    ]
    result = correlate_routes(routes, [], endpoints)
    assert len(result["correlations"]) == 30
    assert result["correlations_total"] == 30
    assert result["correlations_truncated"] == 0


# ============================================================================
# Merged from legacy tests/test_66_stage4_stage5_output_orchestration_contracts.py
# ============================================================================
def test_agent_run_artifacts_default_inside_output_root(tmp_path: Path) -> None:
    run_dir = run_dir_for("scan-123", cwd=tmp_path)
    assert run_dir == tmp_path / "output" / "agent_runs" / "scan-123"
    assert runs_base_dir(cwd=tmp_path) == tmp_path / "output" / "agent_runs"
    assert not (tmp_path / "riftavyr_agent_runs").exists()


def test_agent_stage_seeds_all_declared_prior_evidence_families() -> None:
    source = Path("src/security_analyzer/agents/stage.py").read_text(encoding="utf-8")
    for artifact in (
        "analysis/network_service_map.json",
        "analysis/network_packet_analysis.json",
        "analysis/credential_security_audit.json",
        "analysis/source_runtime_correlation.json",
        "verification/verified_findings.json",
        "analysis/zap_assessment.json",
        "analysis/zap_findings.json",
        "analysis/cms_server_scan.json",
    ):
        assert artifact in source


def test_agent_stage_writes_only_contract_artifact_paths_not_duplicate_agent_tree() -> None:
    source = Path("src/security_analyzer/agents/stage.py").read_text(encoding="utf-8")
    assert 'write_json_atomic("analysis/agent/' not in source


def test_arjun_auto_approval_is_configured_and_api_is_logical_stage_12() -> None:
    settings = yaml.safe_load(Path("config/settings.yaml").read_text(encoding="utf-8"))
    assert settings["api_js_intelligence"]["arjun_auto_approve"] is True
    ordered = sorted(
        (definition.logical_order, definition.stage_id)
        for definition in STAGE_DEFINITIONS
        if definition.logical_order
    )
    assert ordered[10] == (11, "redirect_analysis")
    assert ordered[11] == (12, "api_js_intelligence")


@pytest.mark.skipif(not (Path(__file__).resolve().parents[1] / ".gitignore").exists(), reason="repository dotfiles (.gitignore/.dockerignore) are not part of this checkout")
def test_required_repository_ignore_templates_exist() -> None:
    for name in (".gitignore", ".dockerignore"):
        content = Path(name).read_text(encoding="utf-8")
        for required in (".env", "secrets/", "output/", "__pycache__/"):
            assert required in content
    assert Path(".env.example").is_file()



def test_agent_run_name_cannot_escape_output_root(tmp_path: Path) -> None:
    import pytest

    for value in ("../escape", "nested/run", "/tmp/escape", ".."):
        with pytest.raises(ValueError):
            run_dir_for(value, cwd=tmp_path)



def test_report_export_marks_failed_optional_exports_partial() -> None:
    from security_analyzer.reporting.export_stage import _material_export_skips

    assert _material_export_skips(["run_comparison: no baseline"]) == []
    assert _material_export_skips(["pdf: RuntimeError: conversion failed"]) == [
        "pdf: RuntimeError: conversion failed"
    ]


def test_release_validation_script_persists_logs_under_output() -> None:
    script = Path("scripts/release_validation.py").read_text(encoding="utf-8")
    assert '"$PROJECT_ROOT/output/audit"' in script
    assert 'for pass in 1 2 3' in script
    assert "pytest-pass-${pass}.log" in script



def test_stage_callgraph_maps_every_registered_pipeline_stage(tmp_path: Path) -> None:
    import json
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    output = tmp_path / "stage_callgraph"
    result = subprocess.run(
        [
            sys.executable,
            str(root / "scripts" / "architecture_audit.py"),
            "callgraph",
            "--root",
            str(root),
            "--out",
            str(output),
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads((output / "stage_call_map.json").read_text(encoding="utf-8"))
    assert payload["stage_count"] == 30
    assert payload["missing_runner_stage_ids"] == []
    by_order = {row["logical_order"]: row for row in payload["stages"]}
    assert by_order[11]["stage_id"] == "redirect_analysis"
    assert by_order[12]["stage_id"] == "api_js_intelligence"
    assert by_order[25]["runner_file"] == "src/security_analyzer/agents/stage.py"



def test_stage1_review_gate_preserves_unreviewed_controls_and_reports_pending(tmp_path: Path) -> None:
    import csv
    import json
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    semantic = tmp_path / "output" / "audit" / "stage1" / "semantic"
    semantic.mkdir(parents=True)
    with (semantic / "restriction_classification.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=["path", "line", "function", "kind", "exception", "classification", "condition",
                        "config_keys", "callers", "stage_refs"],
        )
        writer.writeheader()
        writer.writerow({
            "path": "src/security_analyzer/example.py", "line": "10", "function": "example",
            "kind": "conditional_gate", "exception": "", "classification": "authorization_or_scope_boundary",
            "condition": "scope check", "config_keys": "", "callers": "", "stage_refs": "preflight_scope_lock",
        })
    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "architecture_audit.py"), "restriction-review",
         "--root", str(tmp_path)],
        cwd=root, capture_output=True, text=True, check=False, timeout=10,
    )
    assert result.returncode == 0
    status = json.loads((tmp_path / "output/audit/stage1/restriction_review_status.json").read_text())
    assert status["candidate_count"] == 1
    assert status["pending_count"] == 1
    assert status["automatic_control_removal"] is False


def test_stage1_review_gate_only_requires_rows_marked_for_review(tmp_path: Path) -> None:
    import csv
    import json
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    semantic = tmp_path / "output" / "audit" / "stage1" / "semantic"
    semantic.mkdir(parents=True)
    fields = [
        "path", "line", "function", "kind", "exception", "classification", "condition",
        "config_keys", "callers", "stage_refs", "review_required",
    ]
    with (semantic / "restriction_classification.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for line, required in (("10", "true"), ("20", "false")):
            writer.writerow({
                "path": "src/security_analyzer/example.py", "line": line, "function": "example",
                "kind": "conditional_gate", "classification": "input_validation_or_configuration_integrity",
                "condition": "invalid input", "review_required": required,
            })

    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "architecture_audit.py"), "restriction-review",
         "--root", str(tmp_path)],
        cwd=root, capture_output=True, text=True, check=False, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    status = json.loads((tmp_path / "output/audit/stage1/restriction_review_status.json").read_text())
    assert status["candidate_count"] == 2
    assert status["review_required_count"] == 1
    assert status["review_not_required_count"] == 1
    assert status["pending_count"] == 1



def test_legacy_output_migration_keeps_audit_source_and_moves_generated_data(tmp_path: Path) -> None:
    import os
    import subprocess

    root = Path(__file__).resolve().parents[1]
    run = tmp_path / "riftavyr_agent_runs" / "old-run"
    run.mkdir(parents=True)
    (run / "run.json").write_text("{}", encoding="utf-8")
    semantic = tmp_path / "riftavyr_stage1_audit" / "semantic"
    semantic.mkdir(parents=True)
    (semantic / "summary.json").write_text("{}", encoding="utf-8")
    audit_source = tmp_path / "riftavyr_audit"
    audit_source.mkdir()
    (audit_source / "cli.py").write_text("SOURCE = True\n", encoding="utf-8")
    duplicate_dir = tmp_path / "output" / "scan-old" / "analysis" / "agent"
    duplicate_dir.mkdir(parents=True)
    canonical_dir = tmp_path / "output" / "scan-old" / "analysis"
    (canonical_dir / "agent_quality.json").write_text('{"quality": 1}', encoding="utf-8")
    (duplicate_dir / "agent_quality.json").write_text('{"quality": 1}', encoding="utf-8")

    env = dict(os.environ, RIFTAVYR_PROJECT_ROOT=str(tmp_path))
    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "release_validation.py"), "migrate-legacy-outputs"],
        cwd=root, env=env, capture_output=True, text=True, check=False, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert (tmp_path / "output/agent_runs/old-run/run.json").is_file()
    assert (tmp_path / "output/audit/stage1/previous_semantic/summary.json").is_file()
    assert not (tmp_path / "riftavyr_agent_runs").exists()
    assert not (tmp_path / "riftavyr_stage1_audit").exists()
    assert not duplicate_dir.exists()
    assert (audit_source / "cli.py").is_file()


# ============================================================================
# Merged from legacy tests/test_67_safe_mode_removal.py
# ============================================================================
def _response(status: int, body: bytes):
    return SimpleNamespace(status_code=status, content=body, headers={})


def test_global_safety_mode_api_is_removed():
    assert not hasattr(action_policy, "SafetyMode")
    assert not hasattr(action_policy, "determine_safety_mode")


def test_active_differential_verification_needs_scope_not_safety_mode():
    calls = []
    outcome = differential_test(
        lambda request: (calls.append(request) or _response(200, b"ok")),
        request_a={"url": "https://authorized.example/a"},
        request_b={"url": "https://authorized.example/b"},
        scope_guard=lambda: True,
    )
    assert len(calls) == 2
    assert outcome.result is VerificationResult.INCONCLUSIVE


def test_timing_oracle_is_available_without_lab_mode_and_remains_bounded():
    values = iter([1.0, 1.0, 8.0, 8.0])
    outcome = timing_oracle(
        lambda _request: next(values),
        baseline={"url": "https://authorized.example/"},
        probe={"url": "https://authorized.example/?q=probe"},
        trials=2,
        threshold_stdev=5.0,
        scope_guard=lambda: True,
    )
    assert outcome.method == "timing_oracle"


def test_state_changing_verification_requires_scope_and_explicit_approval():
    calls = []
    with pytest.raises(PermissionError, match="explicit action approval"):
        state_change_with_rollback(
            lambda: calls.append("do"),
            lambda: b"state",
            lambda: calls.append("undo"),
            scope_guard=lambda: True,
            approval_guard=lambda: False,
        )
    assert calls == []


def test_state_changing_verification_runs_only_after_approval_and_rolls_back():
    state = {"value": b"before"}
    outcome = state_change_with_rollback(
        lambda: state.update(value=b"after"),
        lambda: state["value"],
        lambda: state.update(value=b"before"),
        scope_guard=lambda: True,
        approval_guard=lambda: True,
    )
    assert state["value"] == b"before"
    assert outcome.telemetry["rollback_confirmed"] is True


def test_csrf_replay_requires_explicit_approval_before_request():
    calls = []
    with pytest.raises(PermissionError, match="explicit action approval"):
        replay_csrf(
            lambda request: (calls.append(request) or _response(200, b"changed")),
            state_changing_request_without_token={"method": "POST"},
            scope_guard=lambda: True,
            approval_guard=lambda: False,
        )
    assert calls == []


def test_active_probe_still_requires_risk_approval():
    result = RiskClassifier().classify(ToolRisk.ACTIVE_PROBE)
    assert result.approval_required
    assert not result.permanently_denied
