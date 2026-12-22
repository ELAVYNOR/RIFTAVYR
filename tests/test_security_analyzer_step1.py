"""Security Analyzer step 1: import smoke, installer, CLI quickstart and stage registry.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_01_module_import_smoke.py
- tests/test_02_installer_and_dependencies.py
- tests/test_03_cli_quickstart_and_audit_watcher.py
- tests/test_04_pipeline_stage_registry_contract.py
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


import importlib  # noqa: E402
import pkgutil  # noqa: E402

# ==========================================================================
# Source section 1/2: test_quickstart_commands__riftavyr_audit_watcher.py
# ==========================================================================
# ============================================================================
# merged from test_quickstart_commands.py
# ============================================================================
import re  # noqa: E402
import subprocess  # noqa: E402

# ==========================================================================
# Source section 1/3: test_native_installer_step1.py
# ==========================================================================
from pathlib import Path  # noqa: E402

import security_analyzer  # noqa: E402
from security_analyzer.core.installer.models import DependencySpec  # noqa: E402
from security_analyzer.core.installer.platform import UnsupportedPlatformError, normalize_architecture  # noqa: E402
from security_analyzer.core.installer.registry import (  # noqa: E402
    PROFILES,
    apt_packages_for,
    dependencies_for,
)
from security_analyzer.core.installer.release_tools import ReleaseInstallError, safe_extract  # noqa: E402
from security_analyzer.core.stage_registry import (  # noqa: E402
    DEFAULT_STAGE_DEFINITIONS,
    STAGE_DEFINITIONS,
    active_stage_ids,
    definition_by_id,
    definitions_for_config,
)
from security_analyzer.core.stage_registry import StageStatus as StageStatus__04_pipeline_stage_registry  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_01_module_import_smoke.py
# ============================================================================
# Optional-dependency packages: a missing one is a skip, never a failure.
_OPTIONAL_ROOTS = {"agents", "textual", "playwright", "docker", "weasyprint", "reportlab", "openai", "litellm", "mcp", "rich"}
_SKIP_PREFIXES = ("security_analyzer.agent_engine",)  # needs the optional agent SDK (see conftest)


def _module_names() -> list[str]:
    names = []
    for info in pkgutil.walk_packages(security_analyzer.__path__, prefix="security_analyzer."):
        if info.name.startswith(_SKIP_PREFIXES) or info.name.endswith("__main__"):
            continue
        names.append(info.name)
    return sorted(names)


MODULES = _module_names()


def test_package_exposes_modules() -> None:
    assert len(MODULES) > 100
    for required in ("security_analyzer.cli", "security_analyzer.main", "security_analyzer.core.orchestrator",
                     "security_analyzer.core.stage_registry", "security_analyzer.discovery.domain_enumeration"):
        assert required in MODULES


@pytest.mark.parametrize("module_name", MODULES)
def test_module_imports(module_name: str) -> None:
    try:
        importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        root = (exc.name or "").split(".")[0]
        if root in _OPTIONAL_ROOTS:
            pytest.skip(f"optional dependency missing: {root}")
        raise


# ============================================================================
# Merged from legacy tests/test_02_installer_and_dependencies.py
# ============================================================================
def test_profiles_are_known_and_have_expected_base_packages():
    assert set(PROFILES) == {"core-only", "browser-enabled", "python-runtime", "full-scanner"}
    assert not dependencies_for("python-runtime")
    assert "curl" in apt_packages_for("core-only")
    assert "dnsutils" in apt_packages_for("full-scanner")
    assert "golang-go" in apt_packages_for("full-scanner")


def test_full_scanner_go_registry_contains_existing_required_tools():
    names = {item.name for item in dependencies_for("full-scanner")}
    assert {"subfinder", "nuclei", "ffuf"} <= names


@pytest.mark.parametrize(("raw", "expected"), [
    ("x86_64", "amd64"), ("amd64", "amd64"),
    ("aarch64", "arm64"), ("arm64", "arm64"),
])
def test_architecture_normalization(raw, expected):
    assert normalize_architecture(raw) == expected


def test_unsupported_architecture_is_rejected():
    with pytest.raises(UnsupportedPlatformError):
        normalize_architecture("i386")


def test_release_extractor_rejects_path_traversal(tmp_path: Path):
    import zipfile
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../escape.txt", "bad")
    with pytest.raises(ReleaseInstallError):
        safe_extract(archive, tmp_path / "out")


def test_full_scanner_doctor_profile_covers_runtime_extras():
    from security_analyzer.core.dependency_manager import DependencyManager

    profile = DependencyManager.PROFILES["full-scanner"]
    assert {"agents", "openai", "litellm", "docker", "mcp", "textual"} <= profile["modules"]
    assert {"curl", "katana", "httpx-toolkit"} <= profile["cli"]


def test_httpx_toolkit_has_projectdiscovery_binary_alias():
    from security_analyzer.core.dependency_manager import DependencyManager

    assert DependencyManager.BINARY_ALIASES["httpx-toolkit"] == ("httpx-toolkit", "httpx")


# ==========================================================================
# Source section 2/3: test_native_installer_step2.py
# ==========================================================================
from pathlib import Path  # noqa: E402

from security_analyzer.core.installer.assets import AssetProvisioner, _count_wordlist, _usable_yaml_tree  # noqa: E402
from security_analyzer.core.installer.models import InstallStatus  # noqa: E402
from security_analyzer.core.installer.package_manager import AptPackageManager  # noqa: E402
from security_analyzer.core.installer.specialist_tools import GO_SCANNER_TOOLS  # noqa: E402


def test_wordlist_counter_ignores_blank_and_comment_lines(tmp_path: Path) -> None:
    path = tmp_path / "words.txt"
    path.write_text("admin\n\n# comment\napi\n", encoding="utf-8")
    assert _count_wordlist(path) == 2


def test_wordlist_symlink_is_not_accepted(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_text("admin\n", encoding="utf-8")
    link = tmp_path / "words.txt"
    link.symlink_to(target)
    assert _count_wordlist(link) == 0


def test_nuclei_templates_require_yaml_files(tmp_path: Path) -> None:
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "README.md").write_text("templates", encoding="utf-8")
    assert not _usable_yaml_tree(templates)
    (templates / "example.yaml").write_text("id: example\n", encoding="utf-8")
    assert _usable_yaml_tree(templates)


def test_asset_provisioner_skips_valid_existing_wordlist(tmp_path: Path) -> None:
    target = tmp_path / "config" / "wordlists" / "riftavyr-directories.txt"
    target.parent.mkdir(parents=True)
    target.write_text("admin\napi\n", encoding="utf-8")
    result = AssetProvisioner().install_wordlist(tmp_path)
    assert result.status == InstallStatus.SKIPPED
    assert "2 entries" in result.message


def test_asset_provisioner_refuses_existing_invalid_templates_directory(tmp_path: Path) -> None:
    target = tmp_path / "config" / "nuclei-templates"
    target.mkdir(parents=True)
    (target / "README.md").write_text("not a template", encoding="utf-8")
    result = AssetProvisioner().install_nuclei_templates(tmp_path)
    assert result.status == InstallStatus.FAILED
    assert "refusing to overwrite" in result.message.lower()


def test_specialist_go_tools_are_optional_and_pinned() -> None:
    assert {item.name for item in GO_SCANNER_TOOLS} == {"gau", "waybackurls", "naabu"}
    assert all(item.optional and item.version and "@" in (item.go_module or "") for item in GO_SCANNER_TOOLS)


def test_apt_package_installed_handles_missing_dpkg(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda _name: None)
    assert AptPackageManager.package_installed("nmap") is False


def test_configured_custom_wordlist_is_populated_from_project_generator(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path
    settings = root / "config" / "settings.yaml"
    settings.parent.mkdir(parents=True)
    settings.write_text("wordlists:\n  directories: custom/paths.txt\n", encoding="utf-8")
    default = root / "config" / "wordlists" / "riftavyr-directories.txt"
    default.parent.mkdir(parents=True)
    default.write_text("admin\napi\n", encoding="utf-8")
    result = AssetProvisioner().install_wordlist(root)
    custom = root / "custom" / "paths.txt"
    assert result.status == InstallStatus.SUCCESS
    assert custom.read_text(encoding="utf-8") == "admin\napi\n"


def test_browser_provisioner_skips_when_existing_chromium_launches(tmp_path: Path, monkeypatch) -> None:
    from security_analyzer.core.installer.browser import BrowserProvisioner

    interpreter = tmp_path / "python"
    interpreter.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(BrowserProvisioner, "_launch_probe", lambda *_args: (True, ""))
    result = BrowserProvisioner().install(interpreter)
    assert result.status == InstallStatus.SKIPPED


# ==========================================================================
# Source section 3/3: test_dependency_manager_verification.py
# ==========================================================================

from security_analyzer.core.dependency_manager import DependencyManager  # noqa: E402
from security_analyzer.core.installer.go_tools import GoToolInstaller  # noqa: E402


def test_curl_is_verified_from_its_version_banner(monkeypatch) -> None:
    monkeypatch.setattr("security_analyzer.core.dependency_manager.shutil.which", lambda _name: "/usr/bin/curl")
    monkeypatch.setattr(
        "security_analyzer.core.dependency_manager.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout="curl 8.14.0 (x86_64-pc-linux-gnu) libcurl/8.14.0", stderr=""
        ),
    )

    status = DependencyManager().check_cli_tool(
        "curl", required=True, version_args=["--version"]
    )

    assert status.available is True
    assert status.path_or_module == "/usr/bin/curl"
    assert "curl 8.14.0" in status.version


def test_whatweb_identity_output_is_accepted_even_when_version_flag_exits_one(monkeypatch) -> None:
    monkeypatch.setattr("security_analyzer.core.dependency_manager.shutil.which", lambda _name: "/usr/bin/whatweb")
    monkeypatch.setattr(
        "security_analyzer.core.dependency_manager.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 1, stdout="WhatWeb version 0.6.3", stderr=""
        ),
    )

    status = DependencyManager().check_cli_tool(
        "whatweb", required=False, version_args=["--version"],
        presence_only="whatweb" in DependencyManager.PRESENCE_ONLY_CLI_COMMANDS,
    )

    assert status.available is True


def _go_spec() -> DependencySpec:
    return DependencySpec(
        name="subfinder",
        kind="go",
        required_profiles=frozenset({"full-scanner"}),
        description="test",
        go_module="example/subfinder@v2.6.7",
        version="v2.6.7",
        executable="subfinder",
        version_args=("-version",),
        verify_identity=("subfinder", "projectdiscovery"),
    )


def test_existing_newer_go_binary_is_accepted_without_downgrade(monkeypatch) -> None:
    monkeypatch.setattr(
        "security_analyzer.core.installer.go_tools.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout="[INF] Current Version: v2.17.0 subfinder", stderr=""
        ),
    )

    assert GoToolInstaller._verify("/usr/local/bin/subfinder", _go_spec()) is True
    assert GoToolInstaller._verify(
        "/usr/local/bin/subfinder", _go_spec(), require_version=True
    ) is False


def test_installed_go_binary_must_match_requested_pin(monkeypatch) -> None:
    monkeypatch.setattr(
        "security_analyzer.core.installer.go_tools.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout="[INF] Current Version: v2.6.7 subfinder", stderr=""
        ),
    )

    assert GoToolInstaller._verify(
        "/tmp/riftavyr/subfinder", _go_spec(), require_version=True
    ) is True


def test_known_optional_tool_probe_and_identity_markers_are_correct() -> None:
    manager = DependencyManager()

    assert manager.OPTIONAL_CLI_COMMANDS["john"] == ["--list=build-info"]
    assert "whatweb" in manager.PRESENCE_ONLY_CLI_COMMANDS
    assert "framework version" in manager.IDENTITY_MARKERS["msfconsole"]


# ============================================================================
# Merged from legacy tests/test_03_cli_quickstart_and_audit_watcher.py
# ============================================================================
ROOT = Path(__file__).resolve().parents[1]
QUICKSTART_PATH = ROOT / "docs/quickstart.md"
QUICKSTART = (QUICKSTART_PATH if QUICKSTART_PATH.is_file() else ROOT / "README.md").read_text(encoding="utf-8")
SUBCOMMANDS = {
    "agent", "attack", "cleanup", "compare", "diff", "doctor", "export", "history", "import",
    "report", "resume", "scan", "stages", "status", "verify", "verify-project",
}
HOST_COMMANDS = {"init", "up", "down", "update", "logs", "/u"}


def _riftavyr_commands() -> list[str]:
    commands = []
    for block in re.findall(r"```(?:bash|sh|shell)?\n(.*?)```", QUICKSTART, flags=re.S):
        for line in block.splitlines():
            line = line.strip().removeprefix("$").strip()
            if line.startswith("riftavyr "):
                commands.append(line)
    return commands


def test_quickstart_commands_use_known_entry_points() -> None:
    commands = _riftavyr_commands()
    assert commands, "quickstart/README contains no riftavyr command"
    for command in commands:
        parts = command.split()
        if len(parts) > 1 and not parts[1].startswith("-"):
            assert parts[1] in SUBCOMMANDS | HOST_COMMANDS, f"unknown quickstart command: {command}"


def test_riftavyr_cli_help_runs_offline() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    result = subprocess.run(
        [sys.executable, "-m", "security_analyzer", "--help"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0


# ============================================================================
# merged from test_riftavyr_audit_watcher.py
# ============================================================================
"""Strict stage watcher: a step must be 100% verified before the next step starts."""

import io  # noqa: E402

import pytest  # noqa: E402

from riftavyr_audit.stage_watcher import EXIT_STRICT_BLOCKED, StageWatcher  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import ArtifactSpec, StageDefinition, StageResult, StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402


def _build(tmp_path: Path, behaviours: dict[str, object], interactive=False, answers=()):
    ids = list(behaviours)
    defs = tuple(
        StageDefinition(i, i.title(), "test", dependencies=(ids[n - 1],) if n else (),
                        artifacts=(ArtifactSpec(f"test/{i}.json", ("schema_version", "scan_id", "stage_id", "items")),))
        for n, i in enumerate(ids))
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://example.test")
    orch = PipelineOrchestrator(target="https://example.test", workspace=ws,
                                scope_engine=ScopeEngine(ScopePolicy(allowed_domains=["example.test"])),
                                coverage=CoverageTracker(ws), config={}, definitions=defs)
    ran: list[str] = []

    def make(stage_id):
        def runner(ctx, sd):
            ran.append(stage_id)
            mode = behaviours[stage_id]
            if callable(mode):
                mode = mode(len([r for r in ran if r == stage_id]))
            if mode == "crash":
                raise KeyError("boom_key")
            ctx.workspace.write_json_atomic(f"test/{stage_id}.json", {
                "schema_version": "1.0", "scan_id": ctx.workspace.scan_id, "stage_id": stage_id,
                "items": [] if mode == "empty" else [1]})
            if mode == "fake":
                return StageResult(stage_id, StageStatus.SUCCESS, "ok", [f"test/{stage_id}.json"],
                                   {"targets_total": 5, "targets_tested": 0})
            if mode == "partial":
                return StageResult(stage_id, StageStatus.PARTIAL, "nuclei not installed", [f"test/{stage_id}.json"])
            return StageResult(stage_id, StageStatus.SUCCESS, "done", [f"test/{stage_id}.json"], {"targets_total": 1, "targets_tested": 1})
        return runner
    for i in ids:
        orch.register_runner(i, make(i))
    out = io.StringIO()
    answers_iter = iter(answers)
    import builtins
    builtins.input = lambda *_: next(answers_iter)  # type: ignore[assignment]
    watcher = StageWatcher(orch, interactive=interactive, project_root=tmp_path, stream=out).install()
    return orch, watcher, ran, out


def test_missing_idor_credentials_are_logged_as_skip_and_pipeline_continues(tmp_path):
    defs = (
        StageDefinition(
            "authorization_idor",
            "Multi-Identity Authorization & IDOR Analysis",
            "test",
            artifacts=(ArtifactSpec(
                "analysis/authorization_matrix.json",
                ("schema_version", "scan_id", "stage_id", "tests"),
            ),),
        ),
        StageDefinition(
            "evidence_verification",
            "Evidence Verification",
            "test",
            dependencies=("authorization_idor",),
            optional_dependencies=("authorization_idor",),
            artifacts=(ArtifactSpec(
                "verification/evidence.json",
                ("schema_version", "scan_id", "stage_id", "items"),
            ),),
        ),
    )
    ws = WorkspaceManager(project_root=tmp_path)
    ws.init_scan("https://example.test")
    orch = PipelineOrchestrator(
        target="https://example.test",
        workspace=ws,
        scope_engine=ScopeEngine(ScopePolicy(allowed_domains=["example.test"])),
        coverage=CoverageTracker(ws),
        config={},
        definitions=defs,
    )
    ran = []

    def skip_idor(ctx, stage):
        ran.append(stage.stage_id)
        ctx.workspace.write_json_atomic("analysis/authorization_matrix.json", {
            "schema_version": "1.1",
            "scan_id": ctx.workspace.scan_id,
            "stage_id": stage.stage_id,
            "tests": [],
        })
        return StageResult(
            stage_id=stage.stage_id,
            status=StageStatus.SKIPPED,
            summary="No two authenticated identities; credential profiles unavailable.",
            metrics={
                "skip_reason_code": "AUTH_IDENTITIES_UNAVAILABLE",
                "targets_total": 0,
                "targets_tested": 0,
                "targets_skipped": 0,
            },
        )

    def run_evidence(ctx, stage):
        ran.append(stage.stage_id)
        path = "verification/evidence.json"
        ctx.workspace.write_json_atomic(path, {
            "schema_version": "1.0",
            "scan_id": ctx.workspace.scan_id,
            "stage_id": stage.stage_id,
            "items": ["continued"],
        })
        return StageResult(
            stage_id=stage.stage_id,
            status=StageStatus.SUCCESS,
            summary="Evidence verification continued.",
            artifacts=[path],
            metrics={"targets_total": 1, "targets_tested": 1},
        )

    orch.register_runner("authorization_idor", skip_idor)
    orch.register_runner("evidence_verification", run_evidence)
    out = io.StringIO()
    watcher = StageWatcher(orch, interactive=False, project_root=tmp_path, stream=out).install()
    orch.run()

    assert ran == ["authorization_idor", "evidence_verification"]
    assert orch.state["stages"]["authorization_idor"]["artifacts"] == [
        "analysis/authorization_matrix.json"
    ]
    assert watcher.records["authorization_idor"]["verdict"] == "CONTINUED_WITH_RISK"
    assert watcher.records["authorization_idor"]["issues"][0]["code"] == "STAGE_SKIPPED_MISSING_CREDENTIALS"
    assert "CONTINUE WITH RISK" in out.getvalue()


def test_all_clean_is_100_percent(tmp_path):
    orch, w, ran, out = _build(tmp_path, {"a": "ok", "b": "ok"})
    orch.run()
    assert ran == ["a", "b"] and w.final_report() == 0
    assert "2/2 steps verified 100%" in out.getvalue()


@pytest.mark.parametrize("mode,needle", [("fake", "FAKE_SUCCESS_NOTHING_TESTED"), ("partial", "STAGE_PARTIAL"),
                                         ("crash", "UNHANDLED_EXCEPTION"), ("empty", "EMPTY_ARTIFACT")])
def test_blocks_next_step(tmp_path, mode, needle):
    orch, w, ran, out = _build(tmp_path, {"a": "ok", "b": mode, "c": "ok"})
    orch.run()
    assert ran == ["a", "b"], "step c must NOT start while b is not 100%"
    assert needle in out.getvalue() and w.final_report() == EXIT_STRICT_BLOCKED
    assert "NOT_REACHED" in out.getvalue()


def test_retry_after_fix_moves_on(tmp_path):
    orch, w, ran, out = _build(tmp_path, {"a": "ok", "b": lambda n: "crash" if n == 1 else "ok", "c": "ok"},
                               interactive=True, answers=["r"])
    orch.run()
    assert ran == ["a", "b", "b", "c"] and w.final_report() == 0


def test_accept_is_recorded_and_not_100(tmp_path):
    orch, w, ran, out = _build(tmp_path, {"a": "partial", "b": "ok"}, interactive=True, answers=["a"])
    orch.run()
    assert ran == ["a", "b"] and w.final_report() == EXIT_STRICT_BLOCKED
    assert "ACCEPTED_WITH_RISK" in out.getvalue()


def test_reusable_partial_continues_downstream_but_is_not_100(tmp_path, monkeypatch):
    import riftavyr_audit.stage_watcher as watcher_module

    # The eligibility predicate is independently covered by the browser-capture
    # recovery check; this isolates the watcher's continue-with-risk orchestration.
    monkeypatch.setattr(watcher_module, "_is_reusable_browser_partial", lambda *args: True)
    orch, watcher, ran, out = _build(tmp_path, {"a": "partial", "b": "ok"})
    orch.run()
    assert ran == ["a", "b"]
    assert "CONTINUE WITH RISK" in out.getvalue()
    assert "2/2 steps verified 100%" not in out.getvalue()
    assert watcher.final_report() == EXIT_STRICT_BLOCKED


def test_real_browser_partial_eligibility_accepts_playwright_timeout(tmp_path):
    from types import SimpleNamespace

    from riftavyr_audit.stage_watcher import _is_reusable_browser_partial

    class Workspace:
        def read_json(self, path):
            assert path == "browser/crawl_routes.json"
            return {"navigation_errors": [{
                "error": "TimeoutError: Page.goto: Timeout 15000ms exceeded.",
                "failure_class": "CONNECTIVITY_OR_NAVIGATION_TIMEOUT",
            }]}

    result = SimpleNamespace(reusable_partial=True)
    metrics = {"targets_tested": 38, "network_exchanges": 848}
    assert _is_reusable_browser_partial(
        Workspace(), "browser_capture", result, "PARTIAL", metrics
    ) is True


def test_real_browser_partial_eligibility_rejects_tls_failure(tmp_path):
    from types import SimpleNamespace

    from riftavyr_audit.stage_watcher import _is_reusable_browser_partial

    class Workspace:
        def read_json(self, path):
            return {"navigation_errors": [{
                "error": "net::ERR_CERT_AUTHORITY_INVALID",
                "failure_class": "TLS_CA_FAILURE",
            }]}

    result = SimpleNamespace(reusable_partial=True)
    metrics = {"targets_tested": 38, "network_exchanges": 848}
    assert _is_reusable_browser_partial(
        Workspace(), "browser_capture", result, "PARTIAL", metrics
    ) is False


# ==========================================================================
# Source section 2/2: test_riftavyr_audit_watcher_auth_optional.py
# ==========================================================================
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from riftavyr_audit.stage_watcher import BLOCKER, NOTE, WARNING, evaluate_stage  # noqa: E402


def _auth_stage_case(tmp_path: Path, *, authenticated: bool = False):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    coverage = CoverageTracker(workspace)
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "auth_session_lifecycle")
    before = coverage.snapshot()
    auth_method = "bearer_token" if authenticated else "anonymous"
    workspace.write_json_atomic("analysis/auth_sessions.json", {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": stage.stage_id,
        "authenticated_identities": 1 if authenticated else 0,
        "records": [{
            "identity": {
                "identity_id": "user_a" if authenticated else "anonymous",
                "auth_method": auth_method,
                "authenticated": authenticated,
                "session_valid": authenticated,
            },
            "validation": {"state": "authenticated" if authenticated else "anonymous"},
        }],
    })
    workspace.write_json_atomic("analysis/auth_brute_force_audit.json", {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": stage.stage_id,
        "status": "SKIPPED",
    })
    coverage.record_skipped_check(
        stage.stage_id,
        "authenticated_identities",
        "No authenticated identities configured; authorization/IDOR and business-logic coverage will be limited",
    )
    after = coverage.snapshot()
    result = StageResult(
        stage_id=stage.stage_id,
        status=StageStatus.SUCCESS,
        summary=(
            "Initialized 1 identity context(s) "
            "(0 authenticated, 0 failed; mode=anonymous_only)"
        ) if not authenticated else "Initialized 1 identity context(s) (1 authenticated, 0 failed)",
        artifacts=["analysis/auth_sessions.json"],
        metrics={"targets_total": 1, "targets_tested": 1, "targets_skipped": 0},
    )
    issues = evaluate_stage(
        workspace=workspace,
        stage_def=stage,
        result=result,
        started_wall=time.time() - 1,
        log_offset=0,
        coverage_before=before,
        coverage_after=after,
        project_root=tmp_path,
    )
    return issues


def test_anonymous_only_auth_skip_is_non_blocking_and_reported(tmp_path: Path):
    issues = _auth_stage_case(tmp_path)
    assert not any(issue.severity in {BLOCKER, WARNING} for issue in issues)
    assert any(issue.code == "EXPECTED_ANONYMOUS_ONLY_SKIP" for issue in issues)


def test_authenticated_identity_skip_is_not_downgraded(tmp_path: Path):
    issues = _auth_stage_case(tmp_path, authenticated=True)
    assert any(
        issue.code == "SKIPPED_CHECK" and issue.severity == WARNING
        for issue in issues
    )


def test_skipped_auth_lifecycle_without_identities_is_non_blocking(tmp_path: Path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "auth_session_lifecycle")
    summary = "Skipped: no authenticated identities configured"

    issues = evaluate_stage(
        workspace=workspace,
        stage_def=stage,
        result=StageResult(stage_id=stage.stage_id, status=StageStatus.SKIPPED, summary=summary),
        started_wall=time.time() - 1,
        log_offset=0,
        coverage_before={},
        coverage_after={},
        project_root=tmp_path,
    )

    assert [issue.code for issue in issues] == ["STAGE_SKIPPED_MISSING_CREDENTIALS"]
    assert issues[0].severity == NOTE
    assert issues[0].evidence == summary


def test_real_browser_partial_eligibility_accepts_multiple_timeouts_and_empty_errors():
    from types import SimpleNamespace

    from riftavyr_audit.stage_watcher import _is_reusable_browser_partial

    class Workspace:
        def __init__(self, errors):
            self._errors = errors

        def read_json(self, path):
            assert path == "browser/crawl_routes.json"
            return {"navigation_errors": self._errors}

    result = SimpleNamespace(reusable_partial=True)
    metrics = {"targets_tested": 28, "network_exchanges": 639}

    assert _is_reusable_browser_partial(
        Workspace([
            {"error": "TimeoutError: Page.goto: Timeout 45000ms exceeded.", "failure_class": "CONNECTIVITY_OR_NAVIGATION_TIMEOUT"},
            {"error": "TimeoutError: Page.goto: Timeout 39046ms exceeded.", "failure_class": "CONNECTIVITY_OR_NAVIGATION_TIMEOUT"},
        ]),
        "browser_capture", result, "PARTIAL", metrics,
    ) is True

    assert _is_reusable_browser_partial(
        Workspace([]),
        "browser_capture", result, "PARTIAL", metrics,
    ) is True


def test_browser_capture_partial_with_multiple_timeouts_is_non_blocking(tmp_path: Path):
    stage = next(item for item in STAGE_DEFINITIONS if item.stage_id == "browser_capture")
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test/")
    coverage = CoverageTracker(workspace)
    before = coverage.snapshot()

    workspace.write_json_atomic("browser/input_manifest.json", {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": stage.stage_id,
        "source_stage": "http_probing",
        "eligible_urls": ["https://example.test/"],
        "excluded_origins": [],
    })
    workspace.write_json_atomic("browser/proxy_history_summary.json", {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": stage.stage_id,
        "proxy_enabled": False,
        "requests_seen": 1,
    })
    workspace.write_json_atomic("browser/crawl_routes.json", {
        "schema_version": "1.1",
        "scan_id": workspace.scan_id,
        "stage_id": stage.stage_id,
        "visited_pages": [{"url": "https://example.test/"}],
        "navigation_errors": [
            {"url": "https://console.example.test/", "error": "TimeoutError: Page.goto: Timeout 15000ms exceeded.", "failure_class": "CONNECTIVITY_OR_NAVIGATION_TIMEOUT"},
            {"url": "https://example.test/features", "error": "TimeoutError: Page.goto: Timeout 45000ms exceeded.", "failure_class": "CONNECTIVITY_OR_NAVIGATION_TIMEOUT"},
        ],
        "unreachable_origins": [{"origin": "https://console.example.test", "failure_class": "CONNECTIVITY_OR_NAVIGATION_TIMEOUT"}],
        "network_exchanges": [{"url": "https://example.test/api"}],
        "endpoints": [{"url": "https://example.test/api"}],
    })
    workspace.write_json_atomic("browser/out_of_scope_observed.json", {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": stage.stage_id,
        "count": 1,
        "hosts": ["outside.example"],
        "items": [{
            "host": "outside.example",
            "url": "https://outside.example/path?token=%5BREDACTED%5D",
            "reason": "Host 'outside.example' is outside the assessment target",
            "check": "browser_redirect_url",
            "identity": "anonymous",
        }],
    })
    workspace.write_json_atomic("inventory/unified_endpoints.json", {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": stage.stage_id,
        "endpoints": [{"url": "https://example.test/"}],
    })
    workspace.write_json_atomic("inventory/contributions/browser_capture.json", {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": stage.stage_id,
        "endpoints": [{"url": "https://example.test/"}],
    })

    coverage.record_request_failure(stage.stage_id, "https://console.example.test/", "CONNECTIVITY_OR_NAVIGATION_TIMEOUT: TimeoutError: 15000ms")
    coverage.record_request_failure(stage.stage_id, "https://example.test/features", "CONNECTIVITY_OR_NAVIGATION_TIMEOUT: TimeoutError: 45000ms")
    coverage.record_skipped_check(
        stage.stage_id,
        "browser_redirect_url",
        "Host 'outside.example' is outside the assessment target",
    )
    after = coverage.snapshot()

    result = StageResult(
        stage_id=stage.stage_id,
        status=StageStatus.PARTIAL,
        reusable_partial=True,
        summary="Captured 1 Playwright page(s) across 1 identity context(s), 1 network exchange(s); Katana status: success, 1 endpoint(s) added; 0 failed and 0 skipped",
        artifacts=[
            "browser/input_manifest.json",
            "browser/crawl_routes.json",
            "browser/out_of_scope_observed.json",
            "inventory/unified_endpoints.json",
            "inventory/contributions/browser_capture.json",
        ],
        metrics={
            "targets_total": 2,
            "targets_tested": 1,
            "targets_skipped": 1,
            "network_exchanges": 1,
            "budget_blocked_requests": 1,
        },
    )
    issues = evaluate_stage(
        workspace=workspace,
        stage_def=stage,
        result=result,
        started_wall=time.time() - 1,
        log_offset=0,
        coverage_before=before,
        coverage_after=after,
        project_root=tmp_path,
    )
    assert not any(issue.severity in {BLOCKER, WARNING} for issue in issues), issues
    assert any(issue.code == "STAGE_PARTIAL_REUSABLE" for issue in issues)
    assert any(issue.code == "EXPECTED_PARTIAL_NAVIGATION_TIMEOUT" for issue in issues)
    assert any(issue.code == "OUT_OF_SCOPE_HOST_CAPTURED" for issue in issues)


# ============================================================================
# Merged from legacy tests/test_04_pipeline_stage_registry_contract.py
# ============================================================================
EXPECTED_CORE_ORDER = [
    "assessment_preflight", "domain_enumeration", "dns_intelligence_validation",
    "network_service_mapping", "http_probing", "auth_session_lifecycle", "browser_capture",
    "directory_discovery", "network_packet_analysis", "redirect_analysis", "api_js_intelligence",
    "security_review", "online_security_checks", "threat_model_planning",
    "sqlmap_assessment", "zap_assessment", "nuclei_assessment",
    "authorization_idor", "business_logic_checks", "credential_security_audit",
    "evidence_verification", "consolidated_reporting", "report_export_history",
]


def test_stage_ids_are_unique_and_titled() -> None:
    ids = [d.stage_id for d in STAGE_DEFINITIONS]
    assert len(ids) == len(set(ids))
    assert all(d.title.strip() for d in STAGE_DEFINITIONS)


def test_default_stages_are_subset_of_all_stages() -> None:
    all_ids = {d.stage_id for d in STAGE_DEFINITIONS}
    assert {d.stage_id for d in DEFAULT_STAGE_DEFINITIONS} <= all_ids


def test_core_pipeline_order_is_preserved() -> None:
    active = active_stage_ids({})
    positions = [active.index(stage) for stage in EXPECTED_CORE_ORDER if stage in active]
    assert positions == sorted(positions)
    assert active[0] == "assessment_preflight"
    assert active[-1] == "report_export_history"


@pytest.mark.parametrize("definition", STAGE_DEFINITIONS, ids=lambda d: d.stage_id)
def test_dependencies_exist(definition) -> None:
    known = {d.stage_id for d in STAGE_DEFINITIONS}
    assert set(definition.dependencies) <= known
    assert set(definition.optional_dependencies) <= set(definition.dependencies) | known
    assert definition.stage_id not in definition.dependencies


@pytest.mark.parametrize("definition", DEFAULT_STAGE_DEFINITIONS, ids=lambda d: d.stage_id)
def test_dependencies_run_before_dependents(definition) -> None:
    order = [d.stage_id for d in DEFAULT_STAGE_DEFINITIONS]
    for dependency in definition.dependencies:
        if dependency in order:
            assert order.index(dependency) < order.index(definition.stage_id)


@pytest.mark.parametrize("definition", STAGE_DEFINITIONS, ids=lambda d: d.stage_id)
def test_artifact_paths_are_relative_and_safe(definition) -> None:
    for spec in definition.artifacts:
        assert spec.relative_path and not spec.relative_path.startswith("/")
        assert ".." not in spec.relative_path.split("/")


def test_definition_by_id_roundtrip() -> None:
    for definition in STAGE_DEFINITIONS:
        assert definition_by_id(definition.stage_id) is definition


def test_definitions_for_config_toggles_agents() -> None:
    off = {d.stage_id for d in definitions_for_config({"agents": {"enabled": False}})}
    on = {d.stage_id for d in definitions_for_config({"agents": {"enabled": True}})}
    assert "ai_agent_investigation" in on
    assert off <= on


def test_stage_status_values() -> None:
    assert {s.value for s in StageStatus__04_pipeline_stage_registry} >= {"PENDING", "RUNNING", "SUCCESS", "PARTIAL", "FAILED", "SKIPPED"}


def test_browser_capture_does_not_require_authentication_stage_to_run() -> None:
    browser = next(d for d in STAGE_DEFINITIONS if d.stage_id == "browser_capture")
    assert "auth_session_lifecycle" not in browser.dependencies
    assert "http_probing" in browser.dependencies
