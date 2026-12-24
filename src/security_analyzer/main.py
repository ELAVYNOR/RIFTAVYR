from __future__ import annotations

import importlib.util
import logging
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Callable

import yaml

from security_analyzer.core.config_paths import config_file
from security_analyzer.core.config_validation import validate_settings
from security_analyzer.core.coverage_tracker import CoverageTracker
from security_analyzer.core.dependency_manager import DependencyManager
from security_analyzer.core.environment_snapshot import build_environment_snapshot
from security_analyzer.core.exceptions import ConfigurationError, SecurityAnalyzerError
from security_analyzer.core.nuclei_templates import resolve_nuclei_templates
from security_analyzer.core.orchestrator import PipelineOrchestrator
from security_analyzer.core.preflight import run_assessment_preflight
from security_analyzer.core.stage_registry import StageStatus, definitions_for_config, get_scan_profile
from security_analyzer.core.target_context import TargetContext
from security_analyzer.core.workspace import WorkspaceManager
from security_analyzer.deep_checks import run_authorization_idor, run_business_logic_checks
from security_analyzer.discovery import (
    run_http_probing,
    run_redirect_analysis,
)
from security_analyzer.integrations.cloud import (
    run_dns_intelligence_validation,
    run_network_service_mapping,
)
from security_analyzer.integrations.riftavyr_evolution import EvolutionLink
from security_analyzer.integrations.sast.stage import (
    run_source_intake_analysis,
    run_source_runtime_correlation,
)
from security_analyzer.intelligence.threat_model_stage import run_threat_model_planning
from security_analyzer.reporting import run_consolidated_reporting
from security_analyzer.reporting.export_stage import run_report_export_history
from security_analyzer.scanners import (
    run_online_security_checks,
    run_security_review,
)
from security_analyzer.tools.factory import build_stage_adapters


def resolve_settings_path(
    settings_path: Path | None,
    *,
    project_root: Path | None = None,
) -> Path | None:
    """Resolve the default settings file against the selected project root."""
    if settings_path is None:
        return config_file("settings.yaml", project_root)
    if settings_path == Path("config/settings.yaml"):
        # When a project root is supplied, prefer its config over a coincidental
        # config/settings.yaml in the caller's current working directory.
        resolved_default = config_file("settings.yaml", project_root)
        if resolved_default.is_file():
            return resolved_default
        if settings_path.is_file():
            return settings_path
    return settings_path


def load_settings(
    settings_path: Path | None,
    *,
    project_root: Path | None = None,
) -> dict[str, Any]:
    # A missing --settings argument means the repository/package settings file,
    # not the restrictive Python defaults. This keeps CLI, API and embedded runs
    # on the same authoritative configuration source.
    settings_path = resolve_settings_path(settings_path, project_root=project_root)
    if not settings_path.is_file():
        raise ConfigurationError(f"Settings file does not exist or is not a regular file: {settings_path}")
    try:
        loaded = yaml.safe_load(settings_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"Could not read settings file {settings_path}: {type(exc).__name__}") from exc
    if not isinstance(loaded, dict):
        raise ConfigurationError(f"Settings file must be a YAML mapping: {settings_path}")
    loaded = validate_settings(loaded)
    from security_analyzer.core import easy_config
    config_root = Path(project_root).expanduser().resolve() if project_root is not None else Path.cwd()
    effective = validate_settings(easy_config.apply_settings(loaded, easy_config.load(config_root)))
    # Preserve the exact file used to build this runtime configuration so
    # preflight hashes the same source even with --settings or RIFTAVYR_CONFIG_DIR.
    effective["_settings_source_path"] = str(settings_path.expanduser().resolve())
    return effective


def _validate_baseline_workspace(
    *,
    baseline_scan_id: str,
    current_scan_id: str,
    project_root: Path | None,
    output_root_name: str,
) -> str:
    clean_baseline = baseline_scan_id.strip()
    if not clean_baseline:
        raise ConfigurationError("baseline_scan_id must not be empty")
    if clean_baseline == current_scan_id:
        raise ConfigurationError("baseline_scan_id must differ from the active scan_id")
    baseline_ws = WorkspaceManager(
        project_root=project_root,
        output_root_name=output_root_name,
    )
    try:
        baseline_ws.load_scan(clean_baseline)
    except SecurityAnalyzerError as exc:
        raise ConfigurationError(f"Invalid baseline scan {clean_baseline!r}: {exc}") from exc
    return clean_baseline


def build_orchestrator(
    *,
    target: str,
    settings_path: Path | None = None,
    auth_profiles_path: Path | None = None,
    scan_id: str | None = None,
    project_root: Path | None = None,
    output_root: str | None = None,
    baseline_scan_id: str | None = None,
    source_path: Path | None = None,
    apk_path: Path | None = None,
    pcap_path: Path | None = None,
    hash_inventory_path: Path | None = None,
    scan_mode: str = "standard",
    agents: str = "off",
    fix: bool | None = None,
    source_scope_mode: str = "full",
    diff_base: str | None = None,
) -> PipelineOrchestrator:
    # Target authorization is derived from the explicit -u/--target argument.
    # No scope YAML is loaded or merged into this assessment.
    settings = load_settings(settings_path, project_root=project_root)
    try:
        profile = get_scan_profile(scan_mode)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    configured_baseline = baseline_scan_id or str(settings.get("baseline_scan_id") or "").strip() or None
    if profile.requires_baseline and not configured_baseline:
        raise ConfigurationError("--mode diff requires --baseline")
    settings["scan_mode"] = scan_mode
    if source_scope_mode not in {"full", "diff"}:
        raise ConfigurationError("source_scope_mode must be full or diff")
    settings["source_scope"] = {"mode": source_scope_mode, "base_ref": diff_base}
    if agents not in {"on", "off"}:
        raise ConfigurationError("agents must be on or off")
    settings["agents"] = {**(settings.get("agents") or {}), "enabled": agents == "on"}
    _rem = settings.get("remediation") or {}
    # Remediation is on by default; only an explicit --no-fix / remediation.enabled=false turns it off.
    settings["remediation"] = {**_rem, "enabled": bool(_rem.get("enabled", True)) if fix is None else bool(fix)}
    if output_root:
        settings["output_root"] = output_root
    if source_path is not None:
        candidate_source = Path(source_path).expanduser().absolute()
        probe = candidate_source
        while probe != probe.parent:
            if probe.is_symlink():
                raise ConfigurationError("--source path cannot contain symlinks")
            probe = probe.parent
        try:
            resolved_source = candidate_source.resolve(strict=True)
        except OSError as exc:
            raise ConfigurationError(f"--source directory does not exist: {source_path}") from exc
        if not resolved_source.is_dir():
            raise ConfigurationError(f"--source must be a directory: {source_path}")
        settings["source"] = {"path": str(resolved_source)}
    if apk_path is not None:
        candidate_apk = Path(apk_path).expanduser().absolute()
        probe = candidate_apk
        while probe != probe.parent:
            if probe.is_symlink():
                raise ConfigurationError("--apk path cannot contain symlinks")
            probe = probe.parent
        try:
            resolved_apk = candidate_apk.resolve(strict=True)
        except OSError as exc:
            raise ConfigurationError(f"--apk file does not exist: {apk_path}") from exc
        if not resolved_apk.is_file() or resolved_apk.suffix.lower() != ".apk":
            raise ConfigurationError("--apk must point to a regular .apk file")
        if resolved_apk.stat().st_size > 1024 * 1024 * 1024:
            raise ConfigurationError("--apk exceeds the 1 GiB input limit")
        settings["apk_path"] = str(resolved_apk)
    if auth_profiles_path is not None:
        settings["auth_profiles_path"] = str(auth_profiles_path)
    resolved_output_root = str(settings.get("output_root", "output"))
    workspace = WorkspaceManager(
        project_root=project_root,
        output_root_name=resolved_output_root,
    )
    if scan_id:
        workspace.load_scan(scan_id)
    else:
        workspace.init_scan(target)

    def _validate_project_input(raw_path: Path | None, *, flag: str, max_bytes: int | None,
                                suffixes: tuple[str, ...] = ()) -> str | None:
        if raw_path is None:
            return None
        candidate = Path(raw_path).expanduser().absolute()
        probe = candidate
        while probe != probe.parent:
            if probe.is_symlink():
                raise ConfigurationError(f"{flag} path cannot contain symlinks")
            probe = probe.parent
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(workspace.project_root)
        except (OSError, ValueError) as exc:
            raise ConfigurationError(f"{flag} must be an existing file inside the project root") from exc
        if not resolved.is_file() or (suffixes and resolved.suffix.lower() not in suffixes):
            raise ConfigurationError(f"{flag} must be a regular file{(' ending in ' + ', '.join(suffixes)) if suffixes else ''}")
        if max_bytes is not None and resolved.stat().st_size > max_bytes:
            raise ConfigurationError(f"{flag} exceeds the {max_bytes // (1024 * 1024)} MiB input limit")
        return str(resolved)

    validated_pcap = _validate_project_input(
        pcap_path, flag="--pcap", max_bytes=512 * 1024 * 1024, suffixes=(".pcap", ".pcapng"),
    )
    validated_hash_inventory = _validate_project_input(
        hash_inventory_path, flag="--hash-inventory", max_bytes=None,
    )
    if validated_pcap:
        settings["supplied_pcap_path"] = validated_pcap
    if validated_hash_inventory:
        settings["approved_hash_inventory_path"] = validated_hash_inventory

    selected_baseline = baseline_scan_id or str(settings.get("baseline_scan_id") or "").strip() or None
    if selected_baseline:
        settings["baseline_scan_id"] = _validate_baseline_workspace(
            baseline_scan_id=selected_baseline,
            current_scan_id=workspace.scan_id,
            project_root=workspace.project_root,
            output_root_name=resolved_output_root,
        )

    workspace.write_json_atomic(
        "meta/environment_snapshot.json",
        build_environment_snapshot(settings, project_root=workspace.project_root),
    )

    target_context = TargetContext(target)
    target_context.enforce_url(target, check_dns=False)

    _refresh_tool_knowledge(workspace)
    coverage = CoverageTracker(workspace, limits=settings.get("limits", {}))
    orchestrator = PipelineOrchestrator(
        target=target,
        workspace=workspace,
        scope_engine=target_context,
        coverage=coverage,
        config=settings,
        definitions=definitions_for_config(settings),
    )
    register_available_stages(orchestrator)
    return orchestrator


def _refresh_tool_knowledge(workspace: Any) -> None:
    """Step 3: learn tools from --help once; later runs only compare fingerprints.

    Advisory in Step 3: a failure is logged and never blocks the scan. Set
    RIFTAVYR_REFRESH_TOOL_KNOWLEDGE=1 to force a full re-extraction.
    """
    import logging

    log = logging.getLogger("security_analyzer.tool_knowledge")
    try:
        from security_analyzer.runtime.tool_knowledge import ensure_tool_knowledge, knowledge_path

        force = os.environ.get("RIFTAVYR_REFRESH_TOOL_KNOWLEDGE") == "1"
        report = ensure_tool_knowledge(knowledge_path(workspace.project_root), force=force)
        workspace.write_json_atomic("meta/tool_knowledge_status.json", report.to_dict())
        log.info(report.message())
    except Exception as exc:  # noqa: BLE001 - knowledge is advisory until Step 4 consumes it
        log.warning("tool knowledge refresh failed: %s: %s", type(exc).__name__, exc)


# Stages whose follow-up scanners (katana, httpx, ffuf, ...) require the scope-aware egress
# proxy. Without it the gateway denies them with "egress proxy is required".
_PROXIED_FOLLOWUP_STAGES = frozenset({
    "browser_capture",
    "http_probing",
    "directory_discovery",
    "security_review",
    "redirect_analysis",
    "business_logic_checks",
    # TLS handshakes and testssl.sh must use the same scope-aware egress path.
    "online_security_checks",
    # Nuclei refuses to run without the enforced scope-aware proxy (-proxy).
    "nuclei_assessment",
    "sqlmap_assessment",
    "zap_assessment",
    "metasploit_validation",
    # Arjun (requires_proxy) runs through the gateway inside this stage.
    "api_js_intelligence",
})


def _step5_runner(stage_id: str, runner):
    """Wrap an existing runner with evidence-driven follow-up and stage-scoped egress."""
    def run(ctx, stage_def):
        proxy_process = proxy_log = None
        previous_proxy = os.environ.get("SECURITY_ANALYZER_PROXY")
        had_proxy = "SECURITY_ANALYZER_PROXY" in os.environ
        previous_enforced = os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED")
        had_enforced = "SECURITY_ANALYZER_EGRESS_ENFORCED" in os.environ
        proxy_env_changed = False
        enforcement_env_changed = False
        try:
            if stage_id in _PROXIED_FOLLOWUP_STAGES:
                from security_analyzer.core.egress import externally_managed_proxy
                if not externally_managed_proxy():
                    from security_analyzer.browser.application_crawler import (
                        _browser_settings,
                        _start_native_scope_proxy,
                    )
                    proxy_process, proxy_url, proxy_log, _proxy_error = (
                        _start_native_scope_proxy(ctx, _browser_settings(ctx))
                    )
                    if proxy_url:
                        # _start_native_scope_proxy returns only a healthy,
                        # RIFTAVYR-owned scope proxy. Publish both halves of the
                        # enforcement contract for the duration of this stage.
                        os.environ["SECURITY_ANALYZER_PROXY"] = proxy_url
                        os.environ["SECURITY_ANALYZER_EGRESS_ENFORCED"] = "1"
                        proxy_env_changed = True
                        enforcement_env_changed = True

            result = runner(ctx, stage_def)
            from security_analyzer.runtime.targeted_revalidation import apply_targeted_revalidation
            return apply_targeted_revalidation(ctx, stage_def, result)
        finally:
            if proxy_env_changed:
                if had_proxy:
                    os.environ["SECURITY_ANALYZER_PROXY"] = previous_proxy or ""
                else:
                    os.environ.pop("SECURITY_ANALYZER_PROXY", None)
            if enforcement_env_changed:
                if had_enforced:
                    os.environ["SECURITY_ANALYZER_EGRESS_ENFORCED"] = previous_enforced or ""
                else:
                    os.environ.pop("SECURITY_ANALYZER_EGRESS_ENFORCED", None)
            if proxy_process is not None or proxy_log is not None:
                from security_analyzer.browser.application_crawler import _stop_native_scope_proxy
                _stop_native_scope_proxy(proxy_process, proxy_log)
    run.__name__ = f"step5_{stage_id}_runner"
    return run


def register_available_stages(orchestrator: PipelineOrchestrator) -> None:
    adapters = build_stage_adapters()
    direct = {
        "assessment_preflight": run_assessment_preflight,
        "http_probing": run_http_probing,
        "redirect_analysis": run_redirect_analysis,
        "security_review": run_security_review,
        "online_security_checks": run_online_security_checks,
        "dns_intelligence_validation": run_dns_intelligence_validation,
        "network_service_mapping": run_network_service_mapping,
        "business_logic_checks": run_business_logic_checks,
        "threat_model_planning": run_threat_model_planning,
        "authorization_idor": run_authorization_idor,
        "consolidated_reporting": run_consolidated_reporting,
        "report_export_history": run_report_export_history,
    }
    for stage_id, adapter in adapters.items():
        if stage_id in orchestrator.definitions:
            orchestrator.register_runner(stage_id, _step5_runner(stage_id, adapter.run))
    for stage_id, runner in direct.items():
        if stage_id in orchestrator.definitions:
            orchestrator.register_runner(stage_id, _step5_runner(stage_id, runner))
    if "source_intake_analysis" in orchestrator.definitions:
        orchestrator.register_runner("source_intake_analysis", _step5_runner("source_intake_analysis", run_source_intake_analysis))
    if "source_runtime_correlation" in orchestrator.definitions:
        orchestrator.register_runner("source_runtime_correlation", _step5_runner("source_runtime_correlation", run_source_runtime_correlation))
    if "ai_agent_investigation" in orchestrator.definitions:
        from security_analyzer.agents.stage import run_ai_agent_investigation
        orchestrator.register_runner("ai_agent_investigation", _step5_runner("ai_agent_investigation", run_ai_agent_investigation))
    if "ai_triage" in orchestrator.definitions:
        from security_analyzer.ai.review import run_ai_triage_decision
        orchestrator.register_runner("ai_triage", _step5_runner("ai_triage", run_ai_triage_decision))
    if "ai_final_review" in orchestrator.definitions:
        from security_analyzer.ai.review import run_ai_final_review
        orchestrator.register_runner("ai_final_review", _step5_runner("ai_final_review", run_ai_final_review))
    if "remediation" in orchestrator.definitions:
        from security_analyzer.agents.remediation_stage import run_remediation_stage
        orchestrator.register_runner("remediation", _step5_runner("remediation", run_remediation_stage))

    # Catch missing stage wiring during bootstrap, before any scan work begins.
    orchestrator.validate_runner_registry()


def _check_preflight_assets(settings: dict[str, Any], profile: str, *,
                            native_browser: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify wordlist, Chromium/Playwright, and Nuclei templates before scanning."""
    wordlist_raw = str(settings.get("wordlists", {}).get("directories", "")).strip()
    wordlist_path = Path(wordlist_raw).expanduser() if wordlist_raw else None
    if wordlist_path and not wordlist_path.is_absolute():
        wordlist_path = (Path.cwd() / wordlist_path).resolve()
    configured_wordlist = config_file("wordlists/riftavyr-directories.txt")
    if wordlist_path and not wordlist_path.is_file() and configured_wordlist.is_file():
        wordlist_path = configured_wordlist
    wordlist_words = 0
    if wordlist_path and wordlist_path.is_file():
        try:
            wordlist_words = sum(
                1
                for line in wordlist_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
        except OSError:
            wordlist_words = 0
    wordlist_ok = bool(wordlist_path and wordlist_path.is_file() and wordlist_words > 0)

    nuclei_binary = shutil.which("nuclei") or ""
    resolved_tpl = resolve_nuclei_templates(
        settings.get("nuclei", {}),
        project_root=Path.cwd(),
    )
    templates_ok = bool(nuclei_binary and resolved_tpl)

    playwright_installed = importlib.util.find_spec("playwright") is not None
    chromium_binary = (
        shutil.which("chromium")
        or shutil.which("chromium-browser")
        or shutil.which("google-chrome")
        or ""
    )
    browser_cache_candidates = []
    env_browsers = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if env_browsers:
        browser_cache_candidates.append(Path(env_browsers).expanduser())
    browser_cache_candidates.extend([
        Path("/opt/ms-playwright"),
        Path.home() / ".cache" / "ms-playwright",
        Path.home() / "Library" / "Caches" / "ms-playwright",
    ])
    if os.environ.get("LOCALAPPDATA"):
        browser_cache_candidates.append(Path(os.environ["LOCALAPPDATA"]) / "ms-playwright")
    playwright_chromium_cached = False
    for cache_dir in browser_cache_candidates:
        try:
            if cache_dir.is_dir() and any(p.name.startswith("chromium") for p in cache_dir.iterdir()):
                playwright_chromium_cached = True
                break
        except OSError:
            continue
    chromium_ok = bool(playwright_installed and (chromium_binary or playwright_chromium_cached))
    if native_browser is not None:
        # The native Doctor already launched Chromium. Cache directory heuristics
        # must not reject valid custom or hermetic Playwright installations.
        chromium_ok = bool(native_browser.get("available"))
        chromium_binary = str(native_browser.get("path_or_module") or chromium_binary)

    checks = {
        "wordlist": {
            "ready": wordlist_ok,
            "path": str(wordlist_path) if wordlist_path else wordlist_raw,
            "word_count": wordlist_words,
        },
        "chromium": {
            "ready": chromium_ok,
            "playwright_installed": playwright_installed,
            "chromium_binary": chromium_binary,
            "playwright_cache_found": playwright_chromium_cached,
        },
        "nuclei_templates": {
            "ready": templates_ok,
            "nuclei_binary": nuclei_binary,
            "templates_dir": str(resolved_tpl) if resolved_tpl else "",
            "install_hint": (
                "" if templates_ok
                else "Docker: rebuild the image (templates are baked into /opt/nuclei-templates): "
                     "docker compose build --no-cache. "
                     "Host install: nuclei -update-templates, or "
                     "git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates "
                     "config/nuclei-templates "
                     "(or set nuclei.templates_dir / NUCLEI_TEMPLATES_DIR)"
            ),
        },
    }
    required_keys = ["wordlist"]
    if profile in {"browser-enabled", "python-runtime", "full-scanner"}:
        required_keys.append("chromium")
    if profile == "full-scanner":
        required_keys.append("nuclei_templates")

    missing = [key for key in required_keys if not checks[key]["ready"]]
    return {
        "ready": len(missing) == 0,
        "missing": missing,
        "checks": checks,
    }


def run_doctor(profile: str = "core-only", settings_path: Path | None = None, *,
               native_only: bool = False) -> dict[str, Any]:
    """Inspect Python, Docker/Compose, optional AI configuration and basic network readiness."""
    import os
    import shutil
    import socket
    import subprocess
    import sys

    settings = load_settings(settings_path)
    report = DependencyManager().inspect_all(profile=profile)
    native_browser = (
        next((tool for tool in report.get("tools", [])
              if tool.get("name") == "chromium" and tool.get("kind") == "browser"), None)
        if native_only else None
    )
    preflight = _check_preflight_assets(settings, profile=profile, native_browser=native_browser)
    docker_bin = None if native_only else shutil.which("docker")
    docker_compose = False
    docker_daemon = False
    docker_version = None
    compose_error = None
    if docker_bin:
        try:
            result = subprocess.run(
                [docker_bin, "compose", "version"], capture_output=True, text=True,
                timeout=8, check=False,
            )
            docker_compose = result.returncode == 0
            compose_error = None if docker_compose else (result.stderr or result.stdout).strip()[:300]
        except (OSError, subprocess.TimeoutExpired) as exc:
            compose_error = type(exc).__name__
        try:
            result = subprocess.run(
                [docker_bin, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True, text=True, timeout=8, check=False,
            )
            docker_daemon = result.returncode == 0
            docker_version = result.stdout.strip() if docker_daemon else None
        except (OSError, subprocess.TimeoutExpired):
            docker_daemon = False

    network_ok = False
    network_error = None
    try:
        socket.getaddrinfo("pypi.org", 443, type=socket.SOCK_STREAM)
        network_ok = True
    except OSError as exc:
        network_error = type(exc).__name__

    ai = settings.get("ai", {}) if isinstance(settings, dict) else {}
    configured_key = ai.get("api_key") if isinstance(ai, dict) else None
    llm_key_available = bool(configured_key or any(os.environ.get(key) for key in (
        "RIFTAVYR_LLM_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY",
    )))
    host_checks = {
        "python": {"ready": sys.version_info >= (3, 11), "version": sys.version.split()[0],
                   "required": ">=3.11"},
        "docker": {"ready": bool(docker_bin), "path": docker_bin,
                   "fix": "Install Docker Engine: https://docs.docker.com/engine/install/"},
        "docker_compose": {"ready": docker_compose, "error": compose_error,
                           "fix": "Install the Docker Compose v2 plugin: https://docs.docker.com/compose/install/"},
        "docker_daemon": {"ready": docker_daemon, "server_version": docker_version,
                          "fix": "Start Docker and verify the current user can access its daemon."},
        "llm_api_key": {"ready": llm_key_available,
                        "fix": "Set the provider key in .env or the environment; AI investigation remains optional."},
        "network_dns": {"ready": network_ok, "error": network_error,
                        "fix": "Check DNS/network access to pypi.org; no network request was sent."},
    }
    report["host_checks"] = host_checks
    report["settings_valid"] = True
    report["resource_limits"] = settings["limits"]
    report["preflight_assets"] = preflight["checks"]
    missing = [
        *report.get("missing_required", []),
        *report.get("missing_optional", []),
        *preflight.get("missing", []),
    ]
    if missing:
        from security_analyzer.core.install_hints import hints_for
        report["install_commands"] = hints_for(missing)
    if report.get("missing_optional"):
        report["installation_hint"] = (
            "Some optional integrations are unavailable in this native environment."
            if native_only else
            "The Python package does not install external scanners. Use the Docker installation "
            "for full scanner coverage, or follow the per-tool commands in install_commands."
        )
    if not preflight["ready"]:
        report["ready"] = False
        report["missing_preflight_assets"] = preflight["missing"]
    # Docker is only a blocker when the required scanner CLIs are NOT installed locally.
    # If subfinder/nuclei/ffuf/dig etc. are present (native or inside the RIFTAVYR image),
    # a missing Docker daemon must not fail the preflight.
    local_toolchain_ready = not report.get("missing_required")
    for key in ("docker", "docker_compose", "docker_daemon"):
        host_checks[key]["required"] = not native_only and not local_toolchain_ready
        if native_only:
            host_checks[key]["skipped"] = True
    if native_only and not local_toolchain_ready:
        report["ready"] = False
    if not native_only and profile == "full-scanner" and not local_toolchain_ready \
            and not (docker_bin and docker_compose and docker_daemon):
        report["ready"] = False
        report["host_blockers"] = [
            key for key in ("docker", "docker_compose", "docker_daemon")
            if not host_checks[key]["ready"]
        ]
    return report


def status_to_exit_code(status: StageStatus) -> int:
    if status == StageStatus.SUCCESS:
        return 0
    if status == StageStatus.PARTIAL:
        return 2
    return 1


def _report_missing_tools(report: dict[str, Any]) -> None:
    """List what the scan will run without. Never stops the scan."""
    if report.get("ready", False):
        return
    missing = sorted({
        str(item) for key in ("missing_required", "missing_optional", "missing_preflight_assets")
        for item in report.get(key, [])
    })
    detail = ", ".join(missing) if missing else "see 'riftavyr doctor'"
    print(f"[riftavyr] Missing tools, related stages will be partial or skipped: {detail}", file=sys.stderr)


def execute_scan(
    *,
    target: str,
    settings_path: Path | None = None,
    auth_profiles_path: Path | None = None,
    project_root: Path | None = None,
    output_root: str | None = None,
    baseline_scan_id: str | None = None,
    source_path: Path | None = None,
    apk_path: Path | None = None,
    pcap_path: Path | None = None,
    hash_inventory_path: Path | None = None,
    scan_mode: str = "standard",
    agents: str = "off",
    fix: bool | None = None,
    source_scope_mode: str = "full",
    diff_base: str | None = None,
    preflight_profile: str | None = None,
    on_ready: Callable[[PipelineOrchestrator], None] | None = None,
) -> tuple[int, dict[str, Any]]:
    evolution = EvolutionLink()
    try:
        from security_analyzer.core import easy_config
        from security_analyzer.core.preflight_checks import check_environment, format_problems

        problems = check_environment(
            agents=agents,
            config=easy_config.load(),
        )
        if problems:
            return 1, {"error": "Environment check failed:\n" + format_problems(problems)}
        if preflight_profile == "auto":
            _report_missing_tools(run_doctor(profile="full-scanner", settings_path=settings_path))
        elif preflight_profile:
            doctor_report = run_doctor(profile=preflight_profile, settings_path=settings_path)
            if not doctor_report.get("ready", False):
                return 1, {
                    "error": (
                        f"Preflight check failed for profile {preflight_profile!r}; "
                        "run 'riftavyr doctor --profile full-scanner' to inspect missing dependencies."
                    ),
                    "doctor": doctor_report,
                }
        orchestrator = build_orchestrator(
            target=target,
            settings_path=settings_path,
            auth_profiles_path=auth_profiles_path,
            project_root=project_root,
            output_root=output_root,
            baseline_scan_id=baseline_scan_id,
            source_path=source_path,
            apk_path=apk_path,
            pcap_path=pcap_path,
            hash_inventory_path=hash_inventory_path,
            scan_mode=scan_mode,
            agents=agents,
            fix=fix,
            source_scope_mode=source_scope_mode,
            diff_base=diff_base,
        )
        if on_ready is not None:
            on_ready(orchestrator)
        evolution.attach(orchestrator)
        from riftavyr_local import run_directory
        with run_directory(orchestrator.workspace.scan_dir):
            overall = orchestrator.run(resume=False)
        try:
            from security_analyzer.core.stage_summary import write_stage_summaries
            write_stage_summaries(orchestrator.workspace.scan_dir)
        except Exception:
            logging.getLogger(__name__).warning("stage summary writer failed", exc_info=True)
        code = 130 if orchestrator.state.get("cancelled") else status_to_exit_code(overall)
        evolution.complete(code)
        return code, orchestrator.state
    except SecurityAnalyzerError as exc:
        return 1, {"error": str(exc)}
    finally:
        evolution.close()


def resume_scan(
    *,
    scan_id: str,
    settings_path: Path | None = None,
    auth_profiles_path: Path | None = None,
    only_stages: set[str] | None = None,
    project_root: Path | None = None,
    output_root: str | None = None,
    baseline_scan_id: str | None = None,
    source_path: Path | None = None,
    apk_path: Path | None = None,
    pcap_path: Path | None = None,
    hash_inventory_path: Path | None = None,
    scan_mode: str = "standard",
    agents: str = "off",
    fix: bool | None = None,
    source_scope_mode: str = "full",
    diff_base: str | None = None,
    on_ready: Callable[[PipelineOrchestrator], None] | None = None,
) -> tuple[int, dict[str, Any]]:
    evolution = EvolutionLink()
    try:
        settings = load_settings(settings_path, project_root=project_root)
        if output_root:
            settings["output_root"] = output_root
        workspace = WorkspaceManager(
            project_root=project_root,
            output_root_name=str(settings.get("output_root", "output")),
        )
        workspace.load_scan(scan_id)
        existing_state = workspace.read_json("scan_state.json")
        target = str(existing_state["target"])
        effective_baseline = (
            baseline_scan_id
            or str(existing_state.get("baseline_scan_id") or "").strip()
            or None
        )

        orchestrator = build_orchestrator(
            target=target,
            settings_path=settings_path,
            auth_profiles_path=auth_profiles_path,
            scan_id=scan_id,
            project_root=project_root,
            output_root=output_root,
            baseline_scan_id=effective_baseline,
            source_path=source_path,
            apk_path=apk_path,
            pcap_path=pcap_path,
            hash_inventory_path=hash_inventory_path,
            scan_mode=scan_mode,
            agents=agents,
            fix=fix,
            source_scope_mode=source_scope_mode,
            diff_base=diff_base,
        )
        if on_ready is not None:
            on_ready(orchestrator)
        evolution.attach(orchestrator)
        from riftavyr_local import run_directory
        with run_directory(orchestrator.workspace.scan_dir):
            overall = orchestrator.run(resume=True, only_stages=only_stages)
        try:
            from security_analyzer.core.stage_summary import write_stage_summaries
            write_stage_summaries(orchestrator.workspace.scan_dir)
        except Exception:
            logging.getLogger(__name__).warning("stage summary writer failed", exc_info=True)
        code = 130 if orchestrator.state.get("cancelled") else status_to_exit_code(overall)
        evolution.complete(code)
        return code, orchestrator.state
    except SecurityAnalyzerError as exc:
        return 1, {"error": str(exc)}
    finally:
        evolution.close()
