from __future__ import annotations

import copy
import math
from pathlib import Path
from typing import Any

import yaml

from security_analyzer.core.exceptions import ConfigurationError

DEFAULT_SETTINGS: dict[str, Any] = {
    "output_root": "output",
    "assessment": {"mode": "active"},
    "proxy_intelligence": {"allow_state_changing_replay": False},
    "agent_limits": {
        "max_hypotheses": 25, "max_endpoints": 60, "max_skills": 5,
        "max_parallel_agents": 4, "max_verify_calls": 40,
    },
    "agent_sandbox": {
        "enabled": True, "backend": "docker", "image": "riftavyr-sandbox:py312",
        "proxy_container": "security-analyzer-egress-proxy",
        "proxy_url": "http://security-analyzer-egress-proxy:3128",
        "require_egress_proxy": True, "default_network_mode": "none",
        "default_timeout_sec": 60, "max_timeout_sec": 300, "memory_mb": 256,
        "cpu_count": 1.0, "pids_limit": 64, "max_concurrency": 2,
        "max_log_bytes": 131072, "max_script_bytes": 65536,
        "read_only_input": True, "controlled_write_workspace": "/output",
    },
    "auth_test_authorized": False,
    "zap_assessment": {
        "enabled": True, "baseline_enabled": True,
        "active_scan_enabled": False, "active_scan_authorized": False,
    },
    "sqlmap_enabled": False,
    "metasploit_enabled": False,
    "metasploit_non_destructive_only": True,
    "metasploit_approved_modules": [],
    "metasploit_approved_targets": [],
    "approved_hash_inventory_path": None,
    "credential_audit_wordlist_path": None,
    "hashcat_hash_mode": None,
    "john_hash_format": None,
    "supplied_pcap_path": None,
    "hydra_password_list": None,
    "timeouts": {
        "http_connect_sec": 10, "http_read_sec": 20, "max_redirects": 5,
        "subfinder_sec": 120, "directory_scan_sec": 180, "nuclei_sec": 300, "tls_sec": 10, "dns_sec": 8,
        "nikto_sec": 120, "nikto_execution_sec": 3600,
        "wpscan_sec": 120, "wpscan_execution_sec": 3600,
    },
    "limits": {
        "max_urls_per_stage": 2500,
        "http_method_discovery_enabled": True,
        "max_evidence_candidates": 10000,
        "max_concurrent_requests": 10, "max_total_requests": 10000,
        "max_concurrent_processes": 3,
        "max_response_bytes": 5242880, "max_process_output_bytes": 2097152,
        "max_scan_duration_sec": 14400, "requests_per_host_per_sec": 5,
    },
    "wordlists": {"directories": ""},
    "tls": {"verify_certificates": True},
    "browser": {
        "headless": True,
        "lab_mode": False,
        "navigation_timeout_ms": 45000,
        "navigation_retries": 1,
        "navigation_retry_backoff_ms": 750,
        "settle_wait_ms": 1200,
        "record_har": True,
        "capture_screenshots": True,
        "har_mode": "minimal",
        "viewport": {"width": 1366, "height": 768},
    },
    "nuclei": {
        "rate_limit": 25, "concurrency": 10,
        "bulk_size": 10, "severities": "low,medium,high,critical",
        "templates_dir": "", "inactivity_timeout_sec": 180,
    },
    "deep_checks": {
        "allow_state_changing_probes": False,
        "enable_rewrite_header_probes": False,
        "inject_pagination_probe": True,
    },
    "ai_triage": {
        "enabled": False,
        "provider": "openrouter",
        "model": "",
        "endpoint_url": "",
        "allowed_hosts": [],
        "timeout_sec": 20,
        "max_findings": 0,
        "decision_stage": True,
        "decision_input_tokens": 16000,
        "batch_size": 10,
        "batch_input_tokens": 8000,
        "input_price_per_million": None,
        "output_price_per_million": None,
    },
    "cloud_assessment": {
        "enabled": False,
        "timeout_sec": 60,
        "iac_enabled": True,
        "max_iac_file_bytes": 2097152,
        "container_image_archives": [],
        "max_container_image_archive_bytes": 2147483648,
    },
}


def _merge(default: dict[str, Any], supplied: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(default)
    for key, value in supplied.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def validate_settings(settings: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(settings, dict):
        raise ConfigurationError("Settings must be a YAML mapping")
    cfg = _merge(DEFAULT_SETTINGS, settings)
    zap_cfg = cfg.get("zap_assessment")
    if not isinstance(zap_cfg, dict):
        raise ConfigurationError("settings.zap_assessment must be a mapping")
    for key in ("enabled", "baseline_enabled", "active_scan_enabled", "active_scan_authorized"):
        if not isinstance(zap_cfg.get(key), bool):
            raise ConfigurationError(f"settings.zap_assessment.{key} must be a boolean")
    if not isinstance(cfg.get("output_root"), str) or not cfg["output_root"].strip():
        raise ConfigurationError("output_root must be a non-empty string")
    for key in ("auth_test_authorized", "sqlmap_enabled", "metasploit_enabled",
                "metasploit_non_destructive_only"):
        if not isinstance(cfg.get(key), bool):
            raise ConfigurationError(f"settings.{key} must be a boolean")
    for key in ("metasploit_approved_modules", "metasploit_approved_targets"):
        value = cfg.get(key)
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise ConfigurationError(f"settings.{key} must be a list of strings")
    for key in ("approved_hash_inventory_path", "credential_audit_wordlist_path", "supplied_pcap_path", "hydra_password_list"):
        value = cfg.get(key)
        if value is not None and not isinstance(value, str):
            raise ConfigurationError(f"settings.{key} must be a path string or null")
    hashcat_mode = cfg.get("hashcat_hash_mode")
    if hashcat_mode is not None and (
        isinstance(hashcat_mode, bool) or not isinstance(hashcat_mode, int) or not 0 <= hashcat_mode <= 99999
    ):
        raise ConfigurationError("settings.hashcat_hash_mode must be an integer from 0 to 99999 or null")
    john_format = cfg.get("john_hash_format")
    if john_format is not None and (
        not isinstance(john_format, str) or not john_format.strip()
        or len(john_format) > 32 or not all(ch.isalnum() or ch in "._-" for ch in john_format)
    ):
        raise ConfigurationError("settings.john_hash_format must be a short format name or null")

    for section in ("assessment", "timeouts", "limits", "wordlists", "tls", "browser",
                    "nuclei", "deep_checks", "ai_triage", "cloud_assessment", "agent_limits",
                    "agent_sandbox", "proxy_intelligence"):
        if not isinstance(cfg.get(section), dict):
            raise ConfigurationError(f"settings.{section} must be a mapping")
    # One authoritative mode controls only mode-dependent assessment behavior.
    # Scope authorization, egress verification, sandbox isolation, and per-action
    # approvals remain independent mandatory boundaries in both modes.
    mode = cfg["assessment"].get("mode")
    if not isinstance(mode, str) or mode not in {"active", "inactive"}:
        raise ConfigurationError("assessment.mode must be 'active' or 'inactive'")
    safe_mode = mode == "active"
    cfg["safe_mode"] = safe_mode  # derived runtime value; never configured separately
    cfg["browser"]["allow_state_changing_requests"] = not safe_mode
    cfg["proxy_intelligence"]["allow_state_changing_replay"] = not safe_mode

    for key in ("max_hypotheses", "max_endpoints", "max_skills", "max_parallel_agents", "max_verify_calls"):
        value = cfg["agent_limits"].get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConfigurationError(f"agent_limits.{key} must be a non-negative integer")
    for key in (
        "http_connect_sec", "http_read_sec", "subfinder_sec", "directory_scan_sec",
        "tls_sec", "dns_sec", "nikto_sec", "nikto_execution_sec", "wpscan_sec",
        "wpscan_execution_sec",
    ):
        value = cfg["timeouts"].get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise ConfigurationError(f"timeouts.{key} must be a positive number")
    for key in ("redirect_calibration_per_origin_sec", "source_runtime_line_window"):
        value = cfg["timeouts"].get(key, 600 if key.endswith("_sec") else 120)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise ConfigurationError(f"timeouts.{key} must be a positive number")
    redirects = cfg["timeouts"].get("max_redirects")
    if isinstance(redirects, bool) or not isinstance(redirects, int) or not 0 <= redirects <= 20:
        raise ConfigurationError("timeouts.max_redirects must be an integer from 0 to 20")

    positive_int_limits = (
         "max_urls_per_stage", "max_concurrent_requests",
        "max_concurrent_processes", "max_response_bytes", "max_process_output_bytes",
    )
    for key in positive_int_limits:
        value = cfg["limits"].get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ConfigurationError(f"limits.{key} must be a positive integer")
    max_total_requests = cfg["limits"].get("max_total_requests")
    if max_total_requests is not None and (
        isinstance(max_total_requests, bool)
        or not isinstance(max_total_requests, int)
        or max_total_requests < 1
    ):
        raise ConfigurationError("limits.max_total_requests must be a positive integer or null")
    for key in ("max_scan_duration_sec", "requests_per_host_per_sec"):
        value = cfg["limits"].get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise ConfigurationError(f"limits.{key} must be a positive number")

    if not isinstance(cfg["limits"].get("http_method_discovery_enabled"), bool):
        raise ConfigurationError("limits.http_method_discovery_enabled must be a boolean")
    if not isinstance(cfg["tls"].get("verify_certificates"), bool):
        raise ConfigurationError("tls.verify_certificates must be a boolean")
    if not isinstance(cfg["wordlists"].get("directories", ""), str):
        raise ConfigurationError("wordlists.directories must be a string")
    sqlmap_timeout = cfg["timeouts"].get("sqlmap_sec", 1800)
    if (
        isinstance(sqlmap_timeout, bool)
        or not isinstance(sqlmap_timeout, (int, float))
        or not math.isfinite(float(sqlmap_timeout))
        or not 3 <= sqlmap_timeout <= 3600
    ):
        raise ConfigurationError("timeouts.sqlmap_sec must be between 3 and 3600 seconds")
    scanner_tools = cfg.get("scanner_tools", {})
    if scanner_tools is not None and not isinstance(scanner_tools, dict):
        raise ConfigurationError("settings.scanner_tools must be a mapping")
    scanner_tools = scanner_tools if isinstance(scanner_tools, dict) else {}
    if "allow_time_based_sqlmap" in scanner_tools and not isinstance(scanner_tools["allow_time_based_sqlmap"], bool):
        raise ConfigurationError("scanner_tools.allow_time_based_sqlmap must be a boolean")
    tool_settings = scanner_tools.get("tool_settings", {})
    if tool_settings is not None and not isinstance(tool_settings, dict):
        raise ConfigurationError("scanner_tools.tool_settings must be a mapping")
    sqlmap_settings = (tool_settings or {}).get("sqlmap", {})
    if sqlmap_settings is not None and not isinstance(sqlmap_settings, dict):
        raise ConfigurationError("scanner_tools.tool_settings.sqlmap must be a mapping")
    sqlmap_settings = sqlmap_settings if isinstance(sqlmap_settings, dict) else {}
    sqlmap_bounds = {
        "default_risk": (1, 1),
        "default_level": (1, 2),
        "default_threads": (1, 5),
        "default_timeout_sec": (3, 3600),
    }
    for key, (minimum, maximum) in sqlmap_bounds.items():
        value = sqlmap_settings.get(key, minimum)
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise ConfigurationError(
                f"scanner_tools.tool_settings.sqlmap.{key} must be an integer from {minimum} to {maximum}"
            )

    nuclei_timeout = cfg["timeouts"].get("nuclei_sec", 300)
    if isinstance(nuclei_timeout, bool) or not isinstance(nuclei_timeout, (int, float)) or nuclei_timeout < 0:
        raise ConfigurationError("timeouts.nuclei_sec must be a non-negative number (0 uses the scan-wide budget)")
    for key in ("rate_limit", "concurrency", "bulk_size"):
        value = cfg["nuclei"].get(key, 1)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ConfigurationError(f"nuclei.{key} must be a positive integer")
    if not isinstance(cfg["nuclei"].get("enabled", True), bool):
        raise ConfigurationError("nuclei.enabled must be true or false")
    per_host_timeout = cfg["nuclei"].get("per_host_timeout_sec", 600)
    if (
        isinstance(per_host_timeout, bool)
        or not isinstance(per_host_timeout, (int, float))
        or not math.isfinite(float(per_host_timeout))
        or per_host_timeout < 0
    ):
        raise ConfigurationError("nuclei.per_host_timeout_sec must be a non-negative number")
    if cfg["nuclei"]["concurrency"] > cfg["nuclei"]["rate_limit"]:
        raise ConfigurationError("nuclei.concurrency cannot exceed nuclei.rate_limit")
    if not isinstance(cfg["nuclei"].get("templates_dir", ""), str):
        raise ConfigurationError("nuclei.templates_dir must be a string")
    inactivity_timeout = cfg["nuclei"].get("inactivity_timeout_sec", 180)
    if (
        isinstance(inactivity_timeout, bool)
        or not isinstance(inactivity_timeout, (int, float))
        or not math.isfinite(float(inactivity_timeout))
        or inactivity_timeout < 0
    ):
        raise ConfigurationError("nuclei.inactivity_timeout_sec must be a finite non-negative number (0 disables the inactivity watchdog)")
    severity_values = {
        item.strip().lower()
        for item in str(cfg["nuclei"].get("severities", "")).split(",")
        if item.strip()
    }
    if not severity_values or not severity_values.issubset(
        {"info", "low", "medium", "high", "critical"}
    ):
        raise ConfigurationError(
            "nuclei.severities must be a comma-separated subset of info,low,medium,high,critical"
        )

    deep_checks = cfg["deep_checks"]
    for key in ("allow_state_changing_probes", "enable_rewrite_header_probes", "inject_pagination_probe"):
        if not isinstance(deep_checks.get(key), bool):
            raise ConfigurationError(f"deep_checks.{key} must be a boolean")
    if deep_checks["allow_state_changing_probes"]:
        raise ConfigurationError(
            "Step 7 is read-only; deep_checks.allow_state_changing_probes must remain false"
        )

    browser = cfg["browser"]
    for key in ("headless", "record_har", "capture_screenshots", "lab_mode"):
        if not isinstance(browser.get(key), bool):
            raise ConfigurationError(f"browser.{key} must be a boolean")
    for key in ("navigation_timeout_ms",):
        value = browser.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ConfigurationError(f"browser.{key} must be a positive integer")
    for key in ("settle_wait_ms",):
        value = browser.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConfigurationError(f"browser.{key} must be a non-negative integer")
    # Deprecated browser workload keys are accepted only for migration validation.
    # They are intentionally absent from defaults and are never consumed by the crawler.
    for key in ("max_pages", "max_identities", "max_console_events"):
        if key in browser:
            value = browser[key]
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ConfigurationError(f"browser.{key} must be a positive integer when supplied (legacy, ignored)")
    for key in ("max_depth", "max_screenshots"):
        if key in browser:
            value = browser[key]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ConfigurationError(f"browser.{key} must be a non-negative integer when supplied (legacy, ignored)")
    retries = browser.get("navigation_retries", 1)
    if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= 3:
        raise ConfigurationError("browser.navigation_retries must be an integer from 0 to 3")
    retry_backoff = browser.get("navigation_retry_backoff_ms", 750)
    if isinstance(retry_backoff, bool) or not isinstance(retry_backoff, int) or not 0 <= retry_backoff <= 10000:
        raise ConfigurationError("browser.navigation_retry_backoff_ms must be an integer from 0 to 10000")
    if browser.get("har_mode") not in {"full", "minimal"}:
        raise ConfigurationError("browser.har_mode must be 'full' or 'minimal'")

    sandbox = cfg["agent_sandbox"]
    if not isinstance(sandbox.get("enabled"), bool) or not isinstance(sandbox.get("require_egress_proxy"), bool):
        raise ConfigurationError("agent_sandbox.enabled and require_egress_proxy must be booleans")
    if sandbox.get("backend") != "docker":
        raise ConfigurationError("agent_sandbox.backend must be docker")
    for key in ("image", "proxy_container", "proxy_url", "controlled_write_workspace"):
        value = sandbox.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ConfigurationError(f"agent_sandbox.{key} must be a non-empty string")
    if sandbox.get("default_network_mode") not in {"none", "scoped_proxy"}:
        raise ConfigurationError("agent_sandbox.default_network_mode must be none or scoped_proxy")
    for key in ("default_timeout_sec", "max_timeout_sec", "memory_mb", "pids_limit", "max_concurrency", "max_log_bytes", "max_script_bytes"):
        value = sandbox.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ConfigurationError(f"agent_sandbox.{key} must be a positive integer")
    if sandbox["default_timeout_sec"] > sandbox["max_timeout_sec"]:
        raise ConfigurationError("agent_sandbox.default_timeout_sec cannot exceed max_timeout_sec")
    if sandbox["max_timeout_sec"] > 86400:
        raise ConfigurationError("agent_sandbox.max_timeout_sec cannot exceed 86400 seconds")
    if not 64 <= sandbox["memory_mb"] <= 32768:
        raise ConfigurationError("agent_sandbox.memory_mb must be between 64 and 32768")
    if not 16 <= sandbox["pids_limit"] <= 4096 or not 1 <= sandbox["max_concurrency"] <= 32:
        raise ConfigurationError("agent_sandbox pids_limit or max_concurrency is outside its safe range")
    if sandbox["max_log_bytes"] > 64 * 1024 * 1024 or sandbox["max_script_bytes"] > 16 * 1024 * 1024:
        raise ConfigurationError("agent_sandbox log or script size exceeds the configured safety ceiling")
    cpu_count = sandbox.get("cpu_count")
    if isinstance(cpu_count, bool) or not isinstance(cpu_count, (int, float)) or not math.isfinite(float(cpu_count)) or not 0.1 <= cpu_count <= 16:
        raise ConfigurationError("agent_sandbox.cpu_count must be between 0.1 and 16")
    if not isinstance(sandbox.get("read_only_input"), bool):
        raise ConfigurationError("agent_sandbox.read_only_input must be a boolean")
    workspace_path = sandbox["controlled_write_workspace"]
    if not workspace_path.startswith("/") or ".." in Path(workspace_path).parts or "\\" in workspace_path:
        raise ConfigurationError("agent_sandbox.controlled_write_workspace must be a normalized absolute path")

    engine_cfg = cfg.get("agent_engine")
    if engine_cfg is not None:
        if not isinstance(engine_cfg, dict):
            raise ConfigurationError("agent_engine must be a mapping")
        if engine_cfg.get("budget_policy", "stop") != "stop":
            raise ConfigurationError(
                "agent_engine.budget_policy spend limits are unsupported; QITO measures usage only"
            )
        pause_timeout = engine_cfg.get("pause_timeout_sec", 3600.0)
        if (isinstance(pause_timeout, bool) or not isinstance(pause_timeout, (int, float))
                or not 10 <= pause_timeout <= 86400):
            raise ConfigurationError("agent_engine.pause_timeout_sec must be between 10 and 86400")

    ai_cfg = cfg["ai_triage"]
    if not isinstance(ai_cfg.get("enabled"), bool):
        raise ConfigurationError("ai_triage.enabled must be a boolean")
    if ai_cfg.get("provider") not in {"openrouter", "groq", "gemini", "meta", "openai", "local"}:
        raise ConfigurationError("ai_triage.provider is not supported")
    for key in ("model", "endpoint_url"):
        if not isinstance(ai_cfg.get(key), str):
            raise ConfigurationError(f"ai_triage.{key} must be a string")
    if not isinstance(ai_cfg.get("allowed_hosts"), list) or any(
        not isinstance(host, str) for host in ai_cfg["allowed_hosts"]
    ):
        raise ConfigurationError("ai_triage.allowed_hosts must be a list of strings")
    timeout = ai_cfg.get("timeout_sec")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1 <= timeout <= 600:
        raise ConfigurationError("ai_triage.timeout_sec must be between 1 and 600")
    max_findings = ai_cfg.get("max_findings")
    if max_findings is not None and (
        isinstance(max_findings, bool)
        or not isinstance(max_findings, int)
        or max_findings < 0
    ):
        raise ConfigurationError("ai_triage.max_findings must be a non-negative integer or null (0 = all)")
    if not isinstance(ai_cfg.get("decision_stage"), bool):
        raise ConfigurationError("ai_triage.decision_stage must be a boolean")
    for key, low, high in (("batch_size", 1, 100), ("batch_input_tokens", 500, 100_000),
                           ("decision_input_tokens", 2000, 100_000)):
        value = ai_cfg.get(key)
        if type(value) is not int or not low <= value <= high:
            raise ConfigurationError(f"ai_triage.{key} must be an integer from {low} to {high}")
    for key in ("input_price_per_million", "output_price_per_million"):
        value = ai_cfg.get(key)
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 10_000
        ):
            raise ConfigurationError(f"ai_triage.{key} must be null or a non-negative number")
    cloud_cfg = cfg["cloud_assessment"]
    if not isinstance(cloud_cfg.get("enabled"), bool) or not isinstance(cloud_cfg.get("iac_enabled"), bool):
        raise ConfigurationError("cloud_assessment.enabled and iac_enabled must be booleans")
    timeout = cloud_cfg.get("timeout_sec")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(float(timeout)) or not 1 <= timeout <= 14_400:
        raise ConfigurationError("cloud_assessment.timeout_sec must be between 1 and 14400")
    archives = cloud_cfg.get("container_image_archives")
    if not isinstance(archives, list):
        raise ConfigurationError("cloud_assessment.container_image_archives must be a list of relative archive paths")
    for archive in archives:
        if not isinstance(archive, str) or not archive.strip():
            raise ConfigurationError("container image archive paths must be non-empty strings")
        archive_path = Path(archive)
        if archive_path.is_absolute() or ".." in archive_path.parts or "\\" in archive or "\x00" in archive:
            raise ConfigurationError("container image archives must remain inside the configured source root")
        if not archive.lower().endswith((".tar", ".tar.gz", ".tgz", ".oci")):
            raise ConfigurationError("container image archives must use .tar, .tar.gz, .tgz or .oci")
    archive_limit = cloud_cfg.get("max_container_image_archive_bytes")
    if isinstance(archive_limit, bool) or not isinstance(archive_limit, int) or not 1024 * 1024 <= archive_limit <= 8 * 1024 * 1024 * 1024:
        raise ConfigurationError("cloud_assessment.max_container_image_archive_bytes must be between 1 MiB and 8 GiB")
    for key, minimum, maximum in (
        ("max_iac_file_bytes", 1024, 16 * 1024 * 1024),
    ):
        value = cloud_cfg.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise ConfigurationError(f"cloud_assessment.{key} must be an integer from {minimum} to {maximum}")

    viewport = browser.get("viewport")
    if not isinstance(viewport, dict):
        raise ConfigurationError("browser.viewport must be a mapping")
    for dimension in ("width", "height"):
        value = viewport.get(dimension)
        if isinstance(value, bool) or not isinstance(value, int) or not 320 <= value <= 7680:
            raise ConfigurationError(f"browser.viewport.{dimension} must be an integer from 320 to 7680")
    return cfg


def load_assessment_mode(settings_path: Path | None = None) -> str:
    """Load assessment.mode only from the project-root config/settings.yaml.

    If no project settings file exists, fail closed to the safe default ``active``.
    """
    selected = Path(settings_path).expanduser() if settings_path is not None else Path.cwd() / "config" / "settings.yaml"
    if not selected.is_file():
        if settings_path is not None:
            raise ConfigurationError(f"Project settings file does not exist: {selected}")
        return "active"
    try:
        raw = yaml.safe_load(selected.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(
            f"Could not read assessment settings from {selected}: {type(exc).__name__}"
        ) from exc
    if not isinstance(raw, dict):
        raise ConfigurationError(f"Settings file must be a YAML mapping: {selected}")
    assessment = raw.get("assessment", {})
    if not isinstance(assessment, dict):
        raise ConfigurationError("settings.assessment must be a mapping")
    mode = assessment.get("mode", "active")
    if not isinstance(mode, str) or mode not in {"active", "inactive"}:
        raise ConfigurationError("assessment.mode must be 'active' or 'inactive'")
    return mode
