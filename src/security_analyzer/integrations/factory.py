"""Explicit opt-in factories for external integrations."""
from __future__ import annotations

from pathlib import Path

import yaml

from security_analyzer.core.config_paths import config_dir, config_file
from security_analyzer.core.config_validation import load_assessment_mode


def _assessment_mode_for_workspace(workspace) -> str:
    root = Path(getattr(workspace, "project_root", Path.cwd()))
    settings = root / "config" / "settings.yaml"
    return load_assessment_mode(settings if settings.is_file() else None)


def build_proxy_service(workspace, *, client=None, provider: str | None = None):
    """Build the configured Burp or native proxy service.

    ``auto`` prefers the loopback-only Burp bridge when enabled, otherwise
    native browser-history capture is used. Explicit Burp selection fails
    closed if the bridge is disabled; it never silently switches mode.
    """
    from security_analyzer.integrations.proxy.config import ProxyConfig
    from security_analyzer.integrations.proxy.native_backend import NativeBrowserBackend
    from security_analyzer.integrations.proxy.service import ProxyService

    config = ProxyConfig.from_env()
    selected = provider or config.provider
    if selected not in {"auto", "burp", "native"}:
        raise ValueError("provider must be auto, burp, or native")

    if selected == "native":
        if config.required:
            raise ValueError("Burp is required; native provider selection is not permitted")
        configured_provider = "native"
        backend = client or NativeBrowserBackend(workspace)
    elif selected == "burp":
        if not config.burp_enabled:
            raise ValueError("Burp integration is disabled by RIFTAVYR_BURP_ENABLED")
        from security_analyzer.integrations.proxy.burp_client import BurpBackend
        configured_provider = "burp"
        backend = client or BurpBackend(base_url=config.burp_url)
    elif config.use_burp():
        from security_analyzer.integrations.proxy.burp_client import BurpBackend
        configured_provider = "burp"
        backend = client or BurpBackend(base_url=config.burp_url)
    else:
        if config.required:
            raise ValueError("Burp is required but is not enabled")
        configured_provider = "native"
        backend = client or NativeBrowserBackend(workspace)

    service = ProxyService(
        backend, workspace, assessment_mode=_assessment_mode_for_workspace(workspace),
    )
    service.configured_provider = configured_provider
    service.burp_required = bool(config.required)
    service.reconnect_enabled = config.reconnect_enabled
    service.provider_enabled = (
        True if configured_provider == "native" else bool(config.burp_enabled)
    )
    return service

def build_source_analysis_engine(workspace, *, project_root: str | Path | None = None,
                                 config_path: str | Path | None = None):
    from security_analyzer.integrations.sast.engine import SourceAnalysisEngine
    root = Path(project_root or Path.cwd()).resolve(strict=True)
    raw: dict = {}
    if config_path:
        cfg = Path(config_path)
        raw = yaml.safe_load(cfg.read_text(encoding="utf-8")) if cfg.is_file() else {}
    else:
        candidate = config_file("settings.yaml", root)
        if candidate.is_file():
            loaded = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
            if isinstance(loaded, dict) and isinstance(loaded.get("sast"), dict):
                raw = dict(loaded["sast"])
        if not raw:
            cfg = config_file("sast.yaml", root)
            raw = yaml.safe_load(cfg.read_text(encoding="utf-8")) if cfg.is_file() else {}
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise ValueError("Invalid RIFTAVYR SAST configuration")
    source_root = Path(raw.get("source_root", "."))
    source_root = source_root if source_root.is_absolute() else root / source_root
    rules_root = Path(raw.get("rules_root", "config/sast/rules"))
    rules_root = rules_root if rules_root.is_absolute() else root / rules_root
    if not rules_root.is_dir():
        rules_root = config_dir(root) / "sast" / "rules"
    return SourceAnalysisEngine(workspace, source_root, rules_root=rules_root)

def build_mcp_manager(config_path: str | Path, *, workspace=None):
    from security_analyzer.integrations.mcp.config import load_mcp_configs
    from security_analyzer.integrations.mcp.manager import McpManager
    configs = load_mcp_configs(config_path)
    def history(connection, tool_name, status):
        if workspace is not None:
            workspace.append_jsonl("logs/mcp_history.jsonl", {
                "connection": connection, "tool_name": tool_name, "status": status,
            })
    return McpManager(
        configs, history=history,
        assessment_mode=_assessment_mode_for_workspace(workspace),
    )


def build_mobile_analyzer(workspace, *, executor=None):
    """Build the optional APK intake adapter using the shared scanner executor."""
    from security_analyzer.integrations.mobile.mobile_analyzer import run_mobile_analysis
    return lambda apk_path: run_mobile_analysis(apk_path, workspace=workspace, executor=executor)


def build_metasploit_adapter(*, config: dict, workspace, scope_engine, executor=None):
    """Build the scope-checked, check-only Metasploit validation adapter."""
    from security_analyzer.integrations.exploitation.metasploit_adapter import run_metasploit_module
    return lambda module, rhost, **options: run_metasploit_module(
        module, rhost, config=config, workspace=workspace, scope_engine=scope_engine,
        executor=executor, **options,
    )
