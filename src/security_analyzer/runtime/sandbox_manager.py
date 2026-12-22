"""Configured entry point for isolated, governed agent sandbox sessions."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from security_analyzer.core.config_paths import config_file
from security_analyzer.runtime.docker_runtime import DockerRuntimeBackend
from security_analyzer.runtime.policy_enforcer import PolicyEnforcer
from security_analyzer.runtime.resource_governor import ResourceGovernor
from security_analyzer.runtime.sandbox import SandboxRuntime


def _load_settings(project_root: Path) -> dict[str, Any]:
    path = config_file("settings.yaml", project_root)
    if not path.is_file():
        raise FileNotFoundError("RIFTAVYR config/settings.yaml is required for sandbox startup")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError("settings.yaml must contain a YAML mapping")
    return data


class SandboxManager:
    """Owns the scan-scoped sandbox, policy enforcer and aggregate resource budget."""
    def __init__(self, workspace, *, settings: dict[str, Any] | None = None,
                 backend=None, scope_engine=None) -> None:
        if workspace is None or not getattr(workspace, "scan_id", None):
            raise ValueError("An initialized scan workspace is required")
        self.workspace = workspace
        self.project_root = Path(getattr(workspace, "project_root", Path.cwd())).resolve()
        self.settings = settings if settings is not None else _load_settings(self.project_root)
        sandbox = self.settings.get("agent_sandbox", {})
        if not isinstance(sandbox, dict):
            raise ValueError("agent_sandbox configuration must be a mapping")
        if sandbox.get("enabled", True) is not True:
            raise RuntimeError("Agent sandbox is disabled by config/settings.yaml")
        from security_analyzer.runtime.runtime_mode import (
            ENV_BACKEND,
            requested_backend,
            resolve_runtime_mode,
        )
        # Env var wins over settings.yaml; both accept auto | docker | local.
        requested = requested_backend(os.environ.get(ENV_BACKEND) or str(sandbox.get("backend", "auto")))
        resources = self.settings.get("limits", {})
        if not isinstance(resources, dict):
            resources = {}
        self.resource_governor = ResourceGovernor(
            max_scan_seconds=int(resources.get("max_scan_duration_sec", 14_400)),
            max_concurrency=int(sandbox.get("max_concurrency", 2)),
        )
        self.policy_enforcer = PolicyEnforcer(
            workspace,
            require_proxy=bool(sandbox.get("require_egress_proxy", True)),
        )
        image = str(sandbox.get("image", "riftavyr-sandbox:py312"))
        if backend is not None:
            self.backend = backend
        else:
            # This sandbox makes its own per-run network, so the agent-layer
            # network variable is not a prerequisite here.
            choice = resolve_runtime_mode(image, requested=requested, require_network=False)
            if choice.is_local:
                from security_analyzer.runtime.local_runtime import LocalRuntimeBackend
                self.backend = LocalRuntimeBackend()
            else:
                # Also used when nothing is usable: execute() then reports the Docker problem.
                self.backend = DockerRuntimeBackend(
                    image=image,
                    proxy_container=str(sandbox.get("proxy_container", "security-analyzer-egress-proxy")),
                    proxy_url=str(sandbox.get("proxy_url", "http://security-analyzer-egress-proxy:3128")),
                )
        self.runtime_choice = None if backend is not None else choice
        self.runtime = SandboxRuntime(
            workspace, self.backend,
            default_timeout_sec=int(sandbox.get("default_timeout_sec", 60)),
            max_timeout_sec=int(sandbox.get("max_timeout_sec", 300)),
            memory_mb=int(sandbox.get("memory_mb", 256)),
            cpu_count=float(sandbox.get("cpu_count", 1.0)),
            pids_limit=int(sandbox.get("pids_limit", 64)),
            max_log_bytes=int(sandbox.get("max_log_bytes", 131072)),
            max_script_bytes=int(sandbox.get("max_script_bytes", 65536)),
            resource_governor=self.resource_governor,
            max_concurrency=int(sandbox.get("max_concurrency", 2)),
            policy_enforcer=self.policy_enforcer,
        )
        self.scope_engine = scope_engine

    async def execute(self, *, script: str, target: str, agent_id: str,
                      scope_engine=None, scope_fingerprint: str | None = None,
                      network_mode: str = "none", timeout_sec: int | None = None,
                      cancellation_event=None) -> dict[str, Any]:
        if not isinstance(agent_id, str) or not agent_id.strip() or len(agent_id) > 128:
            raise ValueError("A bounded agent identity is required")
        return await self.runtime.execute(
            script=script, target=target,
            scope_engine=scope_engine or self.scope_engine,
            scope_fingerprint=scope_fingerprint,
            network_mode=network_mode, timeout_sec=timeout_sec,
            cancellation_event=cancellation_event, agent_id=agent_id,
        )

    async def recover(self):
        return await self.runtime.recover()

    async def health(self) -> dict[str, Any]:
        status = await self.runtime.health()
        budget = self.resource_governor.snapshot()
        return {**status, "resource_budget": {
            "remaining_sec": budget.remaining_sec,
            "active_sessions": budget.active_sessions,
            "peak_sessions": budget.peak_sessions,
            "cancelled": budget.cancelled,
        }}
