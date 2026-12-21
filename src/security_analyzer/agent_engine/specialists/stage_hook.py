"""Pipeline entry point for the Step 4 specialists (called from evidence verification)."""
from __future__ import annotations

import importlib
import logging
from typing import Any, Callable

logger = logging.getLogger(__name__)


def evidence_runner(inp: dict[str, Any], tools: Any, spec: Any) -> dict[str, Any]:
    """Deterministic, model-free runner; agents can support but never confirm findings."""
    context = inp.get("context") or {}
    reconciled = context.get("reconciled") or {}
    refs = [str(x) for x in reconciled.get("evidence_ids", [])]
    exploitation = context.get("exploitation") or {}
    if exploitation.get("evidence_id"):
        refs.append(str(exploitation["evidence_id"]))
    supported = bool(refs)
    return {
        "task_id": inp["task_id"], "agent_id": spec.agent_id,
        "finding_id": inp["finding_id"], "category": inp["category"],
        "verdict": "supported" if supported else "inconclusive",
        "summary": ("Reconciled evidence is attached to this finding." if supported
                    else "No reconciled evidence is attached; cannot support."),
        "reasoning_summary": f"{len(refs)} evidence reference(s) available to {spec.agent_id}.",
        "evidence_refs": sorted(set(refs)),
        "mode": "evidence_only",  # deterministic fallback: never an AI investigation
    }


def _load_runner(path: str) -> Callable[..., dict[str, Any]]:
    module, _, attr = path.partition(":")
    if not module.startswith("security_analyzer.") or not attr:
        raise ValueError("specialists.runner must be 'security_analyzer.<module>:<function>'")
    return getattr(importlib.import_module(module), attr)


def maybe_run_specialists(workspace: Any, scope_engine: Any, config: dict[str, Any] | None,
                          executors: dict[str, Callable[..., Any]] | None = None) -> dict[str, Any] | None:
    """Run specialists when enabled; return None by default."""
    cfg = (config or {}).get("specialists") or {}
    if cfg.get("enabled") is not True:
        return None
    from ai_agent.engine.agent_engine.specialists.coordinator import run_specialists
    if cfg.get("runner") == "ai" or (cfg.get("runner") is None and cfg.get("ai", False)):
        from security_analyzer.ai.triage import make_ai_runner
        runner = make_ai_runner(config or {})
    else:
        runner = _load_runner(cfg["runner"]) if cfg.get("runner") else evidence_runner
    manifest = run_specialists(
        workspace, scope_engine, runner, executors or {},
        max_concurrency=int(cfg.get("max_concurrency", 4)),
        global_max_concurrency=int(cfg["global_max_concurrency"]) if cfg.get("global_max_concurrency") else None,
        heartbeat_stale_sec=float(cfg["heartbeat_stale_sec"]) if cfg.get("heartbeat_stale_sec") else None,
        assessment_mode=(
            (config or {}).get("assessment", {}).get("mode", "active")
            if isinstance((config or {}).get("assessment", {}), dict)
            else "active"
        ),
    )
    from security_analyzer.reconciliation import reconcile_workspace
    reconcile_workspace(workspace, getattr(workspace, "scan_id", None))
    return manifest
