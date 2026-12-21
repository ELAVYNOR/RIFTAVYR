"""Retention-bounded cleanup of per-agent workspaces (Step 5).

Never deletes a sealed workspace (one holding accepted evidence) regardless of age; only removes
unsealed workspaces for terminal agent tasks older than the retention window, or workspaces with
no matching ledger row at all (orphaned temp dirs from a crashed process).
"""
from __future__ import annotations

import shutil
import time
from typing import Any

from security_analyzer.agent_engine.runtime.workspace_isolation import AGENTS_DIR_NAME, SEALED_MARKER

DEFAULT_RETENTION_SECONDS = 7 * 24 * 3600


def sweep(workspace: Any, *, ledger: Any = None, retention_seconds: int = DEFAULT_RETENTION_SECONDS,
         now_ts: float | None = None) -> dict[str, list[str]]:
    now_ts = now_ts if now_ts is not None else time.time()
    scan_root = workspace.resolve_path(".")
    agents_root = scan_root / AGENTS_DIR_NAME
    kept: list[str] = []
    removed: list[str] = []
    if not agents_root.is_dir():
        return {"kept": kept, "removed": removed}
    for child in sorted(agents_root.iterdir()):
        if not child.is_dir():
            continue
        sealed = (child / SEALED_MARKER).is_file()
        if sealed:
            kept.append(child.name)
            continue
        task_id = child.name.split("__", 1)[-1]
        row = _row_for(ledger, task_id) if ledger is not None else None
        age = now_ts - child.stat().st_mtime
        is_terminal = row is None or str(row.get("state", "")).lower() in (
            "completed", "failed", "cancelled", "timed_out")
        if is_terminal and age >= retention_seconds:
            shutil.rmtree(child, ignore_errors=True)
            removed.append(child.name)
        else:
            kept.append(child.name)
    return {"kept": kept, "removed": removed}


def _row_for(ledger: Any, task_id: str) -> dict[str, Any] | None:
    try:
        return ledger.row(task_id)
    except Exception:  # noqa: BLE001
        return None
