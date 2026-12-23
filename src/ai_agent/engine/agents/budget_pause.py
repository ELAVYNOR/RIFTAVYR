"""Pause-on-budget supervision for non-interactive pipeline scans.

When ai.budget_policy is "pause", the engine parks every agent at the limit.
Nothing in a headless scan would ever wake them, so this watcher:
  1. writes control/budget_pause.json (state "paused"),
  2. waits for control/budget_resume.json ({"max_budget_usd": <float|null>}),
  3. resumes through coordinator.resume_budget(), or
  4. after pause_timeout_sec, stops the scan cleanly (trigger_budget_stop).
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

logger = logging.getLogger("security_analyzer.agents.budget_pause")

PAUSE_MARKER = "control/budget_pause.json"
RESUME_FILE = "control/budget_resume.json"
_MAX_RESUME_USD = 10_000.0


def _read_resume(workspace) -> tuple[bool, float | None]:
    path = workspace.resolve_path(RESUME_FILE)
    if not path.is_file():
        return False, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, None
    if not isinstance(data, dict):
        return False, None
    value = data.get("max_budget_usd")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= _MAX_RESUME_USD:
        value = None
    return True, float(value) if value is not None else None


def _consume_resume(workspace) -> None:
    try:
        workspace.resolve_path(RESUME_FILE).unlink(missing_ok=True)
    except OSError:
        logger.warning("could not remove %s", RESUME_FILE)


async def watch_budget_pause(coordinator, workspace, *, pause_timeout_sec: float,
                             poll_sec: float = 2.0) -> None:
    """Run until cancelled by the caller when the scan finishes."""
    paused_since: float | None = None
    while True:
        await asyncio.sleep(poll_sec)
        if coordinator.budget_stopped:
            return
        if not coordinator.budget_paused:
            paused_since = None
            continue
        now = time.monotonic()
        if paused_since is None:
            paused_since = now
            workspace.write_json_atomic(PAUSE_MARKER, {
                "schema_version": "1.0", "state": "paused",
                "resume_file": RESUME_FILE,
                "hint": 'write {"max_budget_usd": <new total limit>} to the resume file',
                "pause_timeout_sec": pause_timeout_sec,
            })
            logger.warning("scan paused at the AI budget limit; waiting for %s", RESUME_FILE)
        requested, new_limit = _read_resume(workspace)
        if requested:
            _consume_resume(workspace)
            woken = await coordinator.resume_budget(max_budget_usd=new_limit)
            workspace.write_json_atomic(PAUSE_MARKER, {
                "schema_version": "1.0", "state": "resumed",
                "agents_woken": len(woken), "new_limit_usd": new_limit,
            })
            paused_since = None
            continue
        if now - paused_since >= pause_timeout_sec:
            await coordinator.trigger_budget_stop()
            workspace.write_json_atomic(PAUSE_MARKER, {
                "schema_version": "1.0", "state": "stopped_after_timeout",
                "pause_timeout_sec": pause_timeout_sec,
            })
            logger.warning("budget pause timed out; stopping the scan")
            return


async def run_with_budget_pause(engine_coro: Any, coordinator, workspace, *,
                                policy: str, pause_timeout_sec: float,
                                remaining_sec: float | None):
    """Run the engine; supervise budget pauses only when policy == 'pause'.

    The scan-wide deadline (remaining_sec) still applies while paused.
    """
    task = asyncio.ensure_future(engine_coro)
    watcher = (asyncio.ensure_future(watch_budget_pause(
        coordinator, workspace, pause_timeout_sec=pause_timeout_sec))
        if policy == "pause" else None)
    try:
        return await asyncio.wait_for(task, timeout=remaining_sec)
    finally:
        if watcher is not None:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)
