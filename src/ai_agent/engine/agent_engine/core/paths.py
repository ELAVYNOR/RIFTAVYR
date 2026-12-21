# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Run directory path helpers."""

from __future__ import annotations

import re
from pathlib import Path

RUNS_DIR_NAME = "output/agent_runs"
RUNTIME_STATE_DIR_NAME = ".state"
RUN_RECORD_FILENAME = "run.json"


def run_dir_for(run_name: str, *, cwd: Path | None = None) -> Path:
    if not isinstance(run_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_name):
        raise ValueError("run_name must be a single safe path component")
    base = (cwd or Path.cwd()).resolve()
    runs_root = (base / RUNS_DIR_NAME).resolve()
    candidate = (runs_root / run_name).resolve()
    if candidate.parent != runs_root:
        raise ValueError("run directory must remain inside output/agent_runs")
    return candidate


def runtime_state_dir(run_dir: Path) -> Path:
    return run_dir / RUNTIME_STATE_DIR_NAME


def run_record_path(run_dir: Path) -> Path:
    return run_dir / RUN_RECORD_FILENAME


def runs_base_dir(*, cwd: Path | None = None) -> Path:
    base = (cwd or Path.cwd()).resolve()
    runs_root = (base / RUNS_DIR_NAME).resolve()
    if runs_root.parent != (base / "output").resolve():
        raise ValueError("agent runs directory must remain inside output/")
    return runs_root


def latest_run_dir(*, cwd: Path | None = None) -> Path | None:
    base = runs_base_dir(cwd=cwd)
    if not base.is_dir():
        return None
    candidates = [child for child in base.iterdir() if run_record_path(child).is_file()]
    if not candidates:
        return None
    # run.json is rewritten on status/end changes, so its mtime tracks activity
    # more reliably than the directory mtime (a live run sorts to the top).
    return max(candidates, key=lambda child: run_record_path(child).stat().st_mtime)
