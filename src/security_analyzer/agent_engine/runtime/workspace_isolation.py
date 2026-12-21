"""Isolated per-agent-execution working directories (Step 5).

Every agent task (keyed by its Step 1 execution_id + task_id) gets its own directory with
separate input/ (read-only copies of only what it needs) and output/ (its own artifacts, never
writable by another agent). The source repository itself is never copied for ordinary scanning;
only explicit input artifacts are staged here.
"""
from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from security_analyzer.agent_engine.runtime.workspace_permissions import (
    AGENT_DIR_MODE,
    WorkspacePermissionError,
    assert_not_cross_scan,
    lock_down,
    make_read_only,
    safe_join,
)

AGENTS_DIR_NAME = "agents"
SEALED_MARKER = "sealed.json"


@dataclass
class AgentWorkspace:
    scan_id: str
    execution_id: str
    task_id: str
    root: Path          # <scan_root>/agents/<execution_id>__<task_id>/
    input_dir: Path
    output_dir: Path

    def stage_input(self, workspace: Any, relative_source_path: str, *, read_only: bool = True) -> Path:
        """Copy one artifact from the scan workspace into this agent's own input/ (never a
        symlink, never the live source tree itself)."""
        src = workspace.resolve_path(relative_source_path)
        if src.is_symlink():
            raise WorkspacePermissionError(f"refusing to stage a symlinked artifact: {src}")
        dest = safe_join(self.input_dir, Path(relative_source_path).name)
        if src.is_dir():
            shutil.copytree(src, dest, dirs_exist_ok=False, symlinks=False)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest, follow_symlinks=False)
        if read_only:
            make_read_only(dest)
        return dest

    def output_path(self, relative_name: str) -> Path:
        """Only this agent's own output/ is writable; other agents' directories are off-limits
        because they live under a different root entirely (enforced by workspace creation)."""
        return safe_join(self.output_dir, relative_name)

    def seal(self, workspace: Any, *, artifact_records: list[dict[str, Any]]) -> None:
        """Mark this workspace as holding accepted evidence so cleanup never deletes it outright
        (see workspace_cleanup.sweep)."""
        import json

        from security_analyzer.runtime.durability.workflow_state import now
        payload = {"schema_version": "1.0", "scan_id": self.scan_id, "execution_id": self.execution_id,
                   "task_id": self.task_id, "sealed_at": now(), "artifact_count": len(artifact_records)}
        (self.root / SEALED_MARKER).write_text(json.dumps(payload), encoding="utf-8")

    def is_sealed(self) -> bool:
        return (self.root / SEALED_MARKER).is_file()


def create_agent_workspace(workspace: Any, *, execution_id: str, task_id: str) -> AgentWorkspace:
    """Create (or reopen) the isolated directory for one agent task. Directories are keyed by
    execution_id+task_id so two concurrent agents can never collide or overwrite each other."""
    scan_root = workspace.resolve_path(".")
    dir_name = f"{execution_id}__{task_id}".replace("/", "_")
    root = safe_join(scan_root / AGENTS_DIR_NAME, dir_name)
    assert_not_cross_scan(root, allowed_scan_root=scan_root)
    input_dir, output_dir = root / "input", root / "output"
    for d in (root, input_dir, output_dir):
        d.mkdir(parents=True, exist_ok=True)
        lock_down(d, mode=AGENT_DIR_MODE)
    return AgentWorkspace(scan_id=str(workspace.scan_id), execution_id=execution_id, task_id=task_id,
                          root=root, input_dir=input_dir, output_dir=output_dir)
