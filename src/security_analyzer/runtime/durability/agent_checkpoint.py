"""Git-worktree checkpoints for authorized code-modification workflows only (Step 5).

Used only when an agent is explicitly approved to modify source (remediation workflows), never
for ordinary scanning. Each checkpoint lives in its own isolated worktree on its own branch;
the original working branch and HEAD are never touched, and rollback simply discards the
worktree and its branch.
"""
from __future__ import annotations

import contextlib
import subprocess
from pathlib import Path
from typing import Any

from security_analyzer.runtime.durability.workflow_state import now

LEDGER_PATH = "runtime/agent_checkpoints.json"


class CheckpointError(RuntimeError):
    pass


def _git(repo_path: Path, *args: str) -> str:
    try:
        proc = subprocess.run(["git", "-C", str(repo_path), *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CheckpointError(f"git command failed to run: {exc}") from exc
    if proc.returncode != 0:
        raise CheckpointError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _load(workspace: Any) -> dict[str, Any]:
    try:
        data = workspace.read_json(LEDGER_PATH)
        if isinstance(data.get("checkpoints"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"schema_version": "1.0", "scan_id": str(getattr(workspace, "scan_id", "") or ""), "checkpoints": {}}


def _save(workspace: Any, data: dict[str, Any]) -> None:
    workspace.write_json_atomic(LEDGER_PATH, data)


def create_checkpoint(workspace: Any, *, repo_path: str, task_id: str, worktree_parent: str) -> dict[str, Any]:
    """Create an isolated worktree on a fresh branch pointed at the repo's current HEAD.
    Never checks out, resets, or commits on the original branch."""
    repo = Path(repo_path).resolve()
    if not (repo / ".git").exists():
        raise CheckpointError(f"not a git repository: {repo}")
    original_commit = _git(repo, "rev-parse", "HEAD")
    branch = f"riftavyr-ckpt-{task_id}"
    worktree_path = (Path(worktree_parent).resolve() / branch)
    if repo in worktree_path.parents or worktree_path == repo:
        raise CheckpointError("checkpoint worktree must not be nested inside the source repository")
    worktree_path.parent.mkdir(parents=True, exist_ok=True)
    _git(repo, "worktree", "add", "-b", branch, str(worktree_path), original_commit)
    record = {"task_id": task_id, "repo_path": str(repo), "original_commit": original_commit,
             "branch": branch, "worktree_path": str(worktree_path), "status": "active",
             "created_at": now(), "changed_files": []}
    data = _load(workspace)
    data["checkpoints"][task_id] = record
    _save(workspace, data)
    return record


def record_changes(workspace: Any, *, task_id: str) -> dict[str, Any]:
    """Snapshot which files changed inside the isolated worktree (never outside it)."""
    data = _load(workspace)
    record = data["checkpoints"].get(task_id)
    if record is None:
        raise CheckpointError(f"no checkpoint for task_id {task_id}")
    worktree = Path(record["worktree_path"])
    try:
        proc = subprocess.run(["git", "-C", str(worktree), "status", "--porcelain"],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CheckpointError(f"git status failed to run: {exc}") from exc
    if proc.returncode != 0:
        raise CheckpointError(f"git status failed: {proc.stderr.strip()}")
    # Each porcelain line is a fixed-width "XY " status code (2 chars + separator) then the
    # path; do not .strip() the raw stdout first, or the leading status char of the first
    # line is lost and every offset shifts (silently corrupting the detected file names).
    files = sorted({line[3:] for line in proc.stdout.split("\n") if line.strip()})
    for f in files:
        if worktree not in (worktree / f).resolve().parents and (worktree / f).resolve() != worktree:
            raise CheckpointError(f"modification escaped the approved repository: {f}")
    record["changed_files"] = files
    _save(workspace, data)
    return record


def rollback(workspace: Any, *, task_id: str) -> None:
    """Discard the checkpoint worktree and its branch; the original branch/HEAD is untouched."""
    data = _load(workspace)
    record = data["checkpoints"].get(task_id)
    if record is None:
        raise CheckpointError(f"no checkpoint for task_id {task_id}")
    repo, worktree = Path(record["repo_path"]), Path(record["worktree_path"])
    with contextlib.suppress(CheckpointError):
        _git(repo, "worktree", "remove", "--force", str(worktree))
    with contextlib.suppress(CheckpointError):
        _git(repo, "branch", "-D", record["branch"])
    record["status"] = "rolled_back"
    record["rolled_back_at"] = now()
    _save(workspace, data)


def finalize(workspace: Any, *, task_id: str) -> dict[str, Any]:
    """Mark a checkpoint reviewed/approved. This never merges into the original branch
    automatically -- a human or a separate, explicitly authorized step must do that."""
    data = _load(workspace)
    record = data["checkpoints"].get(task_id)
    if record is None:
        raise CheckpointError(f"no checkpoint for task_id {task_id}")
    record["status"] = "finalized"
    record["finalized_at"] = now()
    _save(workspace, data)
    return record
