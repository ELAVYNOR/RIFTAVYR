"""Immutable per-agent artifact records and abandoned-workspace detection (Step 5).

Extends the scan-level artifact_manifest.py (Step 1) with a record scoped to one producing
agent: a unique artifact_id, its SHA-256, the producing agent/stage, creation time and schema
version. Corrupted or unverifiable records are rejected rather than silently reused.
"""
from __future__ import annotations

import contextlib
import hashlib
from typing import Any

from security_analyzer.agent_engine.runtime.workspace_isolation import AGENTS_DIR_NAME, SEALED_MARKER
from security_analyzer.runtime.durability.artifact_manifest import _hash
from security_analyzer.runtime.durability.workflow_state import now

SCHEMA_VERSION = "1.0"


def build_agent_artifact_record(workspace: Any, *, relative_path: str, producing_agent: str,
                                stage_id: str, execution_id: str, task_id: str) -> dict[str, Any]:
    digest = _hash(workspace, relative_path)
    artifact_id = "art_" + hashlib.sha256(
        f"{execution_id}|{task_id}|{relative_path}|{digest}".encode()).hexdigest()[:24]
    return {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "path": relative_path,
            "sha256": digest, "producing_agent": producing_agent, "stage_id": stage_id,
            "execution_id": execution_id, "task_id": task_id, "created_at": now()}


def verify_agent_artifact(workspace: Any, record: dict[str, Any]) -> list[str]:
    """Return problems; empty means the artifact may be safely reused."""
    problems: list[str] = []
    if record.get("schema_version") != SCHEMA_VERSION:
        problems.append("unsupported artifact schema_version")
    actual = _hash(workspace, record.get("path", ""))
    if actual == "MISSING":
        problems.append("artifact file missing")
    elif actual != record.get("sha256"):
        problems.append("sha256 mismatch (artifact corrupted or tampered)")
    if not record.get("producing_agent"):
        problems.append("missing producing_agent")
    return problems


def detect_abandoned_workspaces(workspace: Any, ledger: Any) -> list[dict[str, str]]:
    """A workspace directory with no terminal ledger row (or no row at all) for its task_id is
    abandoned: the process that owned it died before recording a result. Sealed workspaces are
    never reported as abandoned -- they already hold accepted, committed evidence."""
    scan_root = workspace.resolve_path(".")
    agents_root = scan_root / AGENTS_DIR_NAME
    abandoned: list[dict[str, str]] = []
    if not agents_root.is_dir():
        return abandoned
    for child in sorted(agents_root.iterdir()):
        if not child.is_dir() or (child / SEALED_MARKER).is_file():
            continue
        task_id = child.name.split("__", 1)[-1]
        row = None
        with contextlib.suppress(Exception):
            row = ledger.row(task_id)
        state = str((row or {}).get("state", "")).lower()
        if row is None:
            abandoned.append({"task_id": task_id, "dir": child.name, "reason": "no ledger record"})
        elif state == "running":
            abandoned.append({"task_id": task_id, "dir": child.name, "reason": "ledger shows running with no terminal result"})
    return abandoned
