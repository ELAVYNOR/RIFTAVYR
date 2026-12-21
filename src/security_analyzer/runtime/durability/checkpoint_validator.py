"""Checkpoint schema + integrity validation before load (Step 5)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from security_analyzer.runtime.durability.checkpoint import MANIFEST_PATH
from security_analyzer.runtime.durability.workflow_state import STATE_PATH, WORKFLOW_SCHEMA_VERSION, canonical_digest

_REQUIRED = ("schema_version", "workflow_version", "scan_id", "config_fingerprint",
             "scope_fingerprint", "buckets", "stages")


@dataclass
class CheckpointResult:
    exists: bool = False
    valid: bool = False
    state: dict[str, Any] | None = None
    problems: list[str] = field(default_factory=list)


def load_checkpoint(workspace: Any) -> CheckpointResult:
    result = CheckpointResult()
    path = workspace.resolve_path(STATE_PATH)
    if path.is_symlink():
        result.exists = True
        result.problems.append("checkpoint is a symlink")
        return result
    if not path.is_file():
        return result
    result.exists = True
    try:
        envelope = workspace.read_json(STATE_PATH)
    except (OSError, ValueError) as exc:
        result.problems.append(f"checkpoint unreadable or not valid JSON: {type(exc).__name__}")
        return result
    state = envelope.get("state") if isinstance(envelope, dict) else None
    if not isinstance(state, dict):
        result.problems.append("checkpoint envelope malformed")
        return result
    missing = [key for key in _REQUIRED if key not in state]
    if missing:
        result.problems.append(f"checkpoint missing fields: {missing}")
    if state.get("schema_version") != WORKFLOW_SCHEMA_VERSION:
        result.problems.append(f"unsupported checkpoint schema {state.get('schema_version')!r}")
    if state.get("scan_id") != workspace.scan_id:
        result.problems.append("checkpoint belongs to a different scan")
    if envelope.get("checkpoint_sha256") != canonical_digest(state):
        result.problems.append("checkpoint digest mismatch (corrupted or tampered)")
    if not isinstance(state.get("stages"), dict):
        result.problems.append("checkpoint stages malformed")
    try:
        manifest = workspace.read_json(MANIFEST_PATH)
        if manifest.get("latest_sha256") and manifest["latest_sha256"] != envelope.get("checkpoint_sha256"):
            result.problems.append("checkpoint does not match checkpoint manifest")
    except (OSError, ValueError):
        result.problems.append("checkpoint manifest missing or unreadable")
    result.state = state
    result.valid = not result.problems
    return result
