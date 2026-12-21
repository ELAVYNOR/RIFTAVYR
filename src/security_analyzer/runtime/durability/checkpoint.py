"""Atomic, digest-protected checkpoints (Step 5)."""
from __future__ import annotations

from typing import Any

from security_analyzer.runtime.durability.workflow_state import STATE_PATH, canonical_digest, now

MANIFEST_PATH = "runtime/checkpoint_manifest.json"
MAX_MANIFEST_ENTRIES = 500


class CheckpointWriter:
    def __init__(self, workspace: Any) -> None:
        self.workspace = workspace

    def write(self, state: dict[str, Any], *, reason: str) -> dict[str, Any]:
        """Write workflow_state.json atomically (temp + fsync + rename) with a content digest."""
        digest = canonical_digest(state)
        envelope = {"checkpoint_sha256": digest, "state": state}
        self.workspace.write_json_atomic(STATE_PATH, envelope)
        manifest = self.read_manifest()
        manifest["entries"].append({"sequence": manifest["next_sequence"], "reason": reason,
                                    "sha256": digest, "written_at": now(),
                                    "current_stage": state.get("current_stage", "")})
        manifest["next_sequence"] += 1
        manifest["entries"] = manifest["entries"][-MAX_MANIFEST_ENTRIES:]
        manifest["latest_sha256"] = digest
        self.workspace.write_json_atomic(MANIFEST_PATH, manifest)
        return envelope

    def read_manifest(self) -> dict[str, Any]:
        try:
            data = self.workspace.read_json(MANIFEST_PATH)
            if isinstance(data.get("entries"), list) and isinstance(data.get("next_sequence"), int):
                return data
        except (OSError, ValueError):
            pass
        return {"schema_version": "1.0", "scan_id": self.workspace.scan_id,
                "next_sequence": 0, "entries": [], "latest_sha256": ""}
