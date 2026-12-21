"""Versioned workflow-state schema (Step 5)."""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

WORKFLOW_SCHEMA_VERSION = "1.0"
WORKFLOW_VERSION = "riftavyr-workflow-1"
STATE_PATH = "runtime/workflow_state.json"
BUCKETS = ("completed", "failed", "skipped", "blocked", "pending", "running")
_BUCKET_OF = {"SUCCESS": "completed", "PARTIAL": "completed", "FAILED": "failed",
              "SKIPPED": "skipped", "PENDING": "pending", "RUNNING": "running"}
PROTECTED_STATUSES = {"SUCCESS", "PARTIAL"}


def now() -> str:
    return datetime.now(UTC).isoformat()


def canonical_digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def config_fingerprint(config: dict[str, Any] | None) -> str:
    """Fingerprint of behaviour-relevant config; the durability section itself is excluded."""
    cfg = {k: v for k, v in (config or {}).items() if k != "durability"}
    return canonical_digest(cfg)


def build_workflow_state(*, scan_id: str, target: str, scan_state: dict[str, Any],
                         definitions: dict[str, Any], order: list[str],
                         config_fp: str, scope_fp: str, attempts: dict[str, int],
                         execution: dict[str, Any] | None = None,
                         current_stage: str = "") -> dict[str, Any]:
    stages: dict[str, Any] = {}
    buckets: dict[str, list[str]] = {name: [] for name in BUCKETS}
    for stage_id in order:
        entry = scan_state.get("stages", {}).get(stage_id) or {}
        status = str(entry.get("status") or "PENDING")
        bucket = _BUCKET_OF.get(status, "pending")
        if status == "SKIPPED" and "dependenc" in str(entry.get("summary", "")).lower():
            bucket = "blocked"
        buckets[bucket].append(stage_id)
        definition = definitions.get(stage_id)
        hashes = entry.get("artifact_hashes") if isinstance(entry.get("artifact_hashes"), dict) else {}
        stages[stage_id] = {
            "status": status,
            "attempt": int(attempts.get(stage_id, 0)),
            "started_at": entry.get("started_at", ""),
            "finished_at": entry.get("finished_at", ""),
            "depends_on": list(getattr(definition, "dependencies", ()) or ()),
            "input_artifacts": sorted((entry.get("upstream_fingerprints") or {}).keys()),
            "output_artifacts": list(entry.get("artifacts") or []),
            "artifact_hashes": dict(hashes) if status in PROTECTED_STATUSES else {},
            "fingerprint": entry.get("fingerprint", ""),
            "error": str(entry.get("error", ""))[:500],
        }
    return {
        "schema_version": WORKFLOW_SCHEMA_VERSION,
        "workflow_version": WORKFLOW_VERSION,
        "scan_id": scan_id,
        "target": target,
        "updated_at": now(),
        "current_stage": current_stage,
        "config_fingerprint": config_fp,
        "scope_fingerprint": scope_fp,
        "buckets": buckets,
        "stages": stages,
        "execution": execution or {},
    }
