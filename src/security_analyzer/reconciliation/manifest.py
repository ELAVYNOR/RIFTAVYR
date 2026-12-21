from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from security_analyzer.reconciliation.contracts import SCHEMA_VERSION, SEVERITY_POLICY


def build_manifest(scan_id: str, files: dict[str, dict[str, Any]], counts: dict[str, int]) -> dict[str, Any]:
    return {"schema_version": SCHEMA_VERSION, "scan_id": scan_id,
            "created_at": datetime.now(UTC).isoformat(), "severity_policy": SEVERITY_POLICY,
            "files": files, "counts": counts}
