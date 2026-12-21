"""Read-only finding lifecycle timeline sourced from RIFTAVYR EvidenceStore."""
from __future__ import annotations

from typing import Any

from security_analyzer.ui.sanitize import sanitize_display_text


def read_finding_timeline(workspace, *, evidence_store=None,
                          limit: int = 100) -> tuple[dict[str, Any], ...]:
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    owns_store = False
    store = evidence_store
    if store is None:
        database = workspace.resolve_path("verification/evidence_index.sqlite3")
        if not database.is_file():
            return ()
        from security_analyzer.verification.evidence_store import EvidenceStore
        store = EvidenceStore(workspace)
        owns_store = True
    try:
        rows = store.recent_finding_history(limit=limit)
        result = []
        for row in rows:
            payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
            result.append({
                "history_id": row.get("history_id"),
                "finding_id": row.get("finding_id"),
                "event_type": row.get("event_type"),
                "state": row.get("state"),
                "verdict": row.get("verdict"),
                "severity": row.get("severity"),
                "confidence": row.get("confidence"),
                "actor": sanitize_display_text(str(row.get("actor", "")), limit=128),
                "reason": sanitize_display_text(str(row.get("reason", "")), limit=500),
                "title": sanitize_display_text(str(payload.get("title") or payload.get("name") or payload.get("category") or "Finding"), limit=240),
                "summary": sanitize_display_text(str(payload.get("summary") or payload.get("description") or ""), limit=1000),
                "created_at": row.get("created_at"),
            })
        return tuple(result)
    finally:
        if owns_store:
            store.close()
