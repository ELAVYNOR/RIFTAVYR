"""Investigation notes projection for the agent dashboard."""
from __future__ import annotations

from typing import Any

from security_analyzer.ui.sanitize import sanitize_display_text


def list_investigation_notes(intelligence, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    if intelligence is None:
        return ()
    notes_service = getattr(intelligence, "notes", intelligence)
    list_notes = getattr(notes_service, "list", None)
    if not callable(list_notes):
        return ()
    rows = list_notes(limit=limit)
    return tuple({
        "note_id": row.get("note_id"),
        "agent_id": row.get("agent_id"),
        "title": sanitize_display_text(str(row.get("title", "")), limit=300),
        "content": sanitize_display_text(str(row.get("content", "")), limit=2000),
        "category": row.get("category"),
        "tags": list(row.get("tags", ()))[:20],
        "created_at": row.get("created_at"),
    } for row in rows)
