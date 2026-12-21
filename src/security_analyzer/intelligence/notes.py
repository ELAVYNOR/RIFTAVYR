"""Shared, scan-scoped investigation notes with bounded atomic persistence."""
from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime
from typing import Any


class InvestigationNotes:
    CATEGORIES = frozenset({"general", "finding_lead", "methodology", "question", "plan", "decision"})
    MAX_NOTES = 2000
    MAX_TEXT = 12000

    def __init__(self, workspace) -> None:
        if workspace is None or not workspace.scan_id:
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace
        self._lock = threading.RLock()
        self._notes: dict[str, dict[str, Any]] = {}
        try:
            data = workspace.read_json("agent_runtime/notes.json")
            if data.get("scan_id") == workspace.scan_id and isinstance(data.get("notes"), dict):
                self._notes = {k: v for k, v in data["notes"].items() if isinstance(v, dict)}
        except FileNotFoundError:
            pass

    def _save(self) -> None:
        self.workspace.write_json_atomic("agent_runtime/notes.json", {
            "schema_version": 1, "scan_id": self.workspace.scan_id,
            "updated_at": datetime.now(UTC).isoformat(), "notes": self._notes,
        })

    def add(self, *, agent_id: str, title: str, content: str,
            category: str = "general", tags: tuple[str, ...] = ()) -> dict[str, Any]:
        if category not in self.CATEGORIES:
            raise ValueError("unsupported note category")
        if not agent_id or not title.strip() or not content.strip():
            raise ValueError("agent_id, title and content are required")
        if len(title) > 300 or len(content) > self.MAX_TEXT or len(tags) > 20:
            raise ValueError("note exceeds configured bounds")
        if any(not isinstance(t, str) or not t.strip() or len(t) > 64 for t in tags):
            raise ValueError("invalid note tags")
        with self._lock:
            if len(self._notes) >= self.MAX_NOTES:
                raise ValueError("scan note limit reached")
            note_id = uuid.uuid4().hex
            note = {"note_id": note_id, "scan_id": self.workspace.scan_id,
                    "agent_id": agent_id, "title": title.strip(),
                    "content": content.strip(), "category": category,
                    "tags": list(tags), "created_at": datetime.now(UTC).isoformat()}
            self._notes[note_id] = note
            self._save()
            return dict(note)

    def list(self, *, category: str | None = None, query: str = "",
             limit: int = 100) -> tuple[dict[str, Any], ...]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        needle = query.casefold().strip()
        with self._lock:
            rows = [dict(n) for n in self._notes.values()
                    if (category is None or n["category"] == category)
                    and (not needle or needle in n["title"].casefold() or needle in n["content"].casefold())]
        rows.sort(key=lambda n: n["created_at"], reverse=True)
        return tuple(rows[:limit])

    def delete(self, note_id: str, *, requesting_agent: str) -> bool:
        with self._lock:
            note = self._notes.get(note_id)
            if note is None:
                return False
            if note["agent_id"] != requesting_agent:
                raise PermissionError("agents may delete only their own notes")
            del self._notes[note_id]
            self._save()
            return True
