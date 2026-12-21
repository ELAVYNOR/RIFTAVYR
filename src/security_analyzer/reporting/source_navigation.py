"""Resolve source-code finding locations safely within an explicitly selected repository root."""
from __future__ import annotations

from pathlib import Path
from typing import Any


class SourceNavigator:
    def __init__(self, repository_root: str | Path):
        self.root = Path(repository_root).resolve()

    def resolve(self, finding: dict[str, Any]) -> dict[str, Any]:
        meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        loc = meta.get("source_location") if isinstance(meta.get("source_location"), dict) else {}
        raw = loc.get("path") or loc.get("uri") or meta.get("source_path")
        if not raw:
            return {"available": False, "reason": "finding has no source location"}

        path = Path(str(raw))
        lexical = path if path.is_absolute() else self.root / path
        try:
            lexical_relative = lexical.relative_to(self.root)
        except ValueError:
            return {"available": False, "reason": "source path is outside repository root"}
        current = self.root
        for part in lexical_relative.parts:
            current = current / part
            if current.is_symlink():
                return {"available": False, "reason": "source path traverses a symlink"}

        candidate = lexical.resolve()
        try:
            relative = candidate.relative_to(self.root)
        except ValueError:
            return {"available": False, "reason": "source path is outside repository root"}
        if not candidate.is_file():
            return {"available": False, "reason": "source file does not exist as a regular file"}
        try:
            line = int(loc.get("start_line") or loc.get("line") or meta.get("line_number") or 0)
        except (TypeError, ValueError):
            line = 0
        if line < 0:
            line = 0
        return {"available": True, "path": relative.as_posix(), "line": line or None}
