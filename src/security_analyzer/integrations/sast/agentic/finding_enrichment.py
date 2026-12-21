from __future__ import annotations

from pathlib import Path
from typing import Any

from security_analyzer.source_access import read_readonly_source_file

MAX_SNIPPET_LINES = 12


def snippet(root: Path, rel: str, line: int | None, context: int = 3) -> dict[str, Any]:
    res = read_readonly_source_file(root, rel)
    if res.get("status") != "ok" or not line:
        return {"status": "unavailable", "reason": res.get("reason", "no line")}
    lines = res["content"].splitlines()
    if not 1 <= line <= len(lines):
        return {"status": "line_out_of_range"}
    lo, hi = max(1, line - context), min(len(lines), line + context, line - context + MAX_SNIPPET_LINES - 1)
    return {"status": "ok", "start_line": lo, "end_line": hi, "text": "\n".join(lines[lo - 1:hi])}


def enrich(root: Path, hypotheses: list[dict[str, Any]], hashes: dict[str, str]) -> list[dict[str, Any]]:
    for h in hypotheses:
        h["source_location"] = {"path": h["file"], "start_line": h["line"], "end_line": h["line"],
                                "sha256": hashes.get(h["file"], "")}
        h["snippet"] = snippet(root, h["file"], h["line"])
    return hypotheses
