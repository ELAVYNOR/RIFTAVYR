"""Read-only producers of approved aggregate component summaries.

Only data an existing component already persisted for the run is read, through read-only handles.
Nothing is started, created or migrated. A component without a recorded aggregate stays unpublished,
which the display shows as unavailable (never as zero). Nothing but counts and totals leaves this module.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping

from .contracts import ID_PATTERN

QITO_DB_ENV = "RIFTAVYR_AI_BUDGET_DB"


def _qito_db(scan_dir: Path) -> Path | None:
    configured = os.environ.get(QITO_DB_ENV, "").strip()
    candidates = [Path(configured).expanduser()] if configured else []
    candidates.append(Path(scan_dir).parent / "state" / "ai_budget.sqlite3")
    for path in candidates:
        if path.is_file() and not path.is_symlink():
            return path
    return None


def qito_summary(scan_dir: Path, scan_id: str, updated: str | None = None) -> dict | None:
    """Aggregate AI usage recorded for this scan: call count, token totals and recorded cost."""
    if not ID_PATTERN.match(scan_id):
        return None
    db = _qito_db(Path(scan_dir))
    if db is None:
        return None
    try:
        with closing(sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True, timeout=2)) as connection:
            row = connection.execute(
                "SELECT COUNT(*), COALESCE(SUM(cost_usd), 0), COALESCE(SUM(input_tokens), 0), "
                "COALESCE(SUM(output_tokens), 0), COALESCE(SUM(1 - cost_known), 0) "
                "FROM ai_usage_events WHERE scan_id = ?", (scan_id,),
            ).fetchone()
    except (sqlite3.Error, OSError, ValueError):
        return None
    calls = int(row[0] or 0)
    if calls <= 0:
        return None  # nothing recorded for this scan: unavailable, not zero
    unpriced = int(row[4] or 0)
    summary: dict[str, Any] = {
        "run_id": scan_id,
        "availability": "partial" if unpriced else "available",
        "status": "healthy",
        "summary": "Aggregate AI usage recorded for this run" + (f"; {unpriced} call(s) have no recorded cost." if unpriced else "."),
        "metrics": [
            {"label": "AI calls", "value": calls},
            {"label": "Input tokens", "value": int(row[2] or 0)},
            {"label": "Output tokens", "value": int(row[3] or 0)},
            {"label": "Recorded cost (USD)", "value": round(float(row[1] or 0), 4)},
            {"label": "Calls without a recorded cost", "value": unpriced},
        ],
    }
    if updated:
        summary["updated"] = updated
    return summary


def collect(scan_dir: Path, scan_id: str, existing: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Summaries keyed by component id. A summary already present in the recorded state is never replaced."""
    out: dict[str, Any] = dict(existing) if isinstance(existing, Mapping) else {}
    if "qito" not in out:
        qito = qito_summary(scan_dir, scan_id)
        if qito:
            out["qito"] = qito
    return out
