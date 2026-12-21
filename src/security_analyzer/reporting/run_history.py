"""Read-only assessment history index derived from scan workspaces."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit


def _safe_target(value: Any) -> str:
    """Keep useful target identity while stripping credentials and query secrets."""
    text = str(value or "")
    try:
        parts = urlsplit(text)
        if not parts.scheme or not parts.hostname:
            return text
        host = parts.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = host + (f":{parts.port}" if parts.port else "")
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except ValueError:
        return "[invalid-target]"


class RunHistory:
    """Enumerate every valid scan history record; pagination is optional, not a cap."""

    def __init__(self, output_root: str | Path):
        raw = Path(output_root).expanduser()
        if raw.is_symlink():
            raise ValueError("output root cannot be a symlink")
        self.output_root = raw.resolve()

    def list_runs(self, limit: int | None = None, *, offset: int = 0) -> list[dict[str, Any]]:
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError("limit must be a positive integer or None")
        if type(offset) is not int or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        if not self.output_root.is_dir():
            return []
        try:
            folders = sorted(self.output_root.iterdir(), key=lambda path: path.name)
        except OSError:
            return []

        rows: list[dict[str, Any]] = []
        for folder in folders:
            if folder.is_symlink() or not folder.is_dir():
                continue
            state_path = folder / "scan_state.json"
            if state_path.is_symlink() or not state_path.is_file():
                continue
            try:
                state = json.loads(state_path.read_text(encoding="utf-8"))
                if not isinstance(state, dict) or state.get("scan_id") != folder.name:
                    continue
                stages = state.get("stages") if isinstance(state.get("stages"), dict) else {}
                statuses = [
                    str(value.get("status", "UNKNOWN")).upper()
                    for value in stages.values()
                    if isinstance(value, dict)
                ]
                report_path = folder / "reports" / "security_report.json"
                report_available = not report_path.is_symlink() and report_path.is_file()
                rows.append({
                    "scan_id": folder.name,
                    "target": _safe_target(state.get("target")),
                    "overall_status": str(state.get("overall_status", "UNKNOWN")),
                    "started_at": str(state.get("started_at") or state.get("created_at") or ""),
                    "updated_at": str(state.get("updated_at") or ""),
                    "stage_count": len(stages),
                    "failed_stages": statuses.count("FAILED"),
                    "partial_stages": statuses.count("PARTIAL"),
                    "skipped_stages": statuses.count("SKIPPED"),
                    "report_available": report_available,
                })
            except (OSError, ValueError, TypeError, UnicodeError):
                continue
        rows.sort(
            key=lambda row: str(row.get("updated_at") or row.get("started_at") or ""),
            reverse=True,
        )
        return rows[offset:] if limit is None else rows[offset:offset + limit]


def recovery_summary(output_root, scan_id: str) -> dict[str, Any]:
    """Read the complete durability record counts for a scan."""
    if not isinstance(scan_id, str) or not scan_id or scan_id in {".", ".."} or "/" in scan_id or "\\" in scan_id:
        return {"scan_id": "", "recoveries": 0, "failures": 0, "events": 0}
    base = Path(output_root).expanduser().resolve() / scan_id / "runtime"
    summary: dict[str, Any] = {"scan_id": scan_id, "recoveries": 0, "failures": 0, "events": 0}
    for name, key, field in (("recovery_records.json", "records", "recoveries"),
                             ("failure_records.json", "records", "failures"),
                             ("execution_history.json", "events", "events")):
        path = base / name
        try:
            if path.is_symlink() or not path.is_file():
                continue
            rows = json.loads(path.read_text(encoding="utf-8")).get(key, [])
            summary[field] = len(rows) if isinstance(rows, list) else 0
        except (OSError, ValueError, AttributeError):
            continue
    return summary
