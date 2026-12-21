"""Embedded, read-only monitoring service owned by the CLI process.

It never starts, controls or schedules anything. It reads the scan state the orchestrator
already persists, projects it to display-safe summaries and serves them on loopback only.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from . import config
from .contracts import ID_PATTERN
from .fileservice import FileError
from .projection import build_snapshot, now_iso, safe_id
from .server import PreviewServer

PORT_ATTEMPTS = 20
CACHE_SECONDS = 0.4
MAX_REPORT_BYTES = 2 * 1024 * 1024
MAX_STATE_BYTES = 8 * 1024 * 1024
REPORT_TYPES = {".json": ("json", "application/json"), ".md": ("md", "text/markdown"), ".txt": ("txt", "text/plain")}
DISABLE_VALUES = {"off", "0", "false", "no"}


def monitor_enabled(environ: dict | None = None) -> bool:
    return str((environ if environ is not None else os.environ).get("RIFTAVYR_MONITOR", "on")).strip().lower() not in DISABLE_VALUES


def _sanitize(text: str, limit: int) -> str:
    from security_analyzer.ui.sanitize import sanitize_display_text
    return sanitize_display_text(text, limit=limit)


class ReportStore:
    """Eligible reports of one scan: plain files directly inside <scan>/reports, addressed by stable IDs."""

    def __init__(self, scan_dir: Path) -> None:
        self.root = Path(scan_dir) / "reports"

    @staticmethod
    def report_id(name: str) -> str:
        return "r-" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]

    def _entries(self) -> dict[str, Path]:
        try:
            if self.root.is_symlink() or not self.root.is_dir():
                return {}
            resolved_root = self.root.resolve()
            found: dict[str, Path] = {}
            for path in sorted(self.root.iterdir(), key=lambda p: p.name)[:500]:
                if path.name.startswith(".") or path.suffix.lower() not in REPORT_TYPES or path.is_symlink() or not path.is_file():
                    continue
                path.resolve().relative_to(resolved_root)
                found[self.report_id(path.name)] = path
            return found
        except (OSError, ValueError):
            return {}

    def listing(self) -> list[dict]:
        rows = []
        for rid, path in self._entries().items():
            try:
                stat = path.stat()
            except OSError:
                continue
            kind, _mime = REPORT_TYPES[path.suffix.lower()]
            rows.append({
                "id": rid, "name": path.name, "type": kind, "component": "security-analyzer", "dir": "reports",
                "status": "too_large" if stat.st_size > MAX_REPORT_BYTES else "available", "size_bytes": stat.st_size,
                "modified": datetime.fromtimestamp(stat.st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            })
        return rows

    def read(self, file_id: str) -> tuple[dict, str, str]:
        """Returns (meta, mime, sanitized text). Raises FileError with an honest status."""
        if not ID_PATTERN.match(file_id or ""):
            raise FileError(400, "invalid_id")
        path = self._entries().get(file_id)
        if path is None:
            raise FileError(404, "unknown_file")
        meta = next((m for m in self.listing() if m["id"] == file_id), None)
        if meta is None:
            raise FileError(404, "missing")
        if meta["status"] == "too_large":
            raise FileError(413, "too_large")
        try:
            if path.is_symlink():
                raise FileError(404, "missing")
            with path.open("rb") as handle:
                data = handle.read(MAX_REPORT_BYTES + 1)
        except OSError:
            raise FileError(404, "missing") from None
        if len(data) > MAX_REPORT_BYTES:
            raise FileError(413, "too_large")
        text = _sanitize(data.decode("utf-8", errors="replace"), MAX_REPORT_BYTES)
        return meta, REPORT_TYPES[path.suffix.lower()][1], text

    def load_json(self, name: str) -> dict | None:
        path = self._entries().get(self.report_id(name))
        try:
            if path is None or path.stat().st_size > MAX_REPORT_BYTES:
                return None
            value = json.loads(path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else None
        except (OSError, ValueError):
            return None


class OrchestratorSource:
    """Read-only view over an orchestrator object: its workspace paths, stage definitions and persisted state."""

    def __init__(self, orchestrator: Any) -> None:
        self.orchestrator = orchestrator
        self.workspace = orchestrator.workspace
        self.scan_dir = Path(self.workspace.scan_dir)
        self.scan_id = str(getattr(self.workspace, "scan_id", "") or self.scan_dir.name)

    def definitions(self) -> list[dict]:
        defs = getattr(self.orchestrator, "definitions", {}) or {}
        order = list(getattr(self.orchestrator, "ordered_ids", None) or defs)
        return [{"id": sid, "title": getattr(defs.get(sid), "title", sid), "phase": getattr(defs.get(sid), "phase", ""),
                 "dependencies": tuple(getattr(defs.get(sid), "dependencies", ()) or ())} for sid in order]

    def state(self) -> dict:
        value = self._recorded_state()
        try:
            from .summaries import collect
            found = collect(self.scan_dir, self.scan_id, value.get("component_summaries"))
            if found:
                value = {**value, "component_summaries": found}
        except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError) as exc:
            sys.stderr.write(f"[monitor] component summary unavailable: {type(exc).__name__}\n")
        return value

    def _recorded_state(self) -> dict:
        path = getattr(self.workspace, "state_file", None)
        path = path() if callable(path) else path
        try:
            if path is not None and not Path(path).is_symlink() and Path(path).stat().st_size <= MAX_STATE_BYTES:
                value = json.loads(Path(path).read_text(encoding="utf-8"))
                if isinstance(value, dict) and value.get("scan_id") in (None, self.scan_id):
                    return value
        except (OSError, ValueError):
            pass
        for _ in range(3):  # the in-memory state may change while it is copied
            try:
                return json.loads(json.dumps(self.orchestrator.state, default=str))
            except (RuntimeError, TypeError, ValueError):
                continue
        return {}

    def past_runs(self) -> list[dict]:
        try:
            from security_analyzer.reporting.run_history import RunHistory
            return RunHistory(self.scan_dir.parent).list_runs(limit=50)
        except (OSError, ValueError):
            return []


class MonitorService:
    """Provider consumed by the loopback server. Safe to call from request threads."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._lock = threading.RLock()
        self._clock = clock
        self._source: OrchestratorSource | None = None
        self._reports: ReportStore | None = None
        self._finished = False
        self._recorded = False
        self._code: int | None = None
        self._seq = 0
        self._digest = ""
        self._generated = ""
        self._cached: tuple[float, dict] | None = None
        self._clients_seen = False
        self._final_delivered = threading.Event()
        self.server: PreviewServer | None = None
        self._thread: threading.Thread | None = None

    # -- lifecycle -------------------------------------------------------------
    def attach(self, orchestrator: Any, *, recorded: bool = False) -> None:
        """Called once the CLI has built its orchestrator. Only reads from it afterwards.

        recorded=True serves an already finished run for inspection; it is labelled as not live.
        """
        source = OrchestratorSource(orchestrator)
        with self._lock:
            self._source, self._reports = source, ReportStore(source.scan_dir)
            self._finished, self._code, self._cached = False, None, None
            self._recorded = bool(recorded)
            self._final_delivered.clear()

    def finish(self, code: int | None = None) -> None:
        with self._lock:
            self._finished, self._code, self._cached = True, code, None

    def start(self, host: str = config.DEFAULT_HOST, port: int = config.DEFAULT_PORT) -> str:
        last: Exception | None = None
        for candidate in [port + i for i in range(PORT_ATTEMPTS)] + [0]:
            try:
                self.server = PreviewServer(host, candidate, quiet=True, provider=self)
                break
            except OSError as exc:
                last = exc
        if self.server is None:
            raise OSError(f"no free loopback port ({last})")
        self._thread = threading.Thread(target=self.server.serve_forever, name="riftavyr-monitor", daemon=True)
        self._thread.start()
        return self.server.url

    def stop(self, drain_seconds: float = 5.0) -> None:
        """Stops serving. If a browser was connected, waits briefly so it can receive the final state."""
        if self._finished and self._clients_seen and drain_seconds > 0:
            self._final_delivered.wait(drain_seconds)
        server, thread, self.server, self._thread = self.server, self._thread, None, None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=2)

    @property
    def url(self) -> str | None:
        return self.server.url if self.server else None

    # -- provider interface ------------------------------------------------------
    def _refresh(self) -> dict:
        with self._lock:
            if self._source is None or self._reports is None:
                raise FileError(503, "waiting_for_run")
            now = self._clock()
            if self._cached and now - self._cached[0] < CACHE_SECONDS:
                return self._cached[1]
            source, reports = self._source, self._reports
            generated = now_iso()
            if generated <= self._generated:  # keep timestamps strictly increasing for the display reducer
                generated = (datetime.fromisoformat(self._generated.replace("Z", "+00:00")).timestamp() + 0.001)
                generated = datetime.fromtimestamp(generated, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            snapshot = build_snapshot({
                "state": source.state(), "definitions": source.definitions(), "scan_id": source.scan_id, "attached": True,
                "finished": self._finished, "recorded": self._recorded, "report": reports.load_json("security_report.json"),
                "files": reports.listing(), "past_runs": source.past_runs(),
            }, generated=generated)
            digest = hashlib.sha256(json.dumps({**snapshot, "meta": {}}, sort_keys=True).encode()).hexdigest()
            if digest != self._digest:
                self._digest, self._seq, self._generated = digest, self._seq + 1, generated
            else:
                snapshot["meta"]["generated"] = self._generated
            snapshot["meta"]["seq"] = self._seq
            self._cached = (now, snapshot)
            return snapshot

    def stage_results(self, stage="", run="", offset=0):
        from .stage_results import catalog
        with self._lock:
            source = self._source
        if source is None:
            return {"runs": [], "stages": [], "detail": None}
        return catalog(source.scan_dir, stage, run, offset)

    def snapshot(self) -> dict:
        self._clients_seen = True
        return json.loads(json.dumps(self._refresh()))

    def events_after(self, after: int) -> dict:
        snap = self._refresh()
        seq = snap["meta"]["seq"]
        self._clients_seen = True
        if self._finished and seq <= after:
            self._final_delivered.set()
        if seq <= after:
            return {"seq": seq, "events": []}
        envelope = {"seq": seq, "type": "snapshot", "run": snap["run"]["id"], "at": snap["meta"]["generated"], "data": {"state": snap}}
        return {"seq": seq, "events": [json.loads(json.dumps(envelope))]}

    def file_preview(self, file_id: str) -> dict:
        self._refresh()
        meta, mime, text = self._reports.read(file_id)  # type: ignore[union-attr]
        limit = config.MAX_PREVIEW_BYTES
        data = text.encode("utf-8")
        return {"id": meta["id"], "name": meta["name"], "type": meta["type"], "mime": mime, "size_bytes": meta["size_bytes"], "demo": False,
                "note": "Bounded, redacted copy of a report.", "encoding": "text",
                "content": data[:limit].decode("utf-8", errors="ignore"), "truncated": len(data) > limit}

    def file_download(self, file_id: str) -> tuple[bytes, str, dict]:
        from .fileservice import safe_filename
        self._refresh()
        meta, mime, text = self._reports.read(file_id)  # type: ignore[union-attr]
        return text.encode("utf-8"), mime, {"Content-Disposition": f'attachment; filename="{safe_filename(meta["name"])}"'}

    def run_id(self) -> str | None:
        return safe_id(self._source.scan_id) if self._source else None


def start_monitor(*, stream=None, host: str = config.DEFAULT_HOST, port: int = config.DEFAULT_PORT) -> MonitorService | None:
    """Best effort: a monitor that cannot start never affects the scan or its exit status."""
    if not monitor_enabled():
        return None
    service = MonitorService()
    try:
        url = service.start(host, port)
    except Exception as exc:  # noqa: BLE001 - monitoring is optional
        (stream or sys.stderr).write(f"[monitor] unavailable: {exc}\n")
        return None
    (stream or sys.stderr).write(f"[monitor] read-only dashboard at {url}\n")
    return service
