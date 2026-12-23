"""Non-clickable Nuclei/httpx-style terminal progress view for RIFTAVYR."""
from __future__ import annotations

import contextlib
import importlib.metadata
import json
import os
import re
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from security_analyzer.core.stage_registry import DEFAULT_STAGE_DEFINITIONS
from security_analyzer.ui.ai_live import AI_STAGE_IDS, AiLive
from security_analyzer.ui.events import (
    STARTUP_INFO,
    TERMINAL_STATUSES,
    describe_artifacts,
    display_scan_dir,
    fmt_duration,
    format_output_location,
    render_banner,
    status_symbol,
    style_text,
    supports_color,
    supports_unicode,
)
from security_analyzer.ui.sanitize import sanitize_display_text
from security_analyzer.utils.redaction import scrub_text


def _package_version() -> str:
    try:
        return importlib.metadata.version("riftavyr-scanner")
    except importlib.metadata.PackageNotFoundError:
        from security_analyzer import __version__
        return __version__


class PlainProgress:
    """Streams the startup banner and per-step status, reason, and output path without mouse/click UI."""

    def __init__(self, stream: TextIO | None = None, *, target: str = "") -> None:
        self._stream = stream or sys.stderr
        self._target = target
        self._unicode = supports_unicode(self._stream)
        self._color = supports_color(self._stream)
        try:
            self._is_tty = bool(self._stream.isatty())
        except Exception:  # noqa: BLE001
            self._is_tty = False

        self._ai = AiLive(self._stream, unicode_ok=self._unicode, color_ok=self._color,
                          is_tty=self._is_tty)
        self._index: dict[str, int] = {}
        self._titles: dict[str, str] = {}
        self._artifacts_map: dict[str, list[str]] = {}
        self._inputs_map: dict[str, list[str]] = {}
        self._last_percent: dict[str, float] = {}
        self._total_stages = len(DEFAULT_STAGE_DEFINITIONS)
        self._scan_dir = ""
        self._event_stage = ContextVar("display_stage", default="")
        self._banner_printed = False
        self._has_inline_progress = False

    def close(self) -> None:
        """Stop the live AI dashboard and restore the terminal cursor."""
        self._ai.close()

    def _clear_inline_progress(self) -> None:
        if self._is_tty and self._has_inline_progress:
            try:
                self._stream.write("\r\033[2K")
                self._stream.flush()
            except (OSError, ValueError):
                pass
        self._has_inline_progress = False

    def _record(self, line: str) -> None:
        stage = self._event_stage.get()
        if not self._scan_dir or not line or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", stage):
            return
        try:
            base = Path(self._scan_dir).absolute()
            if base.resolve() != base or not base.is_dir():
                return
            folder = base / "logs"
            if folder.is_symlink():
                return
            folder.mkdir(mode=0o700, exist_ok=True)
            path = folder / "stage-display.jsonl"
            if path.is_symlink() or (path.exists() and not path.is_file()):
                return
            message = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", line)
            message = sanitize_display_text(message, limit=1600)
            message = re.sub(r"(?i)https?://\S+|(?<!\w)(?:[A-Za-z]:)?[/\\]\S+", "[location]", message)
            if re.search(r"(?i)cookie|authorization|passw|token|secret|api.?key|credential|session|\.env|private.key|\b(command|payload|headers?)\b", message):
                message = "[redacted]"
            row = {"stage_id": stage, "timestamp": datetime.now(UTC).isoformat(), "message": message}
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            with os.fdopen(os.open(path, flags, 0o600), "ab") as stream:
                info = os.fstat(stream.fileno())
                if info.st_nlink == 1 and info.st_mode & 0o170000 == 0o100000:
                    stream.write((json.dumps(row) + "\n").encode())
        except (OSError, ValueError, RuntimeError):
            return

    def _write(self, line: str = "") -> None:
        self._record(line)
        with self._ai._lock:
            if self._ai.defer(line):
                return
            self._clear_inline_progress()
            with contextlib.suppress(OSError, ValueError):
                print(line, file=self._stream, flush=True)

    def _write_inline(self, line: str) -> None:
        with self._ai._lock:
            if self._ai.live:
                self._record(line)
                return
            if not self._is_tty:
                self._write(line)
                return
            self._record(line)
            try:
                self._stream.write(f"\r\033[2K{line}")
                self._stream.flush()
                self._has_inline_progress = True
            except (OSError, ValueError):
                pass

    def print_banner(
        self,
        *,
        target: str = "",
        scan_id: str = "",
        output_dir: str = "",
        total_stages: int | None = None,
    ) -> None:
        if self._banner_printed:
            return
        self._banner_printed = True
        banner = render_banner(
            version=_package_version(),
            target=target or self._target,
            scan_id=scan_id,
            output_dir=output_dir,
            total_stages=total_stages if total_stages is not None else self._total_stages,
            unicode_ok=self._unicode,
            color_ok=self._color,
            info=list(STARTUP_INFO),
        )
        STARTUP_INFO.clear()
        self._write(banner)
        self._write("")

    def _branch(self, last: bool = False) -> str:
        if self._unicode:
            return "└─" if last else "├─"
        return "`-" if last else "|-"

    def _format_step_header(self, number: int, total: int, title: str) -> str:
        step_tag = style_text(f"[Step {number}/{total}]", "1;36", color_ok=self._color)
        title_text = style_text(title, "1", color_ok=self._color)
        return f"{step_tag} {title_text}"

    def _print_terminal_stage(
        self,
        *,
        stage_id: str,
        number: int,
        title: str,
        status: str,
        duration_sec: float | int | None,
        summary: str,
        error: str,
        artifact_paths: list[str],
        reused: bool = False,
        input_paths: list[str] | None = None,
    ) -> None:
        sym = status_symbol(status, unicode_ok=self._unicode)
        dur = fmt_duration(duration_sec)
        clean_summary = scrub_text(str(summary or "")).strip()
        clean_error = scrub_text(str(error or "")).strip()

        if status == "SUCCESS":
            pct_label = "100% (SUCCESS - reused)" if reused else f"100% (SUCCESS) · {dur}"
            status_line = style_text(f"{sym} {pct_label}", "32", color_ok=self._color)
        elif status == "PARTIAL":
            pct = self._last_percent.get(stage_id)
            pct_part = f"PARTIAL ({pct}%)" if pct and 0 < pct < 100 else "PARTIAL"
            status_line = style_text(f"{sym} {pct_part} · {dur}", "33", color_ok=self._color)
        elif status == "SKIPPED":
            status_line = style_text(f"{sym} SKIPPED", "33", color_ok=self._color)
        else:
            status_line = style_text(f"{sym} FAILED · {dur}", "1;31", color_ok=self._color)

        reason_text = ""
        if status == "FAILED":
            reason_text = clean_error or clean_summary or "Stage execution failed"
        elif status in {"SKIPPED", "PARTIAL"}:
            reason_text = clean_summary or clean_error

        existing_outputs: list[str] = []
        if self._scan_dir and artifact_paths:
            infos = describe_artifacts(Path(self._scan_dir), artifact_paths)
            for info in infos:
                if info.get("exists") or status == "SUCCESS":
                    existing_outputs.append(format_output_location(self._scan_dir, info))

        if existing_outputs:
            output_lines = existing_outputs
        elif status == "SKIPPED":
            output_lines = ["none (stage skipped)"]
        elif status == "FAILED":
            output_lines = ["none (no output file generated)"]
        else:
            output_lines = ["none"]

        input_lines: list[str] = []
        if self._scan_dir and input_paths:
            for info in describe_artifacts(Path(self._scan_dir), list(input_paths)):
                if info.get("exists"):
                    input_lines.append(format_output_location(self._scan_dir, info))
        if not input_lines:
            input_lines = ["no input taken"]

        has_reason = bool(reason_text)
        self._write(f"  {self._branch(False)} Status   : {status_line}")
        if has_reason:
            reason_label = "Reason" if status == "FAILED" else "Note"
            styled_reason = (
                style_text(reason_text[:220], "31", color_ok=self._color)
                if status == "FAILED"
                else reason_text[:220]
            )
            self._write(f"  {self._branch(False)} {reason_label:<8} : {styled_reason}")

        self._write(f"  {self._branch(False)} Input    : {input_lines[0]}")
        for extra_in in input_lines[1:]:
            self._write(f"               {extra_in}")
        first_out = output_lines[0]
        self._write(f"  {self._branch(True)} Output   : {first_out}")
        for extra_out in output_lines[1:]:
            self._write(f"               {extra_out}")
        self._write("")

    def on_event(self, event: dict[str, Any]) -> None:
        token = self._event_stage.set(str(event.get("stage_id") or ""))
        try:
            self._render_event(event)
        finally:
            self._event_stage.reset(token)

    def _render_event(self, event: dict[str, Any]) -> None:
        etype = event.get("type")
        if event.get("scan_dir"):
            self._scan_dir = str(event["scan_dir"])

        if etype == "pipeline_start":
            stages = list(event.get("stages") or [])
            if stages:
                self._total_stages = len(stages)
            scan_id = Path(self._scan_dir).name if self._scan_dir else str(event.get("scan_id", ""))
            self.print_banner(
                target=str(event.get("target") or self._target),
                scan_id=scan_id,
                output_dir=display_scan_dir(self._scan_dir),
                total_stages=self._total_stages,
            )
            self._ai.on_pipeline_start(event)
            for number, stage in enumerate(stages, start=1):
                sid = stage["stage_id"]
                self._index[sid] = number
                self._titles[sid] = stage.get("title", sid)
                self._artifacts_map[sid] = list(stage.get("artifacts") or [])
                self._inputs_map[sid] = list(stage.get("inputs") or [])
            return

        if etype == "agent_activity":
            agent = sanitize_display_text(str(event.get("agent_id") or "agent"), limit=80)
            tool = sanitize_display_text(str(event.get("tool") or "investigation"), limit=100)
            status = sanitize_display_text(str(event.get("status") or "running"), limit=40)
            self._write(f"    agent {agent}: {tool} ({status})")
            if status.lower() == "waiting_approval" and event.get("approval_id"):
                approval_id = sanitize_display_text(str(event["approval_id"]), limit=128)
                self._write(f"    approval needed: {approval_id} — review in the authenticated ApprovalView")
            return

        if etype == "finding_candidate":
            title = sanitize_display_text(str(event.get("title") or "Untitled candidate"), limit=80)
            self._write(f"    candidate: {title}")
            return

        if etype == "stage_progress":
            sid = str(event.get("stage_id", ""))
            percent = max(0.0, min(100.0, float(event.get("progress_percent", 0) or 0)))
            self._last_percent[sid] = percent
            detail = scrub_text(str(event.get("message", ""))).strip()[:120]
            if sid in AI_STAGE_IDS:
                self._record(f"{percent:.1f}% {detail}")
                self._ai.on_progress(sid, percent, detail)
                self._ai.note_text()
                return
            spin = status_symbol("RUNNING", frame=int(percent), unicode_ok=self._unicode)
            prog = style_text(f"{spin} {percent:5.1f}%", "36", color_ok=self._color)
            suffix = f"  {detail}" if detail else ""
            self._write_inline(f"  {self._branch(True)} Progress : {prog}{suffix}")
            return

        if etype != "stage":
            return

        stage_id = str(event["stage_id"])
        number = self._index.setdefault(stage_id, len(self._index) + 1)
        total = max(self._total_stages, number)
        title = event.get("title") or self._titles.setdefault(stage_id, stage_id)
        status = str(event.get("status", "")).upper()

        if stage_id in AI_STAGE_IDS:
            self._record(f"{title} {status}")
            self._ai.on_stage(stage_id, status, scrub_text(str(event.get("summary") or "")))
            self._ai.note_text()
            if status == "RUNNING":
                self._last_percent[stage_id] = 0
                return
            if status in TERMINAL_STATUSES:
                self._write(self._format_step_header(number, total, title))
                event = {**event, "reused": False}

        if status == "RUNNING":
            self._last_percent[stage_id] = 0
            self._write(self._format_step_header(number, total, title))
            spin = status_symbol("RUNNING", frame=0, unicode_ok=self._unicode)
            prog = style_text(f"{spin}   0%  Running...", "36", color_ok=self._color)
            self._write_inline(f"  {self._branch(True)} Progress : {prog}")
        elif status in TERMINAL_STATUSES:
            if number not in self._index.values():
                self._write(self._format_step_header(number, total, title))
            artifacts = list(event.get("artifacts") or self._artifacts_map.get(stage_id) or [])
            reused = bool(event.get("reused"))
            if reused:
                self._write(self._format_step_header(number, total, title))
            self._print_terminal_stage(
                stage_id=stage_id,
                number=number,
                title=title,
                status=status,
                duration_sec=event.get("duration_sec"),
                summary=str(event.get("summary") or ""),
                error=str(event.get("error") or ""),
                artifact_paths=artifacts,
                reused=reused and status == "SUCCESS",
                input_paths=self._inputs_map.get(stage_id, []),
            )
            if stage_id in {"threat_model_planning", "ai_agent_investigation"}:
                self._print_ai_usage()

    def _print_ai_usage(self) -> None:
        if not self._scan_dir:
            return
        try:
            from security_analyzer.core.workspace import WorkspaceManager
            from security_analyzer.reporting.usage_tracker import UsageTracker
            scan_dir = Path(self._scan_dir).resolve()
            project_root = scan_dir.parent.parent
            output_root = str(scan_dir.parent.relative_to(project_root))
            workspace = WorkspaceManager(project_root=project_root, output_root_name=output_root)
            workspace.load_scan(scan_dir.name)
            usage = UsageTracker().summarize(workspace)
            if not usage.get("calls"):
                return
            if usage.get("unknown_cost_calls"):
                label = "cost unknown"
            else:
                label = f"${float(usage.get('known_cost_usd', 0.0)):.6f}"
            self._write(f"    AI cost: {label} ({usage['calls']} call(s))")
        except Exception:  # noqa: BLE001
            # Cost telemetry is optional and must not disrupt progress output.
            return
