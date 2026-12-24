"""Select the RIFTAVYR progress display: streaming plain view (default), the
optional Textual dashboard, or silent mode."""
from __future__ import annotations

import os
import sys
from typing import Any, Callable

from security_analyzer.ui.events import fmt_duration, style_text, supports_color, supports_unicode

Start = Callable[[Callable[[Any], None] | None], tuple[int, dict[str, Any]]]
VALID_MODES = {"auto", "tui", "plain", "off"}


def _textual_available() -> bool:
    try:
        import textual  # noqa: F401
    except ImportError:
        return False
    return True


def resolve_ui_mode(requested: str | None) -> str:
    mode = (requested or os.environ.get("RIFTAVYR_UI") or "auto").strip().lower()
    if mode not in VALID_MODES:
        mode = "auto"
    if mode == "off":
        return "off"
    if mode == "tui" and sys.stdout.isatty() and _textual_available():
        return "tui"
    # auto, plain, or a tui request that cannot be honoured: the streaming view.
    return "plain"


def run_scan_with_ui(*, mode: str, target: str, start: Start) -> tuple[int, dict[str, Any]]:
    if mode == "off":
        return start(None)

    # The streaming progress view is what shows live per-stage status. The
    # Textual dashboard (mode == "tui") is an inspection view over a finished or
    # running agent service and is launched explicitly via run_agent_dashboard,
    # so the scan itself always streams plain progress.
    from security_analyzer.ui.plain import PlainProgress

    progress = PlainProgress(target=target)
    monitor = _start_monitor()

    def ready(orchestrator: Any) -> None:
        orchestrator.add_listener(progress.on_event)
        if monitor is not None:
            try:  # noqa: SIM105
                monitor.attach(orchestrator)  # read-only: the monitor only reads recorded state
            except Exception:  # noqa: BLE001, S110
                pass

    try:
        code, state = start(ready)
        if monitor is not None:
            monitor.finish(code)
        return code, state
    finally:
        progress.close()
        # If startup failed before pipeline_start (preflight or scope error), still show the banner.
        progress.print_banner(target=target)
        if monitor is not None:
            monitor.stop()


def _start_monitor() -> Any:
    """Start the embedded read-only dashboard on loopback. Any failure leaves the scan untouched."""
    try:
        from frontend.monitor import start_monitor
    except ImportError:
        return None
    try:
        return start_monitor()
    except Exception:  # noqa: BLE001
        return None


def print_tui_summary(state: dict[str, Any], code: int, output_root: str | None) -> None:
    color_ok = supports_color(sys.stdout)
    unicode_ok = supports_unicode(sys.stdout)
    status = "completed" if code == 0 else f"finished with exit code {code}"
    elapsed = state.get("elapsed_seconds")
    line = f"Scan {status}"
    if isinstance(elapsed, (int, float)) and not isinstance(elapsed, bool):
        line += f" in {fmt_duration(float(elapsed))}"
    if output_root:
        line += f" — results: {output_root}"
    mark = ("✓ " if code == 0 else "✗ ") if unicode_ok else ""
    print(style_text(mark + line, "32" if code == 0 else "31", color_ok=color_ok))
