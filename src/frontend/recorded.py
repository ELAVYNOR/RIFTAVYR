"""Read-only inspection of an already finished run, served by the same loopback monitor.

Nothing is executed or re-run. The run directory must already contain its recorded state file.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import config
from .monitor import MAX_STATE_BYTES, MonitorService

STATE_FILE = "scan_state.json"


class _Record:
    """Plain attribute holder (keeps this module on the standard library only)."""

    def __init__(self, **fields: Any) -> None:
        self.__dict__.update(fields)


class RecordedRunError(Exception):
    pass


class RecordedRun:
    """Orchestrator-shaped, read-only view over a recorded run directory."""

    def __init__(self, scan_dir: Path) -> None:
        path = Path(scan_dir)
        if path.is_symlink() or not path.is_dir():
            raise RecordedRunError("The run directory does not exist or is not a plain directory.")
        state_file = path / STATE_FILE
        if state_file.is_symlink() or not state_file.is_file():
            raise RecordedRunError(f"No recorded state file ({STATE_FILE}) was found in the run directory.")
        if state_file.stat().st_size > MAX_STATE_BYTES:
            raise RecordedRunError("The recorded state file is larger than allowed.")
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RecordedRunError("The recorded state file could not be read.") from exc
        if not isinstance(state, dict):
            raise RecordedRunError("The recorded state file is not a valid record.")
        resolved = path.resolve()
        self.state = state
        self.workspace = _Record(scan_dir=resolved, scan_id=str(state.get("scan_id") or resolved.name), state_file=state_file)
        stages = state.get("stages") if isinstance(state.get("stages"), dict) else {}
        self.ordered_ids = [str(k) for k in stages]
        self.definitions = {sid: _Record(title=sid, phase="", dependencies=()) for sid in self.ordered_ids}


def serve_recorded(scan_dir: Path, host: str = config.DEFAULT_HOST, port: int = config.DEFAULT_PORT) -> MonitorService:
    scan_dir = Path(scan_dir)
    if scan_dir.name == "output" and scan_dir.is_dir() and not scan_dir.is_symlink() and not (scan_dir / STATE_FILE).exists():
        from .stage_results import _object, _read
        choices = []
        for folder in scan_dir.iterdir():
            record = folder / STATE_FILE
            state = _object(_read(record))
            if state.get("scan_id") == folder.name and isinstance(state.get("stages"), dict):
                choices.append((record.stat().st_mtime_ns, folder))
        if not choices:
            raise RecordedRunError("No saved runs found in output.")
        scan_dir = max(choices)[1]
    run = RecordedRun(scan_dir)
    service = MonitorService()
    service.attach(run, recorded=True)
    service.finish(None)
    service.start(host, port)
    return service


def main(argv: Sequence[str] | None = None) -> int:
    import argparse
    import time

    parser = argparse.ArgumentParser(description="Inspect a finished RIFTAVYR run (read-only, recorded data, not live).")
    parser.add_argument("run_dir", help="directory of a finished run that contains its recorded state")
    parser.add_argument("--host", default=config.DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=config.DEFAULT_PORT)
    args = parser.parse_args(argv)
    try:
        config.validate_bind_host(args.host)
        service = serve_recorded(Path(args.run_dir), args.host, args.port)
    except (RecordedRunError, ValueError, OSError) as exc:
        print(f"Cannot inspect run: {exc}", file=sys.stderr)
        return 2
    print(f"RIFTAVYR recorded-run inspection (read-only, not live) at {service.url}  -  Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping inspection.")
    finally:
        service.stop(drain_seconds=0)
    return 0
