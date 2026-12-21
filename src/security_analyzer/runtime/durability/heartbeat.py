"""Stage heartbeat / progress tracking (Step 5)."""
from __future__ import annotations

import threading
import time
from typing import Any


class Heartbeat:
    def __init__(self, stale_after_sec: float = 300.0, clock=time.monotonic) -> None:
        self.stale_after_sec = stale_after_sec
        self._clock = clock
        self._lock = threading.Lock()
        self._stages: dict[str, dict[str, Any]] = {}

    def beat(self, stage_id: str, operation: str = "", *, success: bool = True) -> None:
        with self._lock:
            row = self._stages.setdefault(stage_id, {"beats": 0, "last_successful_operation": ""})
            row["beats"] += 1
            row["last_beat"] = self._clock()
            if success and operation:
                row["last_successful_operation"] = operation

    def is_stale(self, stage_id: str, stale_after: float | None = None) -> bool:
        limit = self.stale_after_sec if stale_after is None else stale_after
        with self._lock:
            row = self._stages.get(stage_id)
            return bool(row) and self._clock() - row["last_beat"] > limit

    def stale_ids(self, prefix: str = "", stale_after: float | None = None) -> list[str]:
        with self._lock:
            ids = [k for k in self._stages if k.startswith(prefix)]
        return sorted(k for k in ids if self.is_stale(k, stale_after))

    def forget(self, stage_id: str) -> None:
        with self._lock:
            self._stages.pop(stage_id, None)

    def snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {stage: {"beats": r["beats"],
                            "last_successful_operation": r["last_successful_operation"]}
                    for stage, r in self._stages.items()}
