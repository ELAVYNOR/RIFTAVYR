from __future__ import annotations

import json
import shutil
from typing import Any, Sequence

from security_analyzer.core.resource_governor import ResourceLimitExceeded


class ReadOnlyCli:
    """Executes only fixed, read-only provider CLI argument arrays."""

    def __init__(self, resource_governor, *, timeout_sec: float) -> None:
        self.governor = resource_governor
        self.timeout_sec = timeout_sec

    def available(self, binary: str) -> bool:
        return bool(shutil.which(binary))

    def text(self, argv: Sequence[str]) -> tuple[str | None, dict[str, Any]]:
        if not argv or not isinstance(argv[0], str) or not self.available(argv[0]):
            return None, {"status": "UNAVAILABLE", "error": "cli_not_installed"}
        try:
            result = self.governor.run_process(
                tuple(argv), timeout_sec=self.timeout_sec,
                inactivity_timeout_sec=self.timeout_sec,
            )
        except ResourceLimitExceeded:
            return None, {"status": "SKIPPED", "error": "resource_budget_exhausted"}
        except Exception as exc:  # noqa: BLE001
            return None, {"status": "FAILED", "error": type(exc).__name__}
        meta = {
            "status": "SUCCESS" if result.returncode == 0 and not result.timed_out else "FAILED",
            "returncode": result.returncode, "duration_sec": round(float(result.duration_sec), 3),
            "timed_out": bool(result.timed_out), "cancelled": bool(result.cancelled),
            "output_truncated": bool(result.output_truncated),
        }
        if result.timed_out:
            meta["error"] = "command_timeout"
            return None, meta
        if result.cancelled:
            meta["error"] = "scan_cancelled"
            return None, meta
        if result.returncode != 0:
            meta["error"] = "provider_cli_nonzero_exit"
            return None, meta
        if result.output_truncated:
            meta["error"] = "provider_output_truncated"
            return None, meta
        return result.stdout, meta

    def json(self, argv: Sequence[str]) -> tuple[Any | None, dict[str, Any]]:
        if not argv or not isinstance(argv[0], str) or not self.available(argv[0]):
            return None, {"status": "UNAVAILABLE", "error": "cli_not_installed"}
        try:
            result = self.governor.run_process(
                tuple(argv),
                timeout_sec=self.timeout_sec,
                inactivity_timeout_sec=self.timeout_sec,
            )
        except ResourceLimitExceeded:
            return None, {"status": "SKIPPED", "error": "resource_budget_exhausted"}
        except Exception as exc:  # noqa: BLE001
            return None, {"status": "FAILED", "error": type(exc).__name__}

        meta = {
            "status": "SUCCESS" if result.returncode == 0 and not result.timed_out else "FAILED",
            "returncode": result.returncode,
            "duration_sec": round(float(result.duration_sec), 3),
            "timed_out": bool(result.timed_out),
            "cancelled": bool(result.cancelled),
            "output_truncated": bool(result.output_truncated),
        }
        if result.timed_out:
            meta["error"] = "command_timeout"
            return None, meta
        if result.cancelled:
            meta["error"] = "scan_cancelled"
            return None, meta
        if result.returncode != 0:
            # Never persist raw stderr: provider CLIs may include credential-bearing URLs.
            meta["error"] = "provider_cli_nonzero_exit"
            return None, meta
        if result.output_truncated:
            meta["error"] = "provider_output_truncated"
            return None, meta
        try:
            return json.loads(result.stdout or "null"), meta
        except (json.JSONDecodeError, TypeError):
            meta["status"] = "FAILED"
            meta["error"] = "invalid_json_output"
            return None, meta
