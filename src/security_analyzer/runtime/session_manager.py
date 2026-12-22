
"""Persistent lifecycle management for isolated runtime sessions."""
from __future__ import annotations

import re
import threading
import uuid
from datetime import UTC, datetime
from typing import Any

from security_analyzer.runtime.session_store import SessionStore

_ID = re.compile(r"^[a-f0-9]{32}$")
_TERMINAL = {"succeeded", "failed", "timed_out", "cancelled", "interrupted"}


def _now() -> str:
    return datetime.now(UTC).isoformat()


class SessionManager:
    def __init__(self, workspace, backend, *, max_script_bytes: int = 64 * 1024) -> None:
        if not workspace.scan_id or workspace.scan_dir is None:
            raise ValueError("An initialized scan workspace is required")
        self.workspace = workspace
        if type(max_script_bytes) is not int or not 1 <= max_script_bytes <= 16 * 1024 * 1024:
            raise ValueError("max_script_bytes must be between 1 byte and 16 MiB")
        self.backend = backend
        self.max_script_bytes = max_script_bytes
        self.store = SessionStore(workspace)
        self._lock = threading.RLock()

    def create(self, *, script: str, network_mode: str, timeout_sec: int,
               memory_mb: int, cpu_count: float, pids_limit: int) -> dict[str, Any]:
        with self._lock:
            return self._create(
                script=script, network_mode=network_mode, timeout_sec=timeout_sec,
                memory_mb=memory_mb, cpu_count=cpu_count, pids_limit=pids_limit,
            )

    def _create(self, *, script: str, network_mode: str, timeout_sec: int,
                memory_mb: int, cpu_count: float, pids_limit: int) -> dict[str, Any]:
        if network_mode not in {"none", "scoped_proxy"}:
            raise ValueError("Unsupported sandbox network mode")
        if type(timeout_sec) is not int or not 1 <= timeout_sec <= 86400:
            raise ValueError("timeout_sec must be an integer between 1 and 86400")
        if type(memory_mb) is not int or not 64 <= memory_mb <= 32768:
            raise ValueError("memory_mb must be between 64 and 32768")
        if isinstance(cpu_count, bool) or not isinstance(cpu_count, (int, float)) or not 0.1 <= cpu_count <= 16:
            raise ValueError("cpu_count must be between 0.1 and 16")
        if type(pids_limit) is not int or not 16 <= pids_limit <= 4096:
            raise ValueError("pids_limit must be between 16 and 4096")
        if not isinstance(script, str) or not script.strip():
            raise ValueError("Sandbox script must be non-empty")
        if len(script.encode("utf-8")) > self.max_script_bytes:
            raise ValueError(
                f"Sandbox script exceeds configured max_script_bytes ({self.max_script_bytes})"
            )
        session_id = uuid.uuid4().hex
        rel_dir = f"runtime/sessions/{session_id}"
        input_dir = self.workspace.resolve_path(f"{rel_dir}/input")
        input_dir.mkdir(parents=True, exist_ok=False)
        script_path = self.workspace.write_text_atomic(
            f"{rel_dir}/input/entrypoint.py", script
        )
        if script_path.is_symlink() or not script_path.is_file():
            raise ValueError("Sandbox input path is not a regular file")
        script_path.chmod(0o444)
        record = {
            "schema_version": 1,
            "session_id": session_id,
            "scan_id": self.workspace.scan_id,
            "status": "created",
            "network_mode": network_mode,
            "created_at": _now(),
            "started_at": None,
            "finished_at": None,
            "container_id": None,
            "exit_code": None,
            "script_sha256": self.workspace.file_sha256(
                f"{rel_dir}/input/entrypoint.py"
            ),
            "script_path": f"{rel_dir}/input/entrypoint.py",
            "timeout_sec": timeout_sec,
            "memory_mb": memory_mb,
            "cpu_count": cpu_count,
            "pids_limit": pids_limit,
            "error_code": None,
        }
        self.store.put(record)
        try:
            container_id = self.backend.create(
                session_id=session_id, script_path=str(script_path),
                network_mode=network_mode, timeout_sec=timeout_sec,
                memory_mb=memory_mb, cpu_count=cpu_count, pids_limit=pids_limit,
            )
            record.update({"container_id": container_id, "status": "prepared"})
            self.store.put(record)
            return record
        except Exception:
            record.update({"status": "failed", "finished_at": _now(),
                           "error_code": "container_create_failed"})
            self.store.put(record)
            if script_path.is_file() and not script_path.is_symlink():
                script_path.unlink()
            cleanup = getattr(self.backend, "cleanup_session", None)
            if callable(cleanup):
                cleanup(session_id)
            raise

    def mark_started(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            record = self.get(session_id)
            if record.get("status") not in {"prepared", "created"}:
                raise ValueError("Only prepared sessions can be started")
            return self.store.update(session_id, status="running", started_at=_now())

    def finish(self, session_id: str, *, status: str, exit_code: int | None,
               error_code: str | None = None) -> dict[str, Any]:
        if status not in _TERMINAL:
            raise ValueError("Invalid terminal session status")
        with self._lock:
            record = self.get(session_id)
            if record.get("status") in _TERMINAL:
                if record.get("status") == status:
                    return record
                raise ValueError("A terminal runtime session cannot change terminal state")
            return self.store.update(
                session_id, status=status, exit_code=exit_code,
                error_code=error_code, finished_at=_now(),
            )

    def get(self, session_id: str) -> dict[str, Any]:
        if not _ID.fullmatch(session_id):
            raise ValueError("Invalid session identifier")
        with self._lock:
            record = self.store.get(session_id)
            if record is None or record.get("scan_id") != self.workspace.scan_id:
                raise KeyError(session_id)
            return record

    def interrupted_candidates(self) -> list[dict[str, Any]]:
        """Non-terminal sessions that recover() must reconcile after a crash."""
        return self.store.active()

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return self.store.list()

    def recover(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._recover()

    def _recover(self) -> list[dict[str, Any]]:
        """Reconcile sessions independently; one Docker failure cannot block all recovery.

        Running containers are observed, never restarted. If inspection or cleanup
        fails, the record is retained with a bounded diagnostic for a later retry.
        """
        recovered: list[dict[str, Any]] = []
        for record in self.store.list():
            if record.get("scan_id") != self.workspace.scan_id:
                continue
            session_id = record.get("session_id")
            if not isinstance(session_id, str) or not _ID.fullmatch(session_id):
                continue
            try:
                container_id = record.get("container_id")
                if record.get("status") in _TERMINAL:
                    if container_id:
                        self.cleanup(session_id)
                        record = self.get(session_id)
                    recovered.append(record)
                    continue

                if not container_id:
                    self.finish(
                        session_id, status="interrupted", exit_code=None,
                        error_code="container_id_missing_after_restart",
                    )
                    self.cleanup(session_id)
                    recovered.append(self.get(session_id))
                    continue

                state = self.backend.inspect(container_id)
                if state is None:
                    self.finish(
                        session_id, status="interrupted", exit_code=None,
                        error_code="container_missing_after_restart",
                    )
                    self.cleanup(session_id)
                    recovered.append(self.get(session_id))
                    continue

                if state.get("running") is True:
                    recovered.append(self.store.update(
                        session_id, status="running",
                        recovery_state="container_still_running",
                        recovery_error_code=None,
                    ))
                    continue

                if state.get("status") not in {"exited", "dead"}:
                    self.finish(
                        session_id, status="interrupted", exit_code=None,
                        error_code="container_never_started_or_was_stopped",
                    )
                    self.cleanup(session_id)
                    recovered.append(self.get(session_id))
                    continue

                exit_code = state.get("exit_code")
                logs = self.backend.logs(container_id, 128 * 1024)
                self.workspace.write_text_atomic(
                    f"runtime/sessions/{session_id}/stdout.txt", logs
                )
                self.finish(
                    session_id,
                    status="succeeded" if exit_code == 0 else "failed",
                    exit_code=exit_code,
                    error_code=None if exit_code == 0 else "recovered_container_exit",
                )
                self.cleanup(session_id)
                recovered.append(self.get(session_id))
            except Exception as exc:  # noqa: BLE001
                # Do not mutate the terminal state or discard container metadata.
                # That metadata is required for an operator or later retry.
                try:
                    updated = self.store.update(
                        session_id,
                        recovery_state="recovery_error",
                        recovery_error_code=type(exc).__name__,
                    )
                    recovered.append(updated)
                except Exception:  # noqa: BLE001
                    recovered.append(record)
        return recovered

    def cleanup(self, session_id: str) -> None:
        with self._lock:
            self._cleanup(session_id)

    def _cleanup(self, session_id: str) -> None:
        record = self.get(session_id)
        if record.get("status") not in _TERMINAL:
            raise ValueError("Cannot clean up an active runtime session")
        container_id = record.get("container_id")
        if container_id:
            self.backend.remove(container_id)
        cleanup = getattr(self.backend, "cleanup_session", None)
        if callable(cleanup):
            cleanup(session_id)
        script_rel = record.get("script_path")
        if isinstance(script_rel, str):
            path = self.workspace.resolve_path(script_rel)
            if path.is_file() and not path.is_symlink():
                path.unlink()
        self.store.update(session_id, container_id=None, cleaned_at=_now())
