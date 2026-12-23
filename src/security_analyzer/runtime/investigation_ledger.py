"""Persistent, cross-process-safe execution ledger for RIFTAVYR scanner tasks.

Every mutation is serialized with a Linux advisory file lock and an atomic workspace
write. A damaged ledger fails closed; a live process's RUNNING claim is never
mistaken for an interrupted task.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from security_analyzer.utils.native_lock import lock_fd, unlock_fd, windows_process_alive

LEDGER_PATH = "agent_runtime/investigation_ledger.json"
LOCK_PATH = "agent_runtime/investigation_ledger.lock"
RESULT_DIR = "agent_runtime/ledger_results"
PLANNED, RUNNING, SUCCEEDED, PARTIAL, FAILED = "planned", "running", "succeeded", "partial", "failed"
SKIPPED_ALREADY_RUN = "skipped-already-run"
SKIPPED_OUT_OF_SCOPE = "skipped-out-of-scope"
SKIPPED_UNSUPPORTED = "skipped-unsupported"
CANCELLED = "cancelled"
_PERMANENT = frozenset({"denied", "invalid"})
_UNRESOLVED = frozenset({RUNNING, PARTIAL, FAILED})
_IGNORED_OPTIONS = frozenset({"execution_timeout_sec"})
_SECRET_HINTS = ("token", "secret", "password", "api_key", "authorization", "cookie")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def canonical_target(target: str) -> str:
    value = str(target).strip()
    if "://" not in value:
        return value.lower().rstrip(".")
    p = urlsplit(value)
    host = (p.hostname or "").lower().rstrip(".")
    default = {"http": 80, "https": 443}.get(p.scheme.lower())
    netloc = f"[{host}]" if ":" in host else host
    if p.port and p.port != default:
        netloc += f":{p.port}"
    safe_query = []
    for key, item in parse_qsl(p.query, keep_blank_values=True):
        if any(hint in key.lower() for hint in _SECRET_HINTS):
            digest = hashlib.sha256(item.encode("utf-8", errors="replace")).hexdigest()
            item = f"sha256:{digest}"
        safe_query.append((key, item))
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", urlencode(safe_query), ""))


@dataclass(frozen=True, slots=True)
class Claim:
    key: str
    granted: bool
    reason: str
    record: dict[str, Any]


class InvestigationLedger:
    _instances: dict[tuple[str, str], InvestigationLedger] = {}
    _registry_lock = threading.Lock()
    # A PID alone cannot distinguish a live execution from an abandoned RUNNING
    # claim left behind by a cancelled coroutine in the still-live RIFTAVYR process.
    # Track claims actively owned by this interpreter; the on-disk PID/start-tick
    # fields continue to protect executions owned by other processes.
    _active_claims: set[tuple[str, str, str]] = set()
    _active_claims_lock = threading.RLock()

    def __init__(self, workspace: Any, *, max_attempts: int = 2) -> None:
        self.workspace = workspace
        self.max_attempts = max(1, int(max_attempts))
        self._lock = threading.RLock()
        self._records: list[dict[str, Any]] = []
        with self._file_lock():
            self._reload_locked()
            if self._reconcile_dead_runs_locked():
                self._save_locked()

    @classmethod
    def for_workspace(cls, workspace: Any) -> InvestigationLedger:
        key = (str(getattr(workspace, "scan_dir", id(workspace))),
               str(getattr(workspace, "scan_id", "")))
        with cls._registry_lock:
            if key not in cls._instances:
                cls._instances[key] = cls(workspace)
            return cls._instances[key]

    @classmethod
    def reset_registry(cls) -> None:
        with cls._registry_lock:
            cls._instances.clear()

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        resolver = getattr(self.workspace, "resolve_path", None)
        if not callable(resolver):
            raise RuntimeError("workspace must provide resolve_path for cross-process ledger locking")
        lock_path = Path(resolver(LOCK_PATH))
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        if lock_path.is_symlink():
            raise RuntimeError("investigation ledger lock path cannot be a symlink")
        with self._lock, lock_path.open("a+b") as handle:
            os.chmod(lock_path, 0o600)
            lock_fd(handle.fileno())
            try:
                yield
            finally:
                unlock_fd(handle.fileno())

    def _reload_locked(self) -> None:
        reader = getattr(self.workspace, "read_json", None)
        try:
            if callable(reader):
                payload = reader(LEDGER_PATH)
            else:
                payload = json.loads(Path(self.workspace.resolve_path(LEDGER_PATH)).read_text(encoding="utf-8"))
        except FileNotFoundError:
            self._records = []
            return
        except (OSError, ValueError, AttributeError) as exc:
            raise RuntimeError(f"investigation ledger is unreadable: {type(exc).__name__}") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("investigation ledger payload must be an object")
        version = payload.get("schema_version", 1)
        if version not in (1, 2, 3):
            raise RuntimeError(f"unsupported investigation ledger schema_version: {version!r}")
        rows = payload.get("records", [])
        if not isinstance(rows, list) or any(
            not isinstance(row, dict) or not isinstance(row.get("key"), str)
            for row in rows
        ):
            raise RuntimeError("investigation ledger records are malformed")
        self._records = [dict(row) for row in rows]

    def _save_locked(self) -> None:
        self.workspace.write_json_atomic(
            LEDGER_PATH, {"schema_version": 3, "records": self._records}
        )

    @staticmethod
    def _pid_start_ticks(pid: int) -> int | None:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            fields = raw[raw.rfind(")") + 1:].split()
            return int(fields[19])
        except (OSError, ValueError, IndexError):
            return None

    @classmethod
    def _pid_alive(cls, pid: Any, expected_start_ticks: Any = None) -> bool:
        if type(pid) is not int or pid <= 0:
            return False
        if os.name == "nt":
            return windows_process_alive(pid)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        if type(expected_start_ticks) is int:
            current_start_ticks = cls._pid_start_ticks(pid)
            if current_start_ticks is not None and current_start_ticks != expected_start_ticks:
                return False
        return True

    def _reconcile_dead_runs_locked(self) -> bool:
        changed = False
        for row in self._records:
            if row.get("status") != RUNNING:
                continue
            owner_pid = row.get("owner_pid")
            if self._pid_alive(owner_pid, row.get("owner_start_ticks")):
                continue
            row.update(
                status=FAILED, category="interrupted",
                error="execution owner is no longer alive",
                finished_at=_now(),
            )
            changed = True
        return changed

    @staticmethod
    def _options_digest(options: dict[str, Any]) -> str:
        safe: dict[str, Any] = {}
        for key, value in options.items():
            if key in _IGNORED_OPTIONS:
                continue
            if any(hint in key.lower() for hint in _SECRET_HINTS):
                encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
                safe[key] = {"sha256": hashlib.sha256(encoded.encode()).hexdigest()}
            else:
                safe[key] = value
        payload = json.dumps(safe, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(payload.encode()).hexdigest()

    def execution_key(self, *, stage: str, tool: str, target: str, strategy_id: str,
                      options: dict[str, Any], scope: str = "") -> str:
        parts = [str(getattr(self.workspace, "scan_id", "")), stage, tool,
                 canonical_target(target), strategy_id, self._options_digest(options), scope]
        return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()

    def _find(self, key: str) -> dict[str, Any] | None:
        return next((row for row in self._records if row.get("key") == key), None)

    def claim(self, *, stage: str, tool: str, target: str, strategy_id: str,
              options: dict[str, Any], scope: str = "", round_no: int = 1,
              invocation_id: str | None = None, executed_tool: str | None = None) -> Claim:
        if not all(isinstance(value, str) and value for value in (stage, tool, strategy_id)):
            raise ValueError("stage, tool and strategy_id must be non-empty strings")
        if not isinstance(options, dict):
            raise ValueError("ledger options must be an object")
        key = self.execution_key(stage=stage, tool=tool, target=target, strategy_id=strategy_id,
                                 options=options, scope=scope)
        with self._file_lock():
            self._reload_locked()
            if self._reconcile_dead_runs_locked():
                self._save_locked()
            row = self._find(key)
            active_key = (str(getattr(self.workspace, "scan_dir", "")),
                          str(getattr(self.workspace, "scan_id", "")), key)
            if row is not None:
                status = row.get("status")
                if status == SUCCEEDED:
                    return Claim(key, False, SKIPPED_ALREADY_RUN, dict(row))
                if status == RUNNING:
                    with self._active_claims_lock:
                        active_here = active_key in self._active_claims
                    if active_here:
                        return Claim(key, False, "already running", dict(row))
                    owner_pid = row.get("owner_pid")
                    owner_ticks = row.get("owner_start_ticks")
                    current_ticks = self._pid_start_ticks(os.getpid())
                    same_live_owner = (
                        owner_pid == os.getpid()
                        and owner_ticks == current_ticks
                    )
                    if not same_live_owner:
                        # A different live process may still be executing this key.
                        # Dead owners are reconciled by _reconcile_dead_runs_locked.
                        return Claim(key, False, "already running", dict(row))
                    # The current process owns the old claim, but no execution in this
                    # interpreter is active for it. This is an orphan from a cancelled
                    # stage/coroutine and must be retryable without restarting RIFTAVYR.
                    row.update(status=FAILED, category="interrupted",
                               error="orphaned execution claim recovered in owner process",
                               finished_at=_now())
                    status = FAILED
                if status == SKIPPED_UNSUPPORTED:
                    row["status"] = PLANNED
                elif row.get("category") in _PERMANENT:
                    return Claim(key, False, "permanent failure", dict(row))
                elif status in (FAILED, PARTIAL) and row.get("attempts", 0) >= self.max_attempts:
                    return Claim(key, False, "retry limit reached", dict(row))
            else:
                row = {
                    "key": key, "scan_id": str(getattr(self.workspace, "scan_id", "")),
                    "stage": stage, "tool": tool, "target": canonical_target(target),
                    "strategy_id": strategy_id, "scope_fingerprint": scope,
                    "options_hash": self._options_digest(options), "attempts": 0,
                    "result_file": "", "result_fingerprint": "", "output_refs": [],
                }
                self._records.append(row)
            row.update(
                status=RUNNING, category="", error="", round=int(round_no),
                attempts=int(row.get("attempts", 0)) + 1, started_at=_now(),
                finished_at="", exit_code=None, skip_reason="", owner_pid=os.getpid(),
                owner_start_ticks=self._pid_start_ticks(os.getpid()),
                invocation_id=invocation_id, executed_tool=executed_tool or tool,
            )
            self._save_locked()
            with self._active_claims_lock:
                self._active_claims.add(active_key)
            return Claim(key, True, "", dict(row))

    def finish(self, key: str, category: str, *, reason: str = "", stdout: str = "",
               exit_code: int | None = None, invocation_id: str | None = None,
               executed_tool: str | None = None, output_refs: list[str] | tuple[str, ...] = (),
               duration_sec: float | None = None) -> None:
        status = {
            "ok": SUCCEEDED, "completed": SUCCEEDED, "succeeded": SUCCEEDED,
            SUCCEEDED: SUCCEEDED, "findings": SUCCEEDED, PARTIAL: PARTIAL,
            "not_installed": SKIPPED_UNSUPPORTED, "skipped": CANCELLED,
            CANCELLED: CANCELLED,
        }.get(category, FAILED)
        active_key = (str(getattr(self.workspace, "scan_dir", "")),
                      str(getattr(self.workspace, "scan_id", "")), key)
        try:
            with self._file_lock():
                self._reload_locked()
                row = self._find(key)
                if row is None:
                    raise KeyError(f"unknown ledger key {key}")
                writer = getattr(self.workspace, "write_text_atomic", None)
                if (stdout or category in {"ok", "completed", "succeeded", "findings"}) and callable(writer):
                    relative = f"{RESULT_DIR}/{key}.txt"
                    writer(relative, stdout)
                    row["result_file"] = relative
                    row["result_fingerprint"] = hashlib.sha256(stdout.encode()).hexdigest()
                row.update(
                    status=status, category=category, error=str(reason)[:300],
                    exit_code=exit_code, finished_at=_now(),
                    invocation_id=invocation_id or row.get("invocation_id"),
                    executed_tool=executed_tool or row.get("executed_tool"),
                    output_refs=list(dict.fromkeys(str(ref) for ref in output_refs if ref)),
                    duration_sec=duration_sec,
                )
                row.pop("owner_pid", None)
                row.pop("owner_start_ticks", None)
                self._save_locked()
                snapshot = dict(row)
        finally:
            with self._active_claims_lock:
                self._active_claims.discard(active_key)
        try:
            from ai_agent.engine.agent_engine.telemetry.executions import record_execution
            record_execution(
                self.workspace, scan_id=snapshot.get("scan_id"), stage_id=snapshot.get("stage"),
                task_id=snapshot.get("task_id"), tool=snapshot.get("executed_tool") or snapshot.get("tool"),
                status=snapshot.get("status"), started_at=snapshot.get("started_at"),
                finished_at=snapshot.get("finished_at"), duration_sec=snapshot.get("duration_sec"),
                retry_count=max(0, int(snapshot.get("attempts", 1)) - 1),
                failure_category=snapshot.get("category") if snapshot.get("status") != SUCCEEDED else None,
                failure_reason=snapshot.get("error") or None,
                output_artifacts=snapshot.get("output_refs"), invocation_id=snapshot.get("invocation_id"))
        except Exception:  # noqa: BLE001, S110 - idempotency record is best effort
            pass

    def begin_invocation(self, *, stage: str, tool: str, target: str, scan_id: str, finding_id: str,
                         task_id: str, attempt: int, scope: str = "") -> tuple[str, str]:
        """Record a real execution in the ledger; the ledger (not the caller) owns the invocation ID."""
        import uuid
        invocation_id = "inv_" + uuid.uuid4().hex[:16]
        claim = self.claim(stage=stage, tool=tool, target=target, strategy_id=task_id,
                           options={"finding_id": finding_id, "attempt": int(attempt)}, scope=scope,
                           invocation_id=invocation_id)
        if not claim.acquired:
            raise RuntimeError(f"invocation not recorded: {claim.reason}")
        with self._file_lock():
            self._reload_locked()
            row = self._find(claim.key)
            if row is not None:
                row.update(scan_id=str(scan_id), finding_id=str(finding_id), task_id=str(task_id),
                           invocation_id=invocation_id)
                self._save_locked()
        return claim.key, invocation_id

    def get_invocation(self, invocation_id: str) -> dict[str, Any] | None:
        with self._file_lock():
            self._reload_locked()
            return next((dict(r) for r in self._records if r.get("invocation_id") == invocation_id), None)

    def set_new_items(self, key: str, count: int) -> None:
        with self._file_lock():
            self._reload_locked()
            row = self._find(key)
            if row is not None:
                row["new_items"] = max(0, int(count))
                self._save_locked()

    def read_result(self, record: dict[str, Any]) -> str | None:
        """Return a verified replay payload; None means the prior result is unusable."""
        relative = record.get("result_file")
        if not isinstance(relative, str) or not relative:
            return None
        try:
            text = self.workspace.resolve_path(relative).read_text(encoding="utf-8")
        except (OSError, AttributeError):
            return None
        if hashlib.sha256(text.encode()).hexdigest() != record.get("result_fingerprint"):
            return None
        return text

    def reopen_unreplayable(self, key: str) -> bool:
        """Make a SUCCEEDED row claimable again; used when its stored result cannot be replayed.

        A ledger row that says "done" but holds no usable output would otherwise block the
        task forever: it can neither be re-run nor answered from cache.
        """
        with self._file_lock():
            self._reload_locked()
            row = self._find(key)
            if row is None or row.get("status") != SUCCEEDED:
                return False
            row.update(status=PLANNED, category="", error="", result_file="",
                       result_fingerprint="", skip_reason="reopened: result not replayable")
            self._save_locked()
            return True

    def record_skip(self, *, stage: str, tool: str, target: str, strategy_id: str,
                    options: dict[str, Any], status: str, reason: str, round_no: int = 1,
                    scope: str = "") -> None:
        key = self.execution_key(stage=stage, tool=tool, target=target, strategy_id=strategy_id,
                                 options=options, scope=scope)
        with self._file_lock():
            self._reload_locked()
            if self._find(key) is not None:
                return
            self._records.append({
                "key": key, "scan_id": str(getattr(self.workspace, "scan_id", "")),
                "stage": stage, "tool": tool, "target": canonical_target(target),
                "strategy_id": strategy_id, "scope_fingerprint": scope,
                "options_hash": self._options_digest(options), "status": status,
                "skip_reason": str(reason)[:300], "error": "", "round": int(round_no),
                "attempts": 0, "finished_at": _now(), "output_refs": [],
            })
            self._save_locked()

    def unresolved(self, stage: str) -> list[dict[str, Any]]:
        with self._file_lock():
            self._reload_locked()
            return [dict(row) for row in self._records
                    if row.get("stage") == stage and row.get("status") in _UNRESOLVED]

    def progress(self) -> dict[str, int]:
        """Counts per status; used for heartbeat / resume reporting."""
        counts: dict[str, int] = {}
        for record in self.records():
            status = str(record.get("status", "unknown"))
            counts[status] = counts.get(status, 0) + 1
        return counts

    def records(self) -> list[dict[str, Any]]:
        with self._file_lock():
            self._reload_locked()
            return [dict(row) for row in self._records]


__all__ = [
    "CANCELLED", "Claim", "InvestigationLedger", "SKIPPED_ALREADY_RUN",
    "SKIPPED_OUT_OF_SCOPE", "SKIPPED_UNSUPPORTED", "canonical_target",
]
