from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import signal
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Sequence
from urllib.parse import urlsplit

from security_analyzer.core.easy_config import scrub_secret_env
from security_analyzer.core.stage_contracts import COMPLETION_DRIVEN_STAGE_IDS


class ResourceLimitExceeded(RuntimeError):
    """Raised when a configured scan-wide resource budget is exhausted."""


@dataclass(frozen=True)
class ProcessResult:
    command: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_sec: float
    timed_out: bool = False
    output_truncated: bool = False
    cancelled: bool = False
    inactivity_timed_out: bool = False
    callback_error: str = ""


class ResourceGovernor:
    """Thread-safe admission control for requests and concurrent external processes."""

    def __init__(self, limits: dict[str, Any] | None = None, *, workspace=None) -> None:
        cfg = limits or {}
        self.workspace = workspace
        self.raw_sink: Any = None
        self._active_processes: dict[int, dict[str, Any]] = {}
        self.max_requests = cfg.get("max_total_requests")
        if self.max_requests is not None:
            self.max_requests = self._positive_int(self.max_requests, "max_total_requests")
        # Cumulative process counts are workload quotas, not machine safeguards.
        # Concurrent process admission and per-operation timeouts remain enforced.
        self.max_processes = None
        self.max_response_bytes = self._positive_int(cfg.get("max_response_bytes", 5 * 1024 * 1024), "max_response_bytes")
        self.max_process_output_bytes = self._positive_int(cfg.get("max_process_output_bytes", 2 * 1024 * 1024), "max_process_output_bytes")
        # A scan-wide wall-clock deadline silently drops later eligible work.
        # Operation-level timeouts are applied by run_process instead.
        self.max_scan_duration_sec = None
        self.requests_per_host_per_sec = self._positive_float(cfg.get("requests_per_host_per_sec", 5), "requests_per_host_per_sec")
        self.max_concurrent_requests = self._positive_int(cfg.get("max_concurrent_requests", 10), "max_concurrent_requests")
        self.max_concurrent_processes = self._positive_int(cfg.get("max_concurrent_processes", 3), "max_concurrent_processes")
        self._started = time.monotonic()
        self._request_count = 0
        self._quota_request_count = 0
        self._process_count = 0
        self._lock = threading.RLock()
        self._stage_context: tuple[str, str] | None = None
        # Ledger keys claimed during the CURRENT stage attempt. A duplicate inside one
        # attempt stays blocked; a "done" entry left by an earlier attempt/process is
        # replayed (or re-run) so retry and resume can actually complete.
        self._attempt_claims: set[str] = set()
        self._cancel_event = threading.Event()
        self._host_last_request: dict[str, float] = {}
        self._host_locks: dict[str, threading.Lock] = {}
        self._request_slots = threading.BoundedSemaphore(self.max_concurrent_requests)
        self._process_slots = threading.BoundedSemaphore(self.max_concurrent_processes)
        # Reap only process groups that this scan previously launched and whose
        # /proc start-time still matches, preventing PID-reuse termination.
        self.recover_orphaned_processes()

    @staticmethod
    def _positive_int(value: Any, name: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"limits.{name} must be a positive integer")
        return value

    @staticmethod
    def _positive_float(value: Any, name: str) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or value <= 0:
            raise ValueError(f"limits.{name} must be a positive number")
        return float(value)

    @staticmethod
    def _process_start_ticks(pid: int) -> int | None:
        if os.name != "posix":
            return None
        try:
            raw = open(f"/proc/{pid}/stat", encoding="utf-8").read()  # noqa: SIM115
            # comm may contain spaces and ')' characters; fields after the last
            # ')' begin with state (field 3), making starttime field 22 index 19.
            fields = raw[raw.rfind(")") + 1:].split()
            return int(fields[19])
        except (OSError, ValueError, IndexError):
            return None

    def _read_process_registry_document(self) -> dict[str, Any]:
        if self.workspace is None:
            return {}
        try:
            payload = self.workspace.read_json("runtime/external_processes.json")
        except (FileNotFoundError, AttributeError, TypeError, ValueError):
            return {}
        if not isinstance(payload, dict) or payload.get("scan_id") != self.workspace.scan_id:
            return {}
        return payload

    def _read_process_registry(self) -> dict[str, Any]:
        processes = self._read_process_registry_document().get("processes")
        return processes if isinstance(processes, dict) else {}

    def _persist_process_registry(self) -> None:
        if self.workspace is None:
            return
        self.workspace.write_json_atomic("runtime/external_processes.json", {
            "schema_version": 1,
            "scan_id": self.workspace.scan_id,
            "owner_pid": os.getpid(),
            "owner_start_ticks": self._process_start_ticks(os.getpid()),
            "updated_at": time.time(),
            "processes": {str(pid): dict(row) for pid, row in self._active_processes.items()},
        })

    def _register_process(self, proc: subprocess.Popen[bytes], command: Sequence[str]) -> None:
        if self.workspace is None:
            return
        pid = int(proc.pid)
        try:
            pgid = os.getpgid(pid) if os.name == "posix" else pid
        except OSError:
            pgid = pid
        with self._lock:
            self._active_processes[pid] = {
                "pid": pid,
                "pgid": int(pgid),
                "start_ticks": self._process_start_ticks(pid),
                "command_sha256": hashlib.sha256(
                    "\0".join(command).encode("utf-8", errors="replace")
                ).hexdigest(),
                "started_at": time.time(),
            }
            self._persist_process_registry()

    def _unregister_process(self, pid: int) -> None:
        if self.workspace is None:
            return
        with self._lock:
            self._active_processes.pop(int(pid), None)
            self._persist_process_registry()

    def recover_orphaned_processes(self) -> dict[str, int]:
        """Terminate surviving process groups from a previous scan process.

        The persisted registry contains no command arguments or environment
        values. A process is signalled only when PID, process-group ID and
        kernel start-time all still match the recorded process.
        """
        if self.workspace is None:
            return {"examined": 0, "terminated": 0, "skipped": 0}
        document = self._read_process_registry_document()
        records = document.get("processes")
        records = records if isinstance(records, dict) else {}
        owner_pid = document.get("owner_pid")
        owner_ticks = document.get("owner_start_ticks")
        if isinstance(owner_pid, int) and isinstance(owner_ticks, int):  # noqa: SIM102
            # Another live RIFTAVYR process owns this scan. Never reap its active
            # children just because a second orchestrator was started.
            if self._process_start_ticks(owner_pid) == owner_ticks:
                return {
                    "examined": len(records), "terminated": 0,
                    "skipped": len(records), "owner_active": True,
                }
        counts = {"examined": len(records), "terminated": 0, "skipped": 0}
        for _raw_pid, row in records.items():
            try:
                pid = int(row["pid"])
                pgid = int(row["pgid"])
                start_ticks = row.get("start_ticks")
            except (KeyError, TypeError, ValueError):
                counts["skipped"] += 1
                continue
            current_ticks = self._process_start_ticks(pid)
            if (
                os.name != "posix" or pgid != pid
                or not isinstance(start_ticks, int)
                or current_ticks != start_ticks
            ):
                counts["skipped"] += 1
                continue
            try:
                os.killpg(pgid, signal.SIGTERM)
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    if self._process_start_ticks(pid) != start_ticks:
                        break
                    time.sleep(0.05)
                if self._process_start_ticks(pid) == start_ticks:
                    os.killpg(pgid, signal.SIGKILL)
                counts["terminated"] += 1
            except ProcessLookupError:
                counts["skipped"] += 1
            except PermissionError:
                counts["skipped"] += 1
        with self._lock:
            self._active_processes.clear()
            self._persist_process_registry()
        return counts

    def snapshot(self) -> dict[str, Any]:
        """Return a read-only, bounded resource usage snapshot for monitoring."""
        with self._lock:
            return {
                "available": True,
                "requests_used": self._request_count,
                "quota_requests_used": self._quota_request_count,
                "max_requests": self.max_requests,
                "processes_started": self._process_count,
                "max_processes": self.max_processes,
                "max_concurrent_processes": self.max_concurrent_processes,
                "max_concurrent_requests": self.max_concurrent_requests,
                "elapsed_sec": round(time.monotonic() - self._started, 3),
                "max_scan_duration_sec": None,
                "cancelled": self._cancel_event.is_set(),
            }

    @property
    def elapsed_sec(self) -> float:
        return time.monotonic() - self._started

    @property
    def requests_used(self) -> int:
        with self._lock:
            return self._request_count

    def cancel(self) -> None:
        """Signal running subprocesses and future work to stop."""
        self._cancel_event.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def remaining_sec(self, requested_timeout: float | None = None) -> float:
        """Return the per-operation timeout; never impose a scan-wide deadline."""
        if self._cancel_event.is_set():
            raise ResourceLimitExceeded("Scan cancellation requested")
        return float(requested_timeout) if requested_timeout is not None else float("inf")

    def _acquire_slot(self, slot: threading.Semaphore, timeout: float | None, reason: str) -> None:
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while True:
            if self._cancel_event.is_set():
                raise ResourceLimitExceeded("Scan cancellation requested")
            if deadline is not None and time.monotonic() >= deadline:
                raise ResourceLimitExceeded(reason)
            wait = 0.25 if deadline is None else min(0.25, max(0.0, deadline - time.monotonic()))
            if slot.acquire(timeout=wait):
                return

    def acquire_request(self, url: str, timeout: float | None = None) -> None:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        if not host:
            raise ValueError("A valid URL host is required for request budgeting")
        self._acquire_slot(self._request_slots, timeout, "Timed out waiting for an HTTP concurrency slot")
        deadline = None if timeout is None else time.monotonic() + float(timeout)
        try:
            with self._lock:
                # Stages 01–21 must drain their eligible inventory. A cumulative
                # request quota is a coverage ceiling, not a machine safeguard.
                # Keep concurrency admission, per-host pacing, cancellation and
                # per-operation timeouts for every stage.
                stage_id = self._stage_context[0] if self._stage_context else ""
                completion_driven = stage_id in COMPLETION_DRIVEN_STAGE_IDS
                if (
                    not completion_driven
                    and self.max_requests is not None
                    and self._quota_request_count >= self.max_requests
                ):
                    raise ResourceLimitExceeded("Maximum total HTTP request count exceeded")
                host_lock = self._host_locks.setdefault(host, threading.Lock())
                self._request_count += 1
                if not completion_driven and self.max_requests is not None:
                    self._quota_request_count += 1
            while True:
                if self._cancel_event.is_set():
                    raise ResourceLimitExceeded("Scan cancellation requested")
                if host_lock.acquire(timeout=0.25):
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    raise ResourceLimitExceeded("Timed out waiting for per-host rate limiter")
            try:
                interval = 1.0 / self.requests_per_host_per_sec
                wait = max(0.0, self._host_last_request.get(host, 0.0) + interval - time.monotonic())
                if deadline is not None and time.monotonic() + wait > deadline:
                    raise ResourceLimitExceeded("Per-host rate limit exceeds remaining request deadline")
                if wait and self._cancel_event.wait(wait):
                    raise ResourceLimitExceeded("Scan cancellation requested")
                self._host_last_request[host] = time.monotonic()
            finally:
                host_lock.release()
        except Exception:  # noqa: BLE001 - any failure while holding a slot must release it before re-raising
            self._request_slots.release()
            raise

    def release_request(self) -> None:
        self._request_slots.release()

    @contextmanager
    def stage_execution(self, stage_id: str, scope_fingerprint: str = "") -> Iterator[None]:
        """Attach stage identity to governed subprocesses launched during one stage.

        The context is shared across worker threads because a stage may fan out
        subprocess work; the orchestrator executes stages sequentially.
        """
        if not isinstance(stage_id, str) or not stage_id.strip():
            raise ValueError("stage_id must be a non-empty string")
        with self._lock:
            previous = self._stage_context
            previous_claims = self._attempt_claims
            self._stage_context = (stage_id, str(scope_fingerprint or ""))
            self._attempt_claims = set()
        try:
            yield
        finally:
            with self._lock:
                self._stage_context = previous
                self._attempt_claims = previous_claims

    def begin_stage_attempt(self) -> None:
        """Mark the start of a fresh attempt of the current stage (e.g. a watcher retry)."""
        with self._lock:
            self._attempt_claims = set()

    @staticmethod
    def _ledger_payload(result: ProcessResult) -> str:
        """Serialize a successful process result so a later retry/resume can replay it."""
        return json.dumps(
            {"v": 1, "returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr},
            ensure_ascii=False,
        )

    @staticmethod
    def _replay_ledger_result(ledger, claim, command, stdout_line_callback) -> ProcessResult | None:
        """Rebuild a ProcessResult from the ledger; None if nothing trustworthy is stored."""
        try:
            payload = json.loads(ledger.read_result(claim.record) or "")
        except (TypeError, ValueError):
            return None
        if not isinstance(payload, dict) or payload.get("v") != 1:
            return None
        stdout, stderr = payload.get("stdout"), payload.get("stderr")
        if not isinstance(stdout, str) or not isinstance(stderr, str):
            return None
        callback_error = ""
        if stdout_line_callback is not None:
            for line in stdout.splitlines():
                try:
                    stdout_line_callback(line)
                except Exception as exc:  # noqa: BLE001 - mirror live-run callback handling
                    callback_error = type(exc).__name__
                    break
        return ProcessResult(
            command=tuple(command), returncode=int(payload.get("returncode") or 0),
            stdout=stdout, stderr=stderr, duration_sec=0.0, callback_error=callback_error,
        )

    @staticmethod
    def _ledger_target(command: Sequence[str], cwd: str | os.PathLike[str] | None) -> str:
        import ipaddress
        import re
        from urllib.parse import urlsplit, urlunsplit

        for argument in command[1:]:
            candidate = str(argument)
            if candidate.startswith(("http://", "https://")):
                try:
                    parsed = urlsplit(candidate)
                    if parsed.hostname:
                        host = parsed.hostname.lower().rstrip(".")
                        netloc = f"[{host}]" if ":" in host else host
                        if parsed.port:
                            netloc += f":{parsed.port}"
                        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
                except ValueError:
                    continue
        for index, argument in enumerate(command[:-1]):
            if str(argument) in {"-connect", "--connect", "-u", "--url", "--target"}:
                candidate = str(command[index + 1]).strip()
                if re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?", candidate):
                    return candidate.lower().rstrip(".")
        for argument in reversed(command[1:]):
            candidate = str(argument).strip().strip(".")
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
            if re.fullmatch(r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}", candidate):
                return candidate.lower()
        cwd_value = str(cwd or os.getcwd())
        digest = hashlib.sha256(cwd_value.encode("utf-8", errors="replace")).hexdigest()
        return f"local:///{digest}"

    def run_process(
        self,
        command: Sequence[str],
        *,
        timeout_sec: float,
        cwd: str | os.PathLike[str] | None = None,
        env: dict[str, str] | None = None,
        input_text: str | None = None,
        inactivity_timeout_sec: float | None = None,
        stdout_line_callback: Callable[[str], None] | None = None,
        stderr_line_callback: Callable[[str], None] | None = None,
        capture_stdout: bool = True,
    ) -> ProcessResult:
        """Run an argument-array subprocess with bounded output and cancellation.

        Captured output is capped across stdout and stderr combined. Callers
        that consume stdout through stdout_line_callback may set capture_stdout
        false; streamed stdout then does not consume the retained-output budget.
        """
        if not command or any(not isinstance(part, str) or "\\x00" in part for part in command):
            raise ValueError("command must be a non-empty sequence of NUL-free strings")
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)) or not math.isfinite(float(timeout_sec)) or timeout_sec <= 0:
            raise ValueError("timeout_sec must be a finite positive number")
        if inactivity_timeout_sec is not None and (
            isinstance(inactivity_timeout_sec, bool)
            or not isinstance(inactivity_timeout_sec, (int, float))
            or not math.isfinite(float(inactivity_timeout_sec))
            or inactivity_timeout_sec <= 0
        ):
            raise ValueError("inactivity_timeout_sec must be a finite positive number")

        timeout = self.remaining_sec(float(timeout_sec))
        self._acquire_slot(
            self._process_slots, timeout,
            "Timed out waiting for an external-process slot",
        )
        with self._lock:
            self._process_count += 1

        ledger = None
        ledger_claim = None
        invocation_id = uuid.uuid4().hex
        with self._lock:
            stage_context = self._stage_context
        if stage_context is not None and self.workspace is not None:
            try:
                from security_analyzer.runtime.investigation_ledger import InvestigationLedger
                stage_id, scope_fingerprint = stage_context
                argv_digest = hashlib.sha256(
                    json.dumps(list(command), separators=(",", ":"), ensure_ascii=False).encode()
                ).hexdigest()
                tool_name = os.path.basename(str(command[0]))[:64] or "external_process"
                target = self._ledger_target(command, cwd)
                ledger = InvestigationLedger.for_workspace(self.workspace)
                ledger_claim = ledger.claim(
                    stage=stage_id, tool=tool_name, target=target,
                    strategy_id=f"resource-process:{tool_name}:{argv_digest[:24]}",
                    options={
                        "argv_sha256": argv_digest,
                        "cwd_sha256": hashlib.sha256(str(cwd or os.getcwd()).encode()).hexdigest(),
                        "timeout_sec": float(timeout_sec),
                    },
                    scope=scope_fingerprint, invocation_id=invocation_id,
                    executed_tool=tool_name,
                )
                with self._lock:
                    claimed_this_attempt = ledger_claim.key in self._attempt_claims
                if (
                    not ledger_claim.granted
                    and ledger_claim.reason == "skipped-already-run"
                    and not claimed_this_attempt
                ):
                    # This exact command already succeeded in this scan (stage retry or
                    # resume). Replay its stored output instead of failing the caller
                    # with a bogus "budget exhausted" error.
                    replay = self._replay_ledger_result(
                        ledger, ledger_claim, command, stdout_line_callback
                    )
                    if replay is not None:
                        with self._lock:
                            self._process_count = max(0, self._process_count - 1)
                        self._process_slots.release()
                        return replay
                    # "Done" but nothing replayable (entry written before outputs were
                    # stored): run it again rather than block the stage forever.
                    if ledger.reopen_unreplayable(ledger_claim.key):
                        ledger_claim = ledger.claim(
                            stage=stage_id, tool=tool_name, target=target,
                            strategy_id=f"resource-process:{tool_name}:{argv_digest[:24]}",
                            options={
                                "argv_sha256": argv_digest,
                                "cwd_sha256": hashlib.sha256(str(cwd or os.getcwd()).encode()).hexdigest(),
                                "timeout_sec": float(timeout_sec),
                            },
                            scope=scope_fingerprint, invocation_id=invocation_id,
                            executed_tool=tool_name,
                        )
                if not ledger_claim.granted:
                    raise ResourceLimitExceeded(
                        f"external process prevented by investigation ledger: {ledger_claim.reason}"
                    )
                with self._lock:
                    self._attempt_claims.add(ledger_claim.key)
            except BaseException:
                with self._lock:
                    self._process_count = max(0, self._process_count - 1)
                self._process_slots.release()
                raise

        started = time.monotonic()
        proc: subprocess.Popen[bytes] | None = None
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        output_lock = threading.Lock()
        state_lock = threading.Lock()
        total_output_bytes = 0
        last_output_at = started
        overflow = threading.Event()
        callback_failed = threading.Event()
        callback_error = ""
        stdout_line_buffer = bytearray()
        stderr_line_buffer = bytearray()

        def drain(pipe, target: bytearray, *, is_stdout: bool) -> None:
            nonlocal total_output_bytes, last_output_at, callback_error
            try:
                while True:
                    chunk = pipe.read1(65536) if hasattr(pipe, 'read1') else pipe.read(65536)
                    if not chunk:
                        break
                    with output_lock:
                        if is_stdout and stdout_line_callback is not None and not capture_stdout:
                            accepted = chunk
                        else:
                            remaining = self.max_process_output_bytes - total_output_bytes
                            accepted = chunk[:max(0, remaining)]
                            if accepted:
                                target.extend(accepted)
                                total_output_bytes += len(accepted)
                            if len(chunk) > max(0, remaining):
                                overflow.set()
                        last_output_at = time.monotonic()

                    if not is_stdout and stderr_line_callback is not None and accepted:
                        # Display-only hook (progress); its failures never affect the scan.
                        stderr_line_buffer.extend(accepted)
                        stderr_line_buffer[:] = stderr_line_buffer[-65536:]
                        normalized = stderr_line_buffer.replace(b"\r", b"\n")
                        *complete, rest = normalized.split(b"\n")
                        stderr_line_buffer[:] = rest
                        for raw_line in complete:
                            if not raw_line.strip():
                                continue
                            try:
                                stderr_line_callback(raw_line.decode("utf-8", errors="replace"))
                            except Exception:  # noqa: BLE001
                                logging.getLogger(__name__).debug("stderr progress callback failed", exc_info=True)

                    if is_stdout and stdout_line_callback is not None:
                        stdout_line_buffer.extend(accepted)
                        while b"\n" in stdout_line_buffer:
                            raw_line, _, remainder = stdout_line_buffer.partition(b"\n")
                            stdout_line_buffer[:] = remainder
                            try:
                                stdout_line_callback(raw_line.decode("utf-8", errors="replace"))
                            except Exception as exc:  # noqa: BLE001 - callback is caller code; any failure stops output draining cleanly
                                with state_lock:
                                    callback_error = type(exc).__name__
                                callback_failed.set()
                                return
                        # A streamed JSONL consumer is not subject to the retained
                        # stdout quota. Keep a per-record parser safety bound only;
                        # normal multi-record output can continue indefinitely.
                        if len(stdout_line_buffer) > max(self.max_process_output_bytes, 16 * 1024 * 1024):
                            overflow.set()
                            return
            finally:
                if is_stdout and stdout_line_callback is not None and stdout_line_buffer and not callback_failed.is_set():
                    try:
                        stdout_line_callback(stdout_line_buffer.decode("utf-8", errors="replace"))
                    except Exception as exc:  # noqa: BLE001 - callback is caller code; any failure stops output draining cleanly
                        with state_lock:
                            callback_error = type(exc).__name__
                        callback_failed.set()
                pipe.close()

        try:
            proc = subprocess.Popen(
                list(command),
                cwd=cwd,
                env=scrub_secret_env(env),
                stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=(os.name == "posix"),
            )
            self._register_process(proc, command)
            out_thread = threading.Thread(target=drain, args=(proc.stdout, stdout_buf), kwargs={"is_stdout": True}, daemon=True)
            err_thread = threading.Thread(target=drain, args=(proc.stderr, stderr_buf), kwargs={"is_stdout": False}, daemon=True)
            out_thread.start()
            err_thread.start()

            writer_thread = None
            stdin = proc.stdin
            if input_text is not None and stdin is not None:
                def write_stdin() -> None:
                    try:
                        stdin.write(input_text.encode("utf-8"))
                        stdin.flush()
                    except (BrokenPipeError, OSError):
                        pass
                    finally:
                        with suppress(OSError):
                            stdin.close()
                writer_thread = threading.Thread(target=write_stdin, daemon=True)
                writer_thread.start()

            deadline = started + timeout
            timed_out = False
            inactivity_timed_out = False
            cancelled = False
            while proc.poll() is None:
                if self._cancel_event.is_set():
                    cancelled = True
                    self._terminate_process_tree(proc)
                    break
                if overflow.is_set() or callback_failed.is_set():
                    self._terminate_process_tree(proc)
                    break
                now = time.monotonic()
                if now >= deadline:
                    timed_out = True
                    self._terminate_process_tree(proc)
                    break
                if inactivity_timeout_sec is not None:
                    with output_lock:
                        idle_for = now - last_output_at
                    if idle_for >= float(inactivity_timeout_sec):
                        inactivity_timed_out = True
                        self._terminate_process_tree(proc)
                        break
                time.sleep(0.05)

            proc.wait()
            out_thread.join(timeout=2)
            err_thread.join(timeout=2)
            if writer_thread is not None:
                writer_thread.join(timeout=1)
            truncated = overflow.is_set()
            actual_returncode = int(proc.returncode or 0)
            if timed_out:
                result_code = 124
            elif truncated:
                result_code = 125
            elif inactivity_timed_out:
                result_code = 126
            elif cancelled:
                result_code = 130
            elif callback_failed.is_set():
                result_code = 127
            else:
                result_code = actual_returncode
            process_result = ProcessResult(
                command=tuple(command),
                returncode=result_code,
                stdout=bytes(stdout_buf).decode("utf-8", errors="replace"),
                stderr=bytes(stderr_buf).decode("utf-8", errors="replace"),
                duration_sec=time.monotonic() - started,
                timed_out=timed_out,
                output_truncated=truncated,
                cancelled=cancelled,
                inactivity_timed_out=inactivity_timed_out,
                callback_error=callback_error,
            )
            artifact_ref = None
            sink = getattr(self, "raw_sink", None)
            if sink is not None:
                try:
                    artifact_ref = sink(command, process_result)
                except Exception:  # noqa: BLE001 - archiving must not fail a scan
                    logging.getLogger(__name__).exception("raw artifact capture failed")
            if ledger is not None and ledger_claim is not None:
                category = (
                    "timeout" if timed_out or inactivity_timed_out else
                    "partial" if truncated or callback_failed.is_set() else
                    "cancelled" if cancelled else
                    "ok" if actual_returncode == 0 else "failed"
                )
                ledger.finish(
                    ledger_claim.key, category,
                    reason=category if category not in {"ok"} else "",
                    stdout=self._ledger_payload(process_result) if category == "ok" else "",
                    exit_code=result_code, invocation_id=invocation_id,
                    executed_tool=os.path.basename(str(command[0]))[:64],
                    output_refs=[artifact_ref] if isinstance(artifact_ref, str) and artifact_ref else [],
                    duration_sec=process_result.duration_sec,
                )
            return process_result
        except BaseException as exc:
            if ledger is not None and ledger_claim is not None:
                try:
                    ledger.finish(
                        ledger_claim.key, "failed", reason=type(exc).__name__,
                        invocation_id=invocation_id,
                        executed_tool=os.path.basename(str(command[0]))[:64],
                    )
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
            raise
        finally:
            if proc is not None:
                if proc.poll() is None:
                    self._terminate_process_tree(proc)
                self._unregister_process(proc.pid)
            self._process_slots.release()

    @staticmethod
    def _terminate_process_tree(proc: subprocess.Popen[bytes] | subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGTERM)
            else:
                proc.terminate()
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001 - process teardown is best-effort; escalate to SIGKILL on any failure
            try:
                if os.name == "posix":
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
                proc.wait(timeout=2)
            except Exception:  # noqa: BLE001 - process teardown is best-effort; never mask the scan result
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)


class AiRerunLedger:
    """Per-scan cap on AI re-runs, persisted so resume cannot reset it."""

    PATH = "agent_runtime/ai_reruns.json"
    DEFAULT_LIMIT = 5
    _LOCK = threading.RLock()

    def __init__(self, workspace, limit: int = DEFAULT_LIMIT) -> None:
        if type(limit) is not int or not 0 <= limit <= 20:
            raise ValueError("AI re-run limit must be between 0 and 20")
        self.workspace = workspace
        self.limit = limit

    def _slots(self) -> list[dict[str, Any]]:
        path = self.workspace.resolve_path(self.PATH)
        if path.is_symlink():
            raise ResourceLimitExceeded("AI re-run ledger is unreadable")
        if not path.exists():
            return []
        try:
            slots = json.loads(path.read_text(encoding="utf-8"))["slots"]
            if not isinstance(slots, list) or any(
                not isinstance(slot, dict) or not isinstance(slot.get("key"), str)
                or type(slot.get("spent")) is not bool for slot in slots
            ):
                raise TypeError
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise ResourceLimitExceeded("AI re-run ledger is unreadable") from exc
        return slots

    def reserve(self, key: str) -> None:
        """Hold a slot; a request awaiting approval reuses its existing slot."""
        with self._LOCK:
            slots = self._slots()
            if any(slot["key"] == key and not slot["spent"] for slot in slots):
                return
            if len(slots) >= self.limit:
                raise ResourceLimitExceeded(f"AI re-run cap reached ({self.limit} per scan)")
            self.workspace.write_json_atomic(self.PATH, {
                "slots": [*slots, {"key": key, "spent": False}]})

    def spend(self, key: str) -> None:
        with self._LOCK:
            slots = self._slots()
            for slot in slots:
                if slot["key"] == key and not slot["spent"]:
                    slot["spent"] = True
                    self.workspace.write_json_atomic(self.PATH, {"slots": slots})
                    return
            raise ResourceLimitExceeded("AI re-run has no reserved slot")
