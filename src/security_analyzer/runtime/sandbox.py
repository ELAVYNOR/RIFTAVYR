
"""Policy-enforced execution facade for disposable Docker sandboxes."""
from __future__ import annotations

import asyncio
import logging
from contextlib import AsyncExitStack
from datetime import UTC, datetime
from typing import Any

from security_analyzer.runtime.backend import RuntimeCancelled, RuntimeTimeout
from security_analyzer.runtime.session_manager import SessionManager


class SandboxRuntime:
    def __init__(
        self, workspace, backend, *, default_timeout_sec: int = 60,
        max_timeout_sec: int = 300, memory_mb: int = 256,
        cpu_count: float = 1.0, pids_limit: int = 64,
        max_log_bytes: int = 128 * 1024, resource_governor=None,
        max_concurrency: int = 2, max_script_bytes: int = 64 * 1024,
        policy_enforcer=None,
    ) -> None:
        if type(default_timeout_sec) is not int or type(max_timeout_sec) is not int or not 1 <= default_timeout_sec <= max_timeout_sec <= 86400:
            raise ValueError("Sandbox timeout limits must be integers in [1, 86400]")
        if not 64 <= memory_mb <= 32768:
            raise ValueError("memory_mb must be between 64 and 32768")
        if isinstance(cpu_count, bool) or not isinstance(cpu_count, (int, float)) or not 0.1 <= cpu_count <= 16:
            raise ValueError("cpu_count must be between 0.1 and 16")
        if type(pids_limit) is not int or not 16 <= pids_limit <= 4096:
            raise ValueError("pids_limit must be between 16 and 4096")
        if type(max_log_bytes) is not int or not 1024 <= max_log_bytes <= 64 * 1024 * 1024:
            raise ValueError("max_log_bytes must be between 1 KiB and 64 MiB")
        self.workspace = workspace
        self.backend = backend
        self.default_timeout_sec = default_timeout_sec
        self.max_timeout_sec = max_timeout_sec
        self.memory_mb = memory_mb
        self.cpu_count = cpu_count
        self.pids_limit = pids_limit
        if type(max_concurrency) is not int or not 1 <= max_concurrency <= 32:
            raise ValueError("max_concurrency must be between 1 and 32")
        if type(max_script_bytes) is not int or not 1 <= max_script_bytes <= 16 * 1024 * 1024:
            raise ValueError("max_script_bytes must be between 1 byte and 16 MiB")
        self.max_log_bytes = max_log_bytes
        self.max_script_bytes = max_script_bytes
        self.max_concurrency = max_concurrency
        self.resource_governor = resource_governor
        self.policy_enforcer = policy_enforcer
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self.sessions = SessionManager(
            workspace, backend, max_script_bytes=self.max_script_bytes
        )
        self._recovery_lock = asyncio.Lock()
        self._recovery_done = False
        self._recovery_tasks: set[asyncio.Task] = set()
        self._monitoring_sessions: set[str] = set()

    async def execute(
        self, *, script: str, target: str, scope_engine=None,
        scope_fingerprint: str | None = None, network_mode: str = "none",
        timeout_sec: int | None = None, cancellation_event=None,
        agent_id: str = "sandbox-agent", target_fingerprint: str | None = None,
    ) -> dict[str, Any]:
        if scope_fingerprint is None:
            scope_fingerprint = target_fingerprint
        if self.policy_enforcer is not None:
            try:
                self.policy_enforcer.authorize_network(
                    target=target, scope_engine=scope_engine,
                    target_fingerprint=scope_fingerprint, network_mode=network_mode,
                )
            except Exception as exc:
                self.policy_enforcer.audit_event(
                    event="sandbox_execution_denied", actor_id=agent_id,
                    agent_id=agent_id, tool_name="sandbox.execute",
                    risk="controlled_test", status="denied", target=target,
                    reason=type(exc).__name__,
                )
                raise
            self.policy_enforcer.audit_event(
                event="sandbox_execution_requested", actor_id=agent_id,
                agent_id=agent_id, tool_name="sandbox.execute",
                risk="controlled_test", status="started", target=target,
            )
        try:
            await self._ensure_recovered()
            async with self._semaphore:
                async with AsyncExitStack() as stack:
                    if self.resource_governor is not None:
                        remaining = await stack.enter_async_context(
                            self.resource_governor.reserve(
                                float(timeout_sec or self.default_timeout_sec)
                            )
                        )
                        if remaining < 1:
                            raise RuntimeError(
                                "Less than one second remains in the scan resource budget"
                            )
                        timeout_sec = min(timeout_sec or self.default_timeout_sec, int(remaining))
                        if self.resource_governor.cancelled:
                            raise RuntimeCancelled(
                                "Scan resource governor requested cancellation"
                            )
                    result = await self._execute(
                        script=script, target=target, scope_engine=scope_engine,
                        scope_fingerprint=scope_fingerprint, network_mode=network_mode,
                        timeout_sec=timeout_sec, cancellation_event=cancellation_event,
                    )
            if self.policy_enforcer is not None:
                self.policy_enforcer.audit_event(
                    event="sandbox_execution_finished", actor_id=agent_id,
                    agent_id=agent_id, tool_name="sandbox.execute",
                    risk="controlled_test", status=result.get("status", "unknown"),
                    target=target,
                )
            return result
        except Exception as exc:
            if self.policy_enforcer is not None:
                self.policy_enforcer.audit_event(
                    event="sandbox_execution_finished", actor_id=agent_id,
                    agent_id=agent_id, tool_name="sandbox.execute",
                    risk="controlled_test", status="denied_or_failed",
                    target=target, reason=type(exc).__name__,
                )
            raise

    async def _execute(
        self, *, script: str, target: str, scope_engine=None,
        scope_fingerprint: str | None = None, network_mode: str = "none",
        timeout_sec: int | None = None, cancellation_event=None,
    ) -> dict[str, Any]:
        """Execute one script. Network access is disabled unless scoped proxy is selected."""
        if network_mode not in {"none", "scoped_proxy"}:
            raise ValueError("Unsupported sandbox network mode")
        timeout = self.default_timeout_sec if timeout_sec is None else timeout_sec
        if type(timeout) is not int or not 1 <= timeout <= self.max_timeout_sec:
            raise ValueError("Requested timeout exceeds sandbox policy")
        if network_mode == "scoped_proxy":
            if scope_engine is None:
                raise PermissionError("Scoped proxy mode requires RIFTAVYR ScopeEngine")
            current_fingerprint = scope_engine.policy.fingerprint()
            if scope_fingerprint and current_fingerprint != scope_fingerprint:
                raise PermissionError("Scope policy changed since this scan was planned")
            # CONNECT tunnels cannot expose encrypted URL paths to the proxy.
            # Do not permit scoped-proxy execution when path exclusions exist.
            if getattr(scope_engine.policy, "excluded_paths", ()):
                raise PermissionError(
                    "Scoped proxy mode cannot enforce path exclusions inside HTTPS tunnels; use network=none"
                )
            scope_engine.enforce_url(target, check_dns=True)

        health = await asyncio.to_thread(self.backend.health)
        if not health.get("ready"):
            raise RuntimeError("Sandbox runtime is unavailable or its image is missing")

        record = await asyncio.to_thread(
            self.sessions.create,
            script=script, network_mode=network_mode, timeout_sec=timeout,
            memory_mb=self.memory_mb, cpu_count=self.cpu_count,
            pids_limit=self.pids_limit,
        )
        session_id = record["session_id"]
        container_id = record["container_id"]
        try:
            await asyncio.to_thread(self.backend.start, container_id)
            await asyncio.to_thread(self.sessions.mark_started, session_id)
            wait_task = asyncio.create_task(
                asyncio.to_thread(self.backend.wait, container_id, timeout)
            )
            cancel_task = (
                asyncio.create_task(cancellation_event.wait())
                if cancellation_event is not None else None
            )
            wait_set = {wait_task}
            if cancel_task is not None:
                wait_set.add(cancel_task)
            done, _ = await asyncio.wait(
                wait_set, timeout=timeout + 2,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if cancel_task is not None and cancel_task in done and cancellation_event.is_set():
                await asyncio.to_thread(self.backend.kill, container_id)
                wait_task.cancel()
                await asyncio.gather(wait_task, return_exceptions=True)
                logs = await asyncio.to_thread(self.backend.logs, container_id, self.max_log_bytes)
                self._persist_logs(session_id, logs)
                await asyncio.to_thread(
                    self.sessions.finish, session_id, status="cancelled",
                    exit_code=None, error_code="cancelled",
                )
                await asyncio.to_thread(self.sessions.cleanup, session_id)
                raise RuntimeCancelled("Sandbox execution was cancelled")
            if cancel_task is not None:
                cancel_task.cancel()
                await asyncio.gather(cancel_task, return_exceptions=True)
            if wait_task not in done:
                await asyncio.to_thread(self.backend.kill, container_id)
                wait_task.cancel()
                await asyncio.gather(wait_task, return_exceptions=True)
                logs = await asyncio.to_thread(self.backend.logs, container_id, self.max_log_bytes)
                self._persist_logs(session_id, logs)
                await asyncio.to_thread(
                    self.sessions.finish, session_id, status="timed_out",
                    exit_code=None, error_code="execution_timeout",
                )
                await asyncio.to_thread(self.sessions.cleanup, session_id)
                raise RuntimeTimeout("Sandbox execution exceeded its time budget")

            exit_code = wait_task.result()
            logs = await asyncio.to_thread(self.backend.logs, container_id, self.max_log_bytes)
            self._persist_logs(session_id, logs)
            await asyncio.to_thread(
                self.sessions.finish, session_id,
                status="succeeded" if exit_code == 0 else "failed",
                exit_code=exit_code,
                error_code=None if exit_code == 0 else "script_failed",
            )
            await asyncio.to_thread(self.sessions.cleanup, session_id)
            return {
                "session_id": session_id,
                "status": "succeeded" if exit_code == 0 else "failed",
                "exit_code": exit_code,
                "stdout": logs,
                "script_sha256": record["script_sha256"],
                "network_mode": network_mode,
            }
        except (RuntimeCancelled, RuntimeTimeout):
            raise
        except asyncio.CancelledError:
            try:
                await asyncio.to_thread(self.backend.kill, container_id)
            finally:
                # Preserve the running container metadata for startup recovery.
                await asyncio.to_thread(
                    self.sessions.store.update, session_id,
                    status="interrupted", error_code="host_task_cancelled",
                )
            raise
        except Exception:
            state = await asyncio.to_thread(self.backend.inspect, container_id)
            if state is not None and state.get("running"):
                await asyncio.to_thread(self.backend.kill, container_id)
            try:
                logs = await asyncio.to_thread(
                    self.backend.logs, container_id, self.max_log_bytes
                )
                self._persist_logs(session_id, logs)
                await asyncio.to_thread(
                    self.sessions.finish, session_id, status="failed",
                    exit_code=None, error_code="runtime_execution_error",
                )
                await asyncio.to_thread(self.sessions.cleanup, session_id)
            except Exception:
                # Preserve persisted metadata if Docker itself is unavailable.
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
            raise

    async def resume(self, session_id: str) -> dict[str, Any]:
        """Resume monitoring an already-running container; never restart its process."""
        record = self.sessions.get(session_id)
        if record.get("status") != "running" or not record.get("container_id"):
            raise ValueError("Session is not recoverable as a running container")
        container_id = record["container_id"]
        state = await asyncio.to_thread(self.backend.inspect, container_id)
        if state is None:
            await asyncio.to_thread(
                self.sessions.finish, session_id, status="interrupted",
                exit_code=None, error_code="container_missing_during_resume",
            )
            raise RuntimeError("Sandbox container no longer exists")
        if not state.get("running"):
            exit_code = state.get("exit_code")
        else:
            started_at = datetime.fromisoformat(record["started_at"])
            elapsed = (datetime.now(UTC) - started_at).total_seconds()
            remaining = max(1, min(int(record["timeout_sec"]), self.max_timeout_sec) - int(elapsed))
            try:
                exit_code = await asyncio.wait_for(
                    asyncio.to_thread(self.backend.wait, container_id, remaining),
                    timeout=remaining + 5,
                )
            except (TimeoutError, RuntimeTimeout):
                await asyncio.to_thread(self.backend.kill, container_id)
                await asyncio.to_thread(
                    self.sessions.finish, session_id, status="timed_out",
                    exit_code=None, error_code="recovery_timeout",
                )
                await asyncio.to_thread(self.sessions.cleanup, session_id)
                raise RuntimeTimeout("Recovered sandbox exceeded its remaining time budget")
        logs = await asyncio.to_thread(self.backend.logs, container_id, self.max_log_bytes)
        self._persist_logs(session_id, logs)
        await asyncio.to_thread(
            self.sessions.finish, session_id,
            status="succeeded" if exit_code == 0 else "failed",
            exit_code=exit_code,
            error_code=None if exit_code == 0 else "recovered_script_failed",
        )
        await asyncio.to_thread(self.sessions.cleanup, session_id)
        return {"session_id": session_id, "status": "succeeded" if exit_code == 0 else "failed",
                "exit_code": exit_code, "stdout": logs}

    def _persist_logs(self, session_id: str, logs: str) -> None:
        safe_logs = logs.encode("utf-8", errors="replace")[-self.max_log_bytes:]
        self.workspace.write_text_atomic(
            f"runtime/sessions/{session_id}/stdout.txt",
            safe_logs.decode("utf-8", errors="replace"),
        )

    async def _ensure_recovered(self) -> None:
        if self._recovery_done:
            return
        async with self._recovery_lock:
            if self._recovery_done:
                return
            await self.recover()
            self._recovery_done = True

    async def _monitor_recovered_session(self, session_id: str) -> None:
        try:
            await self.resume(session_id)
        except Exception:
            # Recovery is best-effort, but the persisted session record remains
            # available for diagnosis and a later explicit recovery attempt.
            logging.getLogger(__name__).exception(
                "Recovered sandbox session %s could not be monitored", session_id
            )

    async def recover(self) -> list[dict[str, Any]]:
        """Reconcile old containers and resume monitoring, never restart code."""
        records = await asyncio.to_thread(self.sessions.recover)
        for record in records:
            if record.get("status") != "running" or not record.get("session_id"):
                continue
            session_id = str(record["session_id"])
            if session_id in self._monitoring_sessions:
                continue
            self._monitoring_sessions.add(session_id)
            task = asyncio.create_task(
                self._monitor_recovered_session(session_id),
                name=f"riftavyr-sandbox-recovery-{session_id[:8]}",
            )
            self._recovery_tasks.add(task)
            task.add_done_callback(self._recovery_tasks.discard)
            task.add_done_callback(lambda _task, sid=session_id: self._monitoring_sessions.discard(sid))
        self._recovery_done = True
        return records

    async def health(self) -> dict[str, Any]:
        return await asyncio.to_thread(self.backend.health)
