import asyncio
import logging
import os
import sqlite3
import uuid
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from browser.contracts.errors import (
    AuthenticationRequired,
    AuthorizationDenied,
    DuplicateRequest,
    ExecutionCancelled,
    ExecutionTimeout,
    ExecutionUnknown,
    InsufficientScope,
    PolicyBlocked,
    ProviderUnavailable,
    RateLimited,
    ResponseIncomplete,
    ResponseInvalid,
    ShuttingDown,
    StorageError,
)
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from browser.conversation_manager.conversation_store import ConversationStore
from browser.recovery.checkpoint_store import owner_alive
from browser.request_handler.idempotency import RETRY_SAFE, fingerprint
from browser.request_handler.validation import validate_request
from browser.storage.database import Database

log = logging.getLogger(__name__)


class BackgroundJobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, slots=True)
class BackgroundJob:
    request_id: str
    provider: str
    account_id: str
    status: BackgroundJobStatus
    attempts: int
    error_code: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class _QueuedRequest:
    request_id: str
    payload: str
    attempts: int


ExecuteRequest = Callable[[BrowserRequest], Awaitable[BrowserResponse]]


class BackgroundWorker:
    """Durable encrypted request queue with conservative crash reconciliation."""

    _live: weakref.WeakValueDictionary[str, "BackgroundWorker"] = weakref.WeakValueDictionary()

    def __init__(
        self,
        database: Database,
        conversations: ConversationStore,
        execute: ExecuteRequest,
        *,
        max_attempts: int,
    ) -> None:
        self._database = database
        self._conversations = conversations
        self._execute = execute
        self._max_attempts = max_attempts
        self.owner = f"{os.getpid()}:{uuid.uuid4()}"
        self._wake = asyncio.Event()
        self._stopping = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._active: set[asyncio.Task[None]] = set()
        self._last_error: str | None = None

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        if self.running:
            return
        self._stopping = asyncio.Event()
        self.owner = f"{os.getpid()}:{uuid.uuid4()}"
        self._live[self.owner] = self
        try:
            await self._recover_running_jobs()
            self._task = asyncio.create_task(self._run(), name="browser-background-worker")
        except BaseException:
            self._live.pop(self.owner, None)
            raise

    async def stop(self, grace_seconds: float) -> None:
        task = self._task
        if task is None:
            return
        self._stopping.set()
        self._wake.set()
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=max(0.0, grace_seconds))
        except TimeoutError:
            active = tuple(self._active)
            for child in active:
                child.cancel()
            if active:
                await asyncio.gather(*active, return_exceptions=True)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        finally:
            self._task = None
            self._live.pop(self.owner, None)

    async def enqueue(self, request: BrowserRequest) -> str:
        request = validate_request(request)
        sealed = self._conversations.seal(request.model_dump_json())
        if sealed is None:
            raise StorageError("Cannot enqueue a request without an available encryption key")
        now = datetime.now(UTC).isoformat()
        digest = fingerprint(request)

        def work(db: sqlite3.Connection) -> None:
            existing = db.execute(
                "SELECT fingerprint FROM background_jobs WHERE request_id = ?",
                (request.request_id,),
            ).fetchone()
            if existing is not None:
                if existing[0] != digest:
                    raise DuplicateRequest("request_id was already queued with different content")
                return
            db.execute(
                "INSERT INTO background_jobs (request_id, provider, account_id, fingerprint, "
                "payload, status, attempts, available_at, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
                (
                    request.request_id,
                    request.provider,
                    request.account_id,
                    digest,
                    sealed,
                    BackgroundJobStatus.QUEUED.value,
                    now,
                    now,
                    now,
                ),
            )

        await self._database.run(work)
        self._wake.set()
        return request.request_id

    async def get(
        self,
        request_id: str,
        *,
        provider: str | None = None,
        account_id: str = "default",
    ) -> BackgroundJob | None:
        def work(db: sqlite3.Connection) -> BackgroundJob | None:
            row = db.execute(
                "SELECT request_id, provider, account_id, status, attempts, error_code, "
                "created_at, updated_at FROM background_jobs WHERE request_id = ? "
                "AND account_id = ? AND (? IS NULL OR provider = ?)",
                (request_id, account_id, provider, provider),
            ).fetchone()
            if row is None:
                return None
            return BackgroundJob(
                row[0],
                row[1],
                row[2],
                BackgroundJobStatus(row[3]),
                row[4],
                row[5],
                datetime.fromisoformat(row[6]),
                datetime.fromisoformat(row[7]),
            )

        return await self._database.run(work)

    async def result(
        self,
        request_id: str,
        *,
        provider: str | None = None,
        account_id: str = "default",
    ) -> BrowserResponse | None:
        def work(db: sqlite3.Connection) -> tuple[str, str | None] | None:
            row = db.execute(
                "SELECT r.status, r.response FROM requests AS r "
                "JOIN background_jobs AS j ON j.request_id = r.request_id "
                "WHERE r.request_id = ? AND j.account_id = ? "
                "AND (? IS NULL OR j.provider = ?)",
                (request_id, account_id, provider, provider),
            ).fetchone()
            return (row[0], row[1]) if row is not None else None

        row = await self._database.run(work)
        if row is None or row[0] != ExecutionStatus.COMPLETED.value or row[1] is None:
            return None
        return BrowserResponse.model_validate_json(self._conversations.reveal(row[1]))

    async def reconcile(self, request_id: str, outcome: str) -> None:
        if outcome not in {"completed", "resend_allowed", "unresolved"}:
            raise ValueError("Unsupported reconciliation outcome")
        if outcome == "unresolved":
            return
        status = (
            BackgroundJobStatus.COMPLETED if outcome == "completed" else BackgroundJobStatus.QUEUED
        )
        now = datetime.now(UTC).isoformat()

        def work(db: sqlite3.Connection) -> int:
            cursor = db.execute(
                "UPDATE background_jobs SET status = ?, owner = NULL, error_code = NULL, "
                "available_at = ?, updated_at = ? WHERE request_id = ? AND status = ?",
                (
                    status.value,
                    now,
                    now,
                    request_id,
                    BackgroundJobStatus.UNCERTAIN.value,
                ),
            )
            return cursor.rowcount

        updated = await self._database.run(work)
        if updated and outcome == "resend_allowed":
            self._wake.set()

    async def health(self) -> dict[str, object]:
        def work(db: sqlite3.Connection) -> dict[str, int]:
            rows = db.execute(
                "SELECT status, COUNT(*) FROM background_jobs GROUP BY status"
            ).fetchall()
            return {status: count for status, count in rows}

        return {
            "live": self.running,
            "running": self.running,
            "ready": self.running and not self._stopping.is_set(),
            "shutting_down": self._stopping.is_set(),
            "last_error": self._last_error,
            "active_jobs": len(self._active),
            "jobs": await self._database.run(work),
        }

    async def resume_provider(self, provider: str) -> int:
        now = datetime.now(UTC).isoformat()

        def work(db: sqlite3.Connection) -> int:
            cursor = db.execute(
                "UPDATE background_jobs SET status = ?, error_code = NULL, available_at = ?, "
                "updated_at = ?, attempts = 0 WHERE provider = ? AND status = ? "
                "AND error_code IN (?, ?, ?, ?, ?)",
                (
                    BackgroundJobStatus.QUEUED.value,
                    now,
                    now,
                    provider.strip().lower(),
                    BackgroundJobStatus.PAUSED.value,
                    AuthenticationRequired.code,
                    AuthorizationDenied.code,
                    InsufficientScope.code,
                    RateLimited.code,
                    PolicyBlocked.code,
                ),
            )
            return cursor.rowcount

        resumed = await self._database.run(work)
        if resumed:
            self._last_error = None
            self._wake.set()
        return resumed

    async def _recover_running_jobs(self) -> None:
        def work(db: sqlite3.Connection) -> None:
            rows = db.execute(
                "SELECT request_id, owner FROM background_jobs WHERE status = ?",
                (BackgroundJobStatus.RUNNING.value,),
            ).fetchall()
            for request_id, owner in rows:
                if owner is not None and owner_alive(owner, self._live):
                    continue
                request = db.execute(
                    "SELECT status FROM requests WHERE request_id = ?", (request_id,)
                ).fetchone()
                if request is None:
                    status = BackgroundJobStatus.QUEUED
                    code = None
                else:
                    try:
                        execution = ExecutionStatus(request[0])
                    except ValueError:
                        execution = None
                    if execution is None:
                        status, code = BackgroundJobStatus.UNCERTAIN, str(request[0])
                    elif execution is ExecutionStatus.COMPLETED:
                        status, code = BackgroundJobStatus.COMPLETED, None
                    elif execution in {
                        ExecutionStatus.AUTHENTICATION_REQUIRED,
                        ExecutionStatus.AUTHORIZATION_DENIED,
                        ExecutionStatus.POLICY_BLOCKED,
                    }:
                        status, code = BackgroundJobStatus.PAUSED, execution.value.upper()
                    elif execution in RETRY_SAFE:
                        status, code = BackgroundJobStatus.QUEUED, None
                    else:
                        status, code = BackgroundJobStatus.UNCERTAIN, execution.value
                now = datetime.now(UTC).isoformat()
                db.execute(
                    "UPDATE background_jobs SET status = ?, owner = NULL, error_code = ?, "
                    "available_at = ?, updated_at = ? WHERE request_id = ?",
                    (status.value, code, now, now, request_id),
                )

        await self._database.run(work)

    async def _claim_next(self) -> _QueuedRequest | None:
        now = datetime.now(UTC).isoformat()

        def work(db: sqlite3.Connection) -> _QueuedRequest | None:
            row = db.execute(
                "SELECT request_id, payload, attempts FROM background_jobs "
                "WHERE status = ? AND available_at <= ? ORDER BY created_at, request_id LIMIT 1",
                (BackgroundJobStatus.QUEUED.value, now),
            ).fetchone()
            if row is None:
                return None
            updated = datetime.now(UTC).isoformat()
            cursor = db.execute(
                "UPDATE background_jobs SET status = ?, owner = ?, updated_at = ? "
                "WHERE request_id = ? AND status = ?",
                (
                    BackgroundJobStatus.RUNNING.value,
                    self.owner,
                    updated,
                    row[0],
                    BackgroundJobStatus.QUEUED.value,
                ),
            )
            if cursor.rowcount != 1:
                return None
            return _QueuedRequest(row[0], row[1], row[2])

        return await self._database.run(work)

    async def _run(self) -> None:
        try:
            while not self._stopping.is_set():
                try:
                    job = await self._claim_next()
                except StorageError as error:
                    self._last_error = error.code
                    log.error("background queue unavailable", extra={"outcome": error.code})
                    job = None
                if job is None:
                    self._wake.clear()
                    try:
                        await asyncio.wait_for(self._wake.wait(), timeout=1.0)
                    except TimeoutError:
                        pass
                    continue
                task = asyncio.create_task(
                    self._process(job), name=f"browser-background-job-{job.request_id}"
                )
                self._active.add(task)
                task.add_done_callback(self._active.discard)
            if self._active:
                await asyncio.gather(*tuple(self._active), return_exceptions=True)
        finally:
            self._live.pop(self.owner, None)

    async def _process(self, job: _QueuedRequest) -> None:
        try:
            request = BrowserRequest.model_validate_json(self._conversations.reveal(job.payload))
            response = await self._execute(request)
            if response.request_id != job.request_id:
                raise RuntimeError("Gateway returned a response for a different request")
            await self._set_status(job.request_id, BackgroundJobStatus.COMPLETED, None)
            self._last_error = None
        except asyncio.CancelledError:
            raise
        except (AuthenticationRequired, AuthorizationDenied, PolicyBlocked) as error:
            await self._set_status(job.request_id, BackgroundJobStatus.PAUSED, error.code)
            self._last_error = error.code
        except (
            ExecutionUnknown,
            ExecutionTimeout,
            ResponseIncomplete,
            ResponseInvalid,
            ExecutionCancelled,
        ) as error:
            await self._set_status(job.request_id, BackgroundJobStatus.UNCERTAIN, error.code)
            self._last_error = error.code
        except ShuttingDown as error:
            await self._set_status(job.request_id, BackgroundJobStatus.QUEUED, error.code)
        except ProviderUnavailable as error:
            attempts = job.attempts + 1
            if error.retryable and attempts < self._max_attempts:
                delay = error.retry_after if error.retry_after is not None else 2.0**attempts
                available = (datetime.now(UTC) + timedelta(seconds=delay)).isoformat()
                await self._set_status(
                    job.request_id,
                    BackgroundJobStatus.QUEUED,
                    error.code,
                    attempts=attempts,
                    available_at=available,
                )
            else:
                await self._set_status(job.request_id, BackgroundJobStatus.FAILED, error.code)
            self._last_error = error.code
        except RateLimited as error:
            attempts = job.attempts + 1
            if not error.retryable:
                await self._set_status(job.request_id, BackgroundJobStatus.PAUSED, error.code)
            elif attempts < self._max_attempts:
                delay = max(0.0, error.retry_after if error.retry_after is not None else 1.0)
                available = (datetime.now(UTC) + timedelta(seconds=delay)).isoformat()
                await self._set_status(
                    job.request_id,
                    BackgroundJobStatus.QUEUED,
                    error.code,
                    attempts=attempts,
                    available_at=available,
                )
                self._wake.set()
            else:
                await self._set_status(job.request_id, BackgroundJobStatus.PAUSED, error.code)
            self._last_error = error.code
        except Exception as error:
            code = getattr(error, "code", type(error).__name__.upper())
            await self._set_status(job.request_id, BackgroundJobStatus.FAILED, str(code))
            self._last_error = str(code)

    async def _set_status(
        self,
        request_id: str,
        status: BackgroundJobStatus,
        error_code: str | None,
        *,
        attempts: int | None = None,
        available_at: str | None = None,
    ) -> None:
        now = datetime.now(UTC).isoformat()

        def work(db: sqlite3.Connection) -> None:
            fields = ["status = ?", "owner = NULL", "error_code = ?", "updated_at = ?"]
            values: list[object] = [status.value, error_code, now]
            if attempts is not None:
                fields.append("attempts = ?")
                values.append(attempts)
            if available_at is not None:
                fields.append("available_at = ?")
                values.append(available_at)
            values.append(request_id)
            db.execute(
                f"UPDATE background_jobs SET {', '.join(fields)} WHERE request_id = ?",
                values,
            )

        await self._database.run(work)
