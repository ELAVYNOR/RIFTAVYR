import asyncio
import contextlib
import os
import sqlite3
import uuid
import weakref
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import UTC, datetime
from typing import Any

from browser.contracts.errors import (
    AuthenticationRequired,
    AuthorizationDenied,
    BrowserError,
    ConfigurationError,
    ExecutionCancelled,
    ExecutionTimeout,
    ExecutionUnknown,
    IntegrationNotAvailable,
    InvalidRequest,
    PolicyBlocked,
    ProviderUnavailable,
    RateLimited,
    ResponseIncomplete,
    ResponseInvalid,
    UnsupportedCapability,
)
from browser.contracts.providers import ProviderAdapter
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ConnectionStatus, ExecutionStatus, can_transition
from browser.contracts.streaming import BrowserStreamEvent
from browser.conversation_manager.context_state import build_context
from browser.conversation_manager.conversation_store import ConversationStore
from browser.recovery.checkpoint_store import owner_alive, record
from browser.request_handler.idempotency import claim
from browser.request_handler.validation import validate_request
from browser.response_handler.normalizer import normalize
from browser.response_handler.validation import validate_response
from browser.storage.database import Database

_FAILURES: tuple[tuple[type[BaseException], ExecutionStatus], ...] = (
    (AuthenticationRequired, ExecutionStatus.AUTHENTICATION_REQUIRED),
    (AuthorizationDenied, ExecutionStatus.AUTHORIZATION_DENIED),
    (PolicyBlocked, ExecutionStatus.POLICY_BLOCKED),
    (RateLimited, ExecutionStatus.RATE_LIMITED),
    (IntegrationNotAvailable, ExecutionStatus.PROVIDER_UNAVAILABLE),
    (ProviderUnavailable, ExecutionStatus.PROVIDER_UNAVAILABLE),
    (ExecutionTimeout, ExecutionStatus.TIMEOUT),
    (ResponseIncomplete, ExecutionStatus.RESPONSE_INCOMPLETE),
    (ResponseInvalid, ExecutionStatus.RESPONSE_INVALID),
    (ExecutionUnknown, ExecutionStatus.EXECUTION_UNKNOWN),
    (ExecutionCancelled, ExecutionStatus.CANCELLED),
    (InvalidRequest, ExecutionStatus.INVALID_REQUEST),
    (UnsupportedCapability, ExecutionStatus.INVALID_REQUEST),
    (ConfigurationError, ExecutionStatus.INVALID_REQUEST),
)
_PRE_DISPATCH = (
    ExecutionStatus.CREATED,
    ExecutionStatus.VALIDATED,
    ExecutionStatus.PROVIDER_RESOLVED,
    ExecutionStatus.AUTHORIZATION_CHECKED,
)
_IN_FLIGHT = (
    ExecutionStatus.DISPATCHED,
    ExecutionStatus.WAITING,
    ExecutionStatus.RESPONSE_RECEIVED,
    ExecutionStatus.NORMALIZED,
    ExecutionStatus.RESPONSE_VALIDATED,
)


def failure_status(error: BaseException) -> ExecutionStatus:
    for kind, status in _FAILURES:
        if isinstance(error, kind):
            return status
    return ExecutionStatus.INTERNAL_ERROR


class Dispatcher:
    _live: "weakref.WeakValueDictionary[str, Dispatcher]" = weakref.WeakValueDictionary()

    def __init__(self, database: Database, conversations: ConversationStore) -> None:
        self._database = database
        self._conversations = conversations
        self._active: dict[str, tuple[str, asyncio.Task[Any] | None]] = {}
        self._cancelled: set[str] = set()
        self._interrupted: set[str] = set()
        self.owner = f"{os.getpid()}:{uuid.uuid4()}"
        self._live[self.owner] = self
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()

    async def recover_interrupted(self) -> None:
        """After a restart, anything unfinished has an unknown or never-sent outcome."""

        def work(db: sqlite3.Connection) -> None:
            unfinished = (*_PRE_DISPATCH, *_IN_FLIGHT)
            marks = ",".join("?" * len(unfinished))
            rows = db.execute(
                f"SELECT request_id, status, owner FROM requests WHERE status IN ({marks})",
                tuple(status.value for status in unfinished),
            ).fetchall()
            for request_id, status, owner in rows:
                if self._still_running(request_id, owner):
                    continue
                if ExecutionStatus(status) in _IN_FLIGHT:
                    unknown = ExecutionStatus.EXECUTION_UNKNOWN
                    db.execute(
                        "UPDATE requests SET status = ? WHERE request_id = ?",
                        (unknown.value, request_id),
                    )
                    record(db, request_id, unknown)
                else:
                    db.execute("DELETE FROM requests WHERE request_id = ?", (request_id,))

        await self._database.run(work)

    def _still_running(self, request_id: str, owner: str | None) -> bool:
        if owner == self.owner:
            return request_id in self._active
        return owner is not None and owner_alive(owner, self._live)

    def interrupt_all(self) -> None:
        for request_id, (_, task) in tuple(self._active.items()):
            if task is not None and not task.done():
                self._interrupted.add(request_id)
                task.cancel()

    def active_provider(self, request_id: str) -> str | None:
        entry = self._active.get(request_id)
        return entry[0] if entry else None

    def cancel(self, request_id: str) -> bool:
        entry = self._active.get(request_id)
        if entry is None or entry[1] is None or entry[1].done():
            return False
        self._cancelled.add(request_id)
        return entry[1].cancel()

    async def dispatch(self, request: BrowserRequest, adapter: ProviderAdapter) -> BrowserResponse:
        request = validate_request(request)
        if request.conversation_id is None:
            return await self._execute(request, adapter)
        lock = self._locks.setdefault(
            f"{request.provider}:{request.account_id}:{request.conversation_id}", asyncio.Lock()
        )
        async with lock:
            return await self._execute(request, adapter)

    async def dispatch_stream(
        self, request: BrowserRequest, adapter: ProviderAdapter
    ) -> AsyncGenerator[BrowserStreamEvent, None]:
        """Dispatch a request while forwarding deltas; completion is persisted first."""
        request = validate_request(request)
        if request.conversation_id is None:
            async with contextlib.aclosing(self._execute_stream(request, adapter)) as events:
                async for event in events:
                    yield event
            return
        lock = self._locks.setdefault(
            f"{request.provider}:{request.account_id}:{request.conversation_id}", asyncio.Lock()
        )
        async with lock:
            async with contextlib.aclosing(self._execute_stream(request, adapter)) as events:
                async for event in events:
                    yield event

    async def _execute_stream(
        self, request: BrowserRequest, adapter: ProviderAdapter
    ) -> AsyncGenerator[BrowserStreamEvent, None]:
        stored = await self._database.run(
            lambda db: claim(
                db,
                request,
                self.owner,
                reveal=self._conversations.reveal,
                seal=self._conversations.seal,
            )
        )
        if stored is not None:
            if stored.text:
                yield BrowserStreamEvent(type="text.delta", delta=stored.text)
            yield BrowserStreamEvent(type="response.completed", response=stored)
            return

        self._active[request.request_id] = (request.provider, None)
        state = ExecutionStatus.CREATED

        async def advance(target: ExecutionStatus) -> None:
            nonlocal state
            if not can_transition(state, target):
                raise BrowserError(f"Invalid transition: {state.value} -> {target.value}")
            await self._set_status(request.request_id, target)
            state = target

        committed = False
        try:
            await advance(ExecutionStatus.VALIDATED)
            await advance(ExecutionStatus.PROVIDER_RESOLVED)
            health = await adapter.health_check()
            if health.status is ConnectionStatus.AUTHENTICATION_REQUIRED:
                raise AuthenticationRequired(f"{request.provider} requires authentication")
            await advance(ExecutionStatus.AUTHORIZATION_CHECKED)
            outgoing = await self._with_history(request)
            await advance(ExecutionStatus.DISPATCHED)
            await advance(ExecutionStatus.WAITING)

            stream_method = getattr(adapter, "stream", None)
            if stream_method is None:
                raw = await self._call(outgoing, adapter)
                if not isinstance(raw, BrowserResponse):
                    raise ResponseInvalid("Adapter returned an unsupported response type")
                response = validate_response(request, normalize(raw))
                await advance(ExecutionStatus.RESPONSE_RECEIVED)
                await advance(ExecutionStatus.NORMALIZED)
                await advance(ExecutionStatus.RESPONSE_VALIDATED)
                await self._complete(request, response)
                committed = True
                if response.text:
                    yield BrowserStreamEvent(type="text.delta", delta=response.text)
                yield BrowserStreamEvent(type="response.completed", response=response)
                return

            iterator: AsyncIterator[BrowserStreamEvent] = stream_method(outgoing)
            deltas: list[str] = []
            completed = False
            handoff: asyncio.Queue[object] = asyncio.Queue(maxsize=1)
            stream_end = object()

            async def pump() -> None:
                task = asyncio.current_task()
                try:
                    async for item in iterator:
                        await handoff.put(item)
                except asyncio.CancelledError as error:
                    if (
                        request.request_id in self._cancelled
                        or request.request_id in self._interrupted
                    ):
                        await handoff.put(error)
                    else:
                        raise
                except Exception as error:
                    await handoff.put(error)
                finally:
                    if (
                        task is None
                        or not task.cancelling()
                        or request.request_id in self._cancelled
                        or request.request_id in self._interrupted
                    ):
                        await handoff.put(stream_end)

            producer = asyncio.create_task(pump(), name=f"browser-stream-{request.request_id}")
            self._active[request.request_id] = (request.provider, producer)
            deadline = asyncio.get_running_loop().time() + request.timeout_seconds
            try:
                while True:
                    async with asyncio.timeout_at(deadline):
                        item = await handoff.get()
                    if item is stream_end:
                        break
                    if isinstance(item, BaseException):
                        if isinstance(item, asyncio.CancelledError):
                            if request.request_id in self._interrupted:
                                raise ExecutionUnknown(
                                    "Interrupted by shutdown; outcome unknown"
                                ) from None
                            if request.request_id in self._cancelled:
                                raise ExecutionCancelled("Request was cancelled") from None
                        if deltas:
                            raise ExecutionUnknown(
                                "Stream failed after partial output; provider outcome is unknown"
                            ) from item
                        raise item
                    if not isinstance(item, BrowserStreamEvent):
                        raise ResponseInvalid("Adapter emitted an unsupported stream event")
                    if item.type == "text.delta":
                        if completed or item.delta is None:
                            raise ResponseInvalid("Adapter emitted an invalid stream sequence")
                        deltas.append(item.delta)
                        yield item
                        continue
                    if completed or item.response is None:
                        raise ResponseInvalid("Adapter emitted duplicate completion")
                    completed = True
                    raw_response = item.response
                    if not deltas and raw_response.text:
                        deltas.append(raw_response.text)
                        yield BrowserStreamEvent(type="text.delta", delta=raw_response.text)
                    if "".join(deltas) != raw_response.text:
                        raise ResponseInvalid("Stream deltas do not match the final response")
                    await advance(ExecutionStatus.RESPONSE_RECEIVED)
                    response = normalize(raw_response)
                    await advance(ExecutionStatus.NORMALIZED)
                    response = validate_response(request, response)
                    await advance(ExecutionStatus.RESPONSE_VALIDATED)
                    await self._complete(request, response)
                    committed = True
                    yield BrowserStreamEvent(type="response.completed", response=response)
                    return
            except TimeoutError:
                raise ExecutionTimeout("Request timed out; outcome unknown") from None
            finally:
                if not producer.done():
                    producer.cancel()
                await asyncio.gather(producer, return_exceptions=True)
            if not completed:
                raise ResponseIncomplete("Adapter stream ended without response.completed")
        except GeneratorExit:
            if not committed:
                await self._set_status(request.request_id, ExecutionStatus.CANCELLED)
            raise
        except asyncio.CancelledError:
            if committed:
                raise
            task = asyncio.current_task()
            outer = bool(task and task.cancelling())
            if request.request_id in self._interrupted:
                await self._set_status(request.request_id, ExecutionStatus.EXECUTION_UNKNOWN)
                if not outer:
                    raise ExecutionUnknown("Interrupted by shutdown; outcome unknown") from None
            else:
                await self._set_status(request.request_id, ExecutionStatus.CANCELLED)
                if request.request_id in self._cancelled and not outer:
                    raise ExecutionCancelled("Request was cancelled") from None
            raise
        except Exception as error:
            await self._set_status(request.request_id, failure_status(error))
            raise
        finally:
            self._active.pop(request.request_id, None)
            self._cancelled.discard(request.request_id)
            self._interrupted.discard(request.request_id)

    async def _execute(self, request: BrowserRequest, adapter: ProviderAdapter) -> BrowserResponse:
        stored = await self._database.run(
            lambda db: claim(
                db,
                request,
                self.owner,
                reveal=self._conversations.reveal,
                seal=self._conversations.seal,
            )
        )
        if stored is not None:
            return stored
        self._active[request.request_id] = (request.provider, None)
        state = ExecutionStatus.CREATED

        async def advance(target: ExecutionStatus) -> None:
            nonlocal state
            if not can_transition(state, target):
                raise BrowserError(f"Invalid transition: {state.value} -> {target.value}")
            await self._set_status(request.request_id, target)
            state = target

        try:
            await advance(ExecutionStatus.VALIDATED)
            await advance(ExecutionStatus.PROVIDER_RESOLVED)
            health = await adapter.health_check()
            if health.status is ConnectionStatus.AUTHENTICATION_REQUIRED:
                raise AuthenticationRequired(f"{request.provider} requires authentication")
            await advance(ExecutionStatus.AUTHORIZATION_CHECKED)
            outgoing = await self._with_history(request)
            await advance(ExecutionStatus.DISPATCHED)
            await advance(ExecutionStatus.WAITING)
            raw = await self._call(outgoing, adapter)
            await advance(ExecutionStatus.RESPONSE_RECEIVED)
            if not isinstance(raw, BrowserResponse):
                raise ResponseInvalid("Adapter returned an unsupported response type")
            response = normalize(raw)
            await advance(ExecutionStatus.NORMALIZED)
            response = validate_response(request, response)
            await advance(ExecutionStatus.RESPONSE_VALIDATED)
            await self._complete(request, response)
            return response
        except asyncio.CancelledError:
            task = asyncio.current_task()
            outer = bool(task and task.cancelling())
            if request.request_id in self._interrupted:
                await self._set_status(request.request_id, ExecutionStatus.EXECUTION_UNKNOWN)
                if not outer:
                    raise ExecutionUnknown("Interrupted by shutdown; outcome unknown") from None
            else:
                await self._set_status(request.request_id, ExecutionStatus.CANCELLED)
                if request.request_id in self._cancelled and not outer:
                    raise ExecutionCancelled("Request was cancelled") from None
            raise
        except Exception as error:
            await self._set_status(request.request_id, failure_status(error))
            raise
        finally:
            self._active.pop(request.request_id, None)
            self._cancelled.discard(request.request_id)
            self._interrupted.discard(request.request_id)

    async def _call(self, request: BrowserRequest, adapter: ProviderAdapter) -> BrowserResponse:
        task = asyncio.ensure_future(adapter.generate(request))
        self._active[request.request_id] = (request.provider, task)
        try:
            async with asyncio.timeout(request.timeout_seconds):
                return await task
        except TimeoutError:
            raise ExecutionTimeout("Request timed out; outcome unknown") from None

    async def _with_history(self, request: BrowserRequest) -> BrowserRequest:
        if request.conversation_id is None:
            return request
        record = await self._conversations.get(
            request.conversation_id, request.provider, request.account_id
        )
        if record is None:
            return request
        history = tuple(stored.message for stored in record.messages)
        metadata = dict(request.metadata)
        provider_conversation_id = record.provider_conversation_ids.get(request.provider)
        if provider_conversation_id and not metadata.get("provider_conversation_id"):
            metadata["provider_conversation_id"] = provider_conversation_id
        return request.model_copy(
            update={
                "messages": build_context(history, request.messages),
                "metadata": metadata,
            }
        )

    async def _set_status(self, request_id: str, status: ExecutionStatus) -> None:
        def work(db: sqlite3.Connection) -> None:
            db.execute(
                "UPDATE requests SET status = ?, updated_at = ? WHERE request_id = ?",
                (status.value, datetime.now(UTC).isoformat(), request_id),
            )
            record(db, request_id, status)

        await self._database.run(work)

    async def _complete(self, request: BrowserRequest, response: BrowserResponse) -> None:
        def work(db: sqlite3.Connection) -> None:
            sealed_response = self._conversations.seal(response.model_dump_json())
            if sealed_response is None:
                raise BrowserError("Cannot store completed response: no encryption key available")
            db.execute(
                "UPDATE requests SET status = ?, response = ?, updated_at = ? WHERE request_id = ?",
                (
                    ExecutionStatus.COMPLETED.value,
                    sealed_response,
                    datetime.now(UTC).isoformat(),
                    request.request_id,
                ),
            )
            record(db, request.request_id, ExecutionStatus.COMPLETED)
            self._conversations.append(db, request, response)

        await self._database.run(work)
