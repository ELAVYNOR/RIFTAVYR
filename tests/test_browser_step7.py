"""Browser regression tests: consolidated step 7."""

import asyncio
from pathlib import Path
import pytest
from browser.contracts.errors import ConversationIsolationError
from browser.contracts.errors import DuplicateRequest
from browser.contracts.errors import ExecutionCancelled
from browser.contracts.errors import ExecutionTimeout
from browser.contracts.errors import InvalidRequest
from browser.contracts.errors import RateLimited
from browser.contracts.errors import ResponseIncomplete
from browser.contracts.errors import ResponseInvalid
from browser.contracts.providers import ProviderHealth
from browser.contracts.requests import BrowserMessage
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ConnectionStatus
from browser.contracts.states import ExecutionStatus
from browser.contracts.states import can_transition
from browser.conversation_manager.conversation_store import ConversationStore
from browser.request_handler.dispatcher import Dispatcher
from browser.storage.database import Database
from cryptography.fernet import Fernet
from browser.background_worker import BackgroundJobStatus
from browser.background_worker import BackgroundWorker
from browser.contracts.errors import AuthenticationRequired
from browser.security.field_cipher import FieldCipher
from browser.contracts.capabilities import CapabilityDeclaration
from browser.contracts.capabilities import CapabilitySupport
from browser.contracts.errors import ConfigurationError
from browser.contracts.errors import UnsupportedCapability
from browser.registry.capability_registry import CapabilityRegistry
import contextlib
import json
import logging
import sqlite3
import httpx
from pydantic import SecretStr
from browser.contracts.errors import ProviderUnavailable
from browser.contracts.errors import StorageError
from browser.contracts.streaming import BrowserStreamEvent
from browser.observability import classify_failure
from browser.observability import configure_logging
from browser.provider_adapters.chatgpt import transport
from browser.request_handler.idempotency import claim
from browser.security.audit import AuditLog
from browser.storage.retention import RetentionManager
from test_browser_step1 import isolated_secret_store, settings



# ---- Dispatch ----

class Stub:
    def __init__(self) -> None:
        self.calls: list[BrowserRequest] = []
        self.text = "ok"
        self.delay = 0.0
        self.error: Exception | None = None
        self.changes: dict[str, object] = {}

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(True, None, ConnectionStatus.CONNECTED)

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        self.calls.append(request)
        await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        response = BrowserResponse(
            request_id=request.request_id,
            correlation_id=request.correlation_id,
            provider=request.provider,
            text=self.text,
            status=ExecutionStatus.COMPLETED,
            finish_reason="stop",
        )
        return response.model_copy(update=self.changes)


def ask(text: str = "hi", **extra: object) -> BrowserRequest:
    values: dict[str, object] = {"provider": "stub", **extra}
    values["messages"] = (BrowserMessage(role="user", content=text),)
    return BrowserRequest.model_validate(values)


async def make(tmp_path: Path) -> tuple[Dispatcher, ConversationStore, Database]:
    database = Database(tmp_path / "db" / "browser.db")
    await database.initialize()
    store = ConversationStore(database)
    return Dispatcher(database, store), store, database


async def test_conversation_cannot_cross_provider_or_account(tmp_path: Path) -> None:
    dispatcher, store, _ = await make(tmp_path)
    first, second = Stub(), Stub()
    await dispatcher.dispatch(ask("one", conversation_id="c"), first)
    with pytest.raises(ConversationIsolationError):
        await dispatcher.dispatch(ask("two", conversation_id="c", provider="other"), second)
    with pytest.raises(ConversationIsolationError):
        await dispatcher.dispatch(ask("two", conversation_id="c", account_id="account-b"), second)
    assert not second.calls
    record = await store.get("c", "stub", "default")
    assert record is not None
    assert [m.message.content for m in record.messages] == ["one", "ok"]


async def test_conversation_append_rechecks_owner_inside_transaction(tmp_path: Path) -> None:
    _, store, database = await make(tmp_path)
    original = ask("first", conversation_id="shared")
    first_response = BrowserResponse(
        request_id=original.request_id,
        correlation_id=original.correlation_id,
        provider=original.provider,
        text="answer",
        status=ExecutionStatus.COMPLETED,
    )
    await database.run(lambda db: store.append(db, original, first_response))

    other_account = ask("second", conversation_id="shared", account_id="another")
    second_response = BrowserResponse(
        request_id=other_account.request_id,
        correlation_id=other_account.correlation_id,
        provider=other_account.provider,
        text="different answer",
        status=ExecutionStatus.COMPLETED,
    )
    with pytest.raises(ConversationIsolationError):
        await database.run(lambda db: store.append(db, other_account, second_response))


async def test_history_restores_persisted_provider_conversation_mapping(tmp_path: Path) -> None:
    dispatcher, _, _ = await make(tmp_path)

    class MappingStub(Stub):
        async def generate(self, request: BrowserRequest) -> BrowserResponse:
            self.calls.append(request)
            return BrowserResponse(
                request_id=request.request_id,
                correlation_id=request.correlation_id,
                provider=request.provider,
                text="answer",
                status=ExecutionStatus.COMPLETED,
                metadata={"provider_conversation_id": "remote-thread"},
            )

    adapter = MappingStub()
    await dispatcher.dispatch(ask("first", conversation_id="mapped"), adapter)
    await dispatcher.dispatch(ask("follow up", conversation_id="mapped"), adapter)
    assert adapter.calls[1].metadata["provider_conversation_id"] == "remote-thread"


async def test_completed_duplicate_is_not_resent(tmp_path: Path) -> None:
    dispatcher, _, _ = await make(tmp_path)
    stub = Stub()
    request = ask()
    assert await dispatcher.dispatch(request, stub) == await dispatcher.dispatch(request, stub)
    assert len(stub.calls) == 1
    with pytest.raises(DuplicateRequest):
        await dispatcher.dispatch(ask("changed", request_id=request.request_id), stub)


async def test_retry_safe_and_unknown_outcomes(tmp_path: Path) -> None:
    dispatcher, _, _ = await make(tmp_path)
    stub = Stub()
    request = ask()
    stub.error = RateLimited("slow down")
    with pytest.raises(RateLimited):
        await dispatcher.dispatch(request, stub)
    stub.error = None
    assert (await dispatcher.dispatch(request, stub)).text == "ok"
    stub.delay = 1.0
    slow = ask(timeout_seconds=0.05)
    with pytest.raises(ExecutionTimeout):
        await dispatcher.dispatch(slow, stub)
    with pytest.raises(DuplicateRequest):
        await dispatcher.dispatch(slow, stub)


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"text": "  "}, ResponseIncomplete),
        ({"finish_reason": "max_tokens"}, ResponseIncomplete),
        ({"request_id": "other"}, ResponseInvalid),
    ],
)
async def test_bad_responses(
    tmp_path: Path, changes: dict[str, object], error: type[Exception]
) -> None:
    dispatcher, store, _ = await make(tmp_path)
    stub = Stub()
    stub.changes = changes
    with pytest.raises(error):
        await dispatcher.dispatch(ask(conversation_id="c"), stub)
    assert await store.get("c", "stub", "default") is None


async def test_cancel_and_restart_recovery(tmp_path: Path) -> None:
    dispatcher, _, database = await make(tmp_path)
    stub = Stub()
    stub.delay = 5.0
    request = ask()
    running = asyncio.create_task(dispatcher.dispatch(request, stub))
    while not stub.calls:
        await asyncio.sleep(0.01)
    assert dispatcher.cancel(request.request_id)
    with pytest.raises(ExecutionCancelled):
        await running
    await database.run(lambda db: db.execute("UPDATE requests SET status = 'waiting'"))
    await dispatcher.recover_interrupted()
    with pytest.raises(DuplicateRequest, match="execution_unknown"):
        await dispatcher.dispatch(request, stub)


async def test_concurrent_conversations_and_invalid_request(tmp_path: Path) -> None:
    dispatcher, store, _ = await make(tmp_path)
    await asyncio.gather(
        *(dispatcher.dispatch(ask(conversation_id=f"c{i}"), Stub()) for i in range(5))
    )
    record = await store.get("c4", "stub", "default")
    assert record is not None and len(record.messages) == 2
    with pytest.raises(InvalidRequest):
        await dispatcher.dispatch(ask("   "), Stub())


def test_state_transitions() -> None:
    assert can_transition(ExecutionStatus.CREATED, ExecutionStatus.VALIDATED)
    assert not can_transition(ExecutionStatus.CREATED, ExecutionStatus.DISPATCHED)
    assert not can_transition(ExecutionStatus.COMPLETED, ExecutionStatus.CANCELLED)


class StreamingStub(Stub):
    async def stream(self, request: BrowserRequest):
        from browser.contracts.streaming import BrowserStreamEvent

        yield BrowserStreamEvent(type="text.delta", delta="hel")
        yield BrowserStreamEvent(type="text.delta", delta="lo")
        response = BrowserResponse(
            request_id=request.request_id,
            correlation_id=request.correlation_id,
            provider=request.provider,
            text="hello",
            status=ExecutionStatus.COMPLETED,
            finish_reason="stop",
        )
        yield BrowserStreamEvent(type="response.completed", response=response)


async def test_stream_forwards_deltas_and_persists_completed_response(tmp_path: Path) -> None:
    from browser.contracts.streaming import BrowserStreamEvent

    dispatcher, store, _ = await make(tmp_path)
    events = [
        event
        async for event in dispatcher.dispatch_stream(
            ask(conversation_id="stream"), StreamingStub()
        )
    ]
    assert [event.type for event in events] == [
        "text.delta",
        "text.delta",
        "response.completed",
    ]
    assert events[-1].response is not None and events[-1].response.text == "hello"
    record = await store.get("stream", "stub", "default")
    assert record is not None
    assert record.messages[-1].message.content == "hello"
    assert isinstance(events[-1], BrowserStreamEvent)


async def test_stream_without_completion_is_not_persisted(tmp_path: Path) -> None:
    from browser.contracts.streaming import BrowserStreamEvent

    class BrokenStream(StreamingStub):
        async def stream(self, request: BrowserRequest):
            yield BrowserStreamEvent(type="text.delta", delta="partial")

    dispatcher, store, _ = await make(tmp_path)
    with pytest.raises(ResponseIncomplete):
        _ = [
            event
            async for event in dispatcher.dispatch_stream(
                ask(conversation_id="broken"), BrokenStream()
            )
        ]
    assert await store.get("broken", "stub", "default") is None


async def test_stream_cancellation_closes_provider_generator(tmp_path: Path) -> None:
    from browser.contracts.streaming import BrowserStreamEvent

    class WaitingStream(StreamingStub):
        def __init__(self) -> None:
            super().__init__()
            self.started = asyncio.Event()
            self.closed = False

        async def stream(self, request: BrowserRequest):
            try:
                self.started.set()
                yield BrowserStreamEvent(type="text.delta", delta="partial")
                await asyncio.sleep(30)
            finally:
                self.closed = True

    dispatcher, _, _ = await make(tmp_path)
    adapter = WaitingStream()
    request = ask()

    async def consume() -> None:
        async for _ in dispatcher.dispatch_stream(request, adapter):
            pass

    running = asyncio.create_task(consume())
    await adapter.started.wait()
    assert dispatcher.cancel(request.request_id)
    with pytest.raises(ExecutionCancelled):
        await running
    assert adapter.closed


async def test_disconnect_after_persisted_completion_does_not_downgrade_result(
    tmp_path: Path,
) -> None:
    dispatcher, _, _ = await make(tmp_path)
    request = ask()

    async def consume_until_complete() -> None:
        async for event in dispatcher.dispatch_stream(request, StreamingStub()):
            if event.type == "response.completed":
                raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await consume_until_complete()

    replay = [event async for event in dispatcher.dispatch_stream(request, StreamingStub())]
    assert replay[-1].type == "response.completed"
    assert replay[-1].response is not None and replay[-1].response.text == "hello"


# ---- Background Worker ----

def request(**changes: object) -> BrowserRequest:
    values: dict[str, object] = {
        "provider": "mock",
        "messages": (BrowserMessage(role="user", content="secret prompt"),),
    }
    values.update(changes)
    return BrowserRequest.model_validate(values)


def response(item: BrowserRequest, text: str = "done") -> BrowserResponse:
    return BrowserResponse(
        request_id=item.request_id,
        correlation_id=item.correlation_id,
        provider=item.provider,
        text=text,
        status=ExecutionStatus.COMPLETED,
        finish_reason="stop",
    )


async def wait_for(
    worker: BackgroundWorker, request_id: str, expected: BackgroundJobStatus
) -> None:
    for _ in range(200):
        job = await worker.get(request_id)
        if job is not None and job.status is expected:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"job did not reach {expected.value}")


async def make_worker(tmp_path: Path, execute, *, max_attempts: int = 3):
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    cipher = FieldCipher(lambda: Fernet.generate_key().decode("ascii"))
    conversations = ConversationStore(database, cipher)
    return (
        database,
        BackgroundWorker(database, conversations, execute, max_attempts=max_attempts),
    )


async def test_worker_persists_encrypted_request_and_result(tmp_path: Path) -> None:
    async def execute(item: BrowserRequest) -> BrowserResponse:
        return response(item)

    database, worker = await make_worker(tmp_path, execute)
    item = request()
    await worker.enqueue(item)
    payload = await database.run(
        lambda db: db.execute(
            "SELECT payload FROM background_jobs WHERE request_id = ?", (item.request_id,)
        ).fetchone()[0]
    )
    assert "secret prompt" not in payload
    await worker.start()
    await wait_for(worker, item.request_id, BackgroundJobStatus.COMPLETED)
    await worker.stop(1.0)


async def test_duplicate_background_id_rejects_changed_payload(tmp_path: Path) -> None:
    async def execute(item: BrowserRequest) -> BrowserResponse:
        return response(item)

    _, worker = await make_worker(tmp_path, execute)
    item = request()
    await worker.enqueue(item)
    changed = request(
        request_id=item.request_id,
        messages=(BrowserMessage(role="user", content="different"),),
    )
    with pytest.raises(DuplicateRequest):
        await worker.enqueue(changed)


async def test_worker_pauses_for_auth_then_resumes_after_connect(tmp_path: Path) -> None:
    attempts = 0

    async def execute(item: BrowserRequest) -> BrowserResponse:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise AuthenticationRequired("sign in required")
        return response(item, "resumed")

    _, worker = await make_worker(tmp_path, execute)
    item = request()
    await worker.enqueue(item)
    await worker.start()
    await wait_for(worker, item.request_id, BackgroundJobStatus.PAUSED)
    assert await worker.resume_provider("mock") == 1
    await wait_for(worker, item.request_id, BackgroundJobStatus.COMPLETED)
    assert attempts == 2
    await worker.stop(1.0)


async def test_worker_retries_rate_limit_with_persisted_delay(tmp_path: Path) -> None:
    attempts = 0

    async def execute(item: BrowserRequest) -> BrowserResponse:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RateLimited("slow down", retry_after=0.01)
        return response(item)

    _, worker = await make_worker(tmp_path, execute)
    item = request()
    await worker.enqueue(item)
    await worker.start()
    await wait_for(worker, item.request_id, BackgroundJobStatus.COMPLETED)
    job = await worker.get(item.request_id)
    assert job is not None and job.attempts == 1
    assert attempts == 2
    await worker.stop(1.0)


async def test_restart_marks_uncertain_inflight_job(tmp_path: Path) -> None:
    async def execute(item: BrowserRequest) -> BrowserResponse:
        return response(item)

    database, worker = await make_worker(tmp_path, execute)
    item = request()
    await worker.enqueue(item)
    await database.run(
        lambda db: db.execute(
            "UPDATE background_jobs SET status = 'running' WHERE request_id = ?",
            (item.request_id,),
        )
    )
    await database.run(
        lambda db: db.execute(
            "INSERT INTO requests (request_id, correlation_id, provider, fingerprint, status, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'now', 'now')",
            (
                item.request_id,
                item.correlation_id,
                item.provider,
                "f" * 64,
                ExecutionStatus.EXECUTION_UNKNOWN.value,
            ),
        )
    )
    await worker.start()
    job = await worker.get(item.request_id)
    assert job is not None and job.status is BackgroundJobStatus.UNCERTAIN
    await worker.stop(1.0)


async def test_worker_result_is_scoped_to_account(tmp_path: Path) -> None:
    async def execute(item: BrowserRequest) -> BrowserResponse:
        return response(item)

    _, worker = await make_worker(tmp_path, execute)
    item = request()
    await worker.enqueue(item)
    await worker.start()
    await wait_for(worker, item.request_id, BackgroundJobStatus.COMPLETED)
    assert await worker.get(item.request_id, account_id="another") is None
    assert await worker.result(item.request_id, account_id="another") is None
    await worker.stop(1.0)


async def test_existing_database_upgrades_with_worker_and_cooldown_tables(
    tmp_path: Path,
) -> None:
    import sqlite3

    from browser.storage.migrations import MIGRATIONS

    path = tmp_path / "browser.db"
    connection = sqlite3.connect(path)
    try:
        for version, migration in enumerate(MIGRATIONS[:3], start=1):
            connection.executescript(f"BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;")
    finally:
        connection.close()

    database = Database(path)
    await database.initialize()
    tables = await database.run(
        lambda db: {
            row[0]
            for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
    )
    assert {"background_jobs", "provider_cooldowns"} <= tables


async def test_only_explicit_resend_reconciliation_requeues_job(tmp_path: Path) -> None:
    async def execute(item: BrowserRequest) -> BrowserResponse:
        return response(item, "resent")

    database, worker = await make_worker(tmp_path, execute)
    item = request()
    await worker.enqueue(item)
    await database.run(
        lambda db: db.execute(
            "UPDATE background_jobs SET status = 'uncertain' WHERE request_id = ?",
            (item.request_id,),
        )
    )
    await worker.reconcile(item.request_id, "unresolved")
    job = await worker.get(item.request_id)
    assert job is not None and job.status is BackgroundJobStatus.UNCERTAIN

    await worker.reconcile(item.request_id, "resend_allowed")
    job = await worker.get(item.request_id)
    assert job is not None and job.status is BackgroundJobStatus.QUEUED
    await worker.start()
    await wait_for(worker, item.request_id, BackgroundJobStatus.COMPLETED)
    await worker.stop(1.0)


# ---- Capability Registry ----

def test_supported_requires_evidence() -> None:
    registry = CapabilityRegistry()
    with pytest.raises(ConfigurationError):
        registry.register("app", CapabilityDeclaration("streaming", CapabilitySupport.SUPPORTED))


def test_register_get_list_require() -> None:
    registry = CapabilityRegistry()
    ok = CapabilityDeclaration("streaming", CapabilitySupport.SUPPORTED, "doc", "2026-12-15")
    registry.register("app", ok)
    registry.register("app", CapabilityDeclaration("tool_calling", CapabilitySupport.UNKNOWN))
    assert registry.get("APP", "streaming") is ok
    assert len(registry.list("app")) == 2
    assert registry.require("app", "streaming") is ok
    with pytest.raises(UnsupportedCapability):
        registry.require("app", "tool_calling")
    with pytest.raises(UnsupportedCapability):
        registry.require("app", "missing")


def test_duplicate_capability_rejected() -> None:
    registry = CapabilityRegistry()
    item = CapabilityDeclaration("streaming", CapabilitySupport.UNKNOWN)
    registry.register("app", item)
    with pytest.raises(ConfigurationError):
        registry.register("app", item)
    registry.register("app", item, replace=True)


# ---- Step5 ----

def cipher() -> FieldCipher:
    keys: dict[str, str] = {"key": Fernet.generate_key().decode()}
    return FieldCipher(
        lambda: keys["key"],
        lambda: keys.get("previous"),
        lambda new, old: keys.update(key=new, previous=old),
    )


def ask_integrity_check(**extra: object) -> BrowserRequest:
    return BrowserRequest.model_validate(
        {
            "provider": "stub",
            "messages": (BrowserMessage(role="user", content="hi"),),
            **extra,
        }
    )


async def status(database: Database, request_id: str) -> str:
    return await database.run(
        lambda db: db.execute(
            "SELECT status FROM requests WHERE request_id = ?", (request_id,)
        ).fetchone()[0]
    )


class IntegrityStreamingStub(Stub):
    async def stream(self, request: BrowserRequest):
        yield BrowserStreamEvent(type="text.delta", delta="partial")
        await asyncio.sleep(60)


async def test_abandoned_stream_is_not_left_in_flight(tmp_path: Path) -> None:
    dispatcher, _, database = await make(tmp_path)
    request = ask_integrity_check()
    async with contextlib.aclosing(dispatcher.dispatch_stream(request, IntegrityStreamingStub())) as events:
        async for _ in events:
            break
    assert await status(database, request.request_id) == "cancelled"


async def test_key_rotation_keeps_data_readable(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    store = ConversationStore(database, cipher())
    sealed = store.seal("private")
    assert sealed is not None
    await database.run(
        lambda db: db.execute(
            "INSERT INTO requests (request_id, correlation_id, provider, fingerprint, status, "
            "response, created_at, updated_at) VALUES ('r','c','p','f','completed',?,'t','t')",
            (sealed,),
        )
    )
    assert await store.rotate_key() == 1
    stored = await database.run(
        lambda db: db.execute("SELECT response FROM requests").fetchone()[0]
    )
    assert stored != sealed and store.reveal(stored) == "private"
    assert store.reveal(sealed) == "private"


async def test_key_rotation_reencrypts_recovery_request_payload(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    store = ConversationStore(database, cipher())
    request = BrowserRequest(
        provider="chatgpt",
        attachments=("/private/report.txt",),
        messages=(BrowserMessage(role="user", content="Read the report"),),
    )
    await database.run(lambda db: claim(db, request, seal=store.seal))

    before = await database.run(
        lambda db: db.execute(
            "SELECT request_payload FROM requests WHERE request_id = ?",
            (request.request_id,),
        ).fetchone()[0]
    )
    await store.rotate_key()
    after = await database.run(
        lambda db: db.execute(
            "SELECT request_payload FROM requests WHERE request_id = ?",
            (request.request_id,),
        ).fetchone()[0]
    )

    assert before != after
    assert BrowserRequest.model_validate_json(store.reveal(after)) == request


async def test_backup_restore_and_corruption(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    await database.backup(tmp_path / "copy.db")
    database.path.write_bytes(b"not a database" * 100)
    with pytest.raises(StorageError):
        await database.initialize()
    database.path.unlink()
    await database.restore(tmp_path / "copy.db")
    assert await database.check_integrity()


async def test_newer_schema_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "browser.db"
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 999")
    connection.close()
    with pytest.raises(StorageError):
        await Database(path).initialize()


async def test_retention_drops_finished_jobs_only(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()

    def insert_job(db: sqlite3.Connection, name: str, state: str) -> None:
        db.execute(
            "INSERT INTO background_jobs VALUES (?,'p','d','f','x',?,NULL,0,'2000',NULL,"
            "'2000','2000')",
            (name, state),
        )

    async def add_job(name: str, state: str) -> None:
        await database.run(lambda db: insert_job(db, name, state))

    for name, state in (("a", "completed"), ("b", "paused"), ("c", "queued")):
        await add_job(name, state)
    await RetentionManager(database).purge_expired(1)
    left = await database.run(
        lambda db: [r[0] for r in db.execute("SELECT request_id FROM background_jobs ORDER BY 1")]
    )
    assert left == ["b", "c"]


def test_logs_rotate_and_hide_secrets(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "audit.jsonl", max_bytes=1, backups=2)
    for _ in range(4):
        audit.record("event", items=["Bearer abcdefghijklmnop"])
    assert len(list(tmp_path.glob("audit.jsonl*"))) == 3
    assert "abcdefghijklmnop" not in audit.path.read_text()
    path = tmp_path / "browser.jsonl"
    configure_logging(path, "INFO")
    logging.getLogger("browser.x").info(
        "access_token=%s", "topsecretvalue", extra={"correlation_id": "c1"}
    )
    entry = json.loads(path.read_text())
    assert entry["correlation_id"] == "c1" and "topsecretvalue" not in entry["message"]
    assert classify_failure("RATE_LIMITED") == "transient"


async def test_restart_paused_job_resumes_after_reconnect(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    store = ConversationStore(database, cipher())

    async def execute(item: BrowserRequest):
        raise AssertionError("not executed")

    worker = BackgroundWorker(database, store, execute, max_attempts=3)
    request = ask_integrity_check()
    await worker.enqueue(request)

    def crash(db: sqlite3.Connection) -> None:
        db.execute("UPDATE background_jobs SET status = 'running', owner = 'gone:x'")
        db.execute(
            "INSERT INTO requests (request_id, correlation_id, provider, fingerprint, status, "
            "created_at, updated_at) VALUES (?,'c','stub','f','authentication_required','t','t')",
            (request.request_id,),
        )

    await database.run(crash)
    await worker._recover_running_jobs()
    assert await worker.resume_provider("stub") == 1
    job = await worker.get(request.request_id)
    assert job is not None and job.status is BackgroundJobStatus.QUEUED


async def test_failed_connect_is_safe_to_retry() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as http:
        with pytest.raises(ProviderUnavailable):
            async for _ in transport.iter_response(http, SecretStr("t"), {}):
                pass
