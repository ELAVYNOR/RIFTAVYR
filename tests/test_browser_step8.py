"""Browser regression tests: consolidated step 8."""

from browser.contracts.requests import BrowserMessage
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from browser.conversation_manager.conversation_store import ConversationStore
from browser.recovery.reconciliation import Reconciler
from browser.recovery.reconciliation import UnresolvedRequest
from browser.request_handler.idempotency import claim
from browser.storage.database import Database
import asyncio
from pathlib import Path
import pytest
from browser.contracts.errors import AuthenticationRequired
from browser.contracts.errors import BrowserProcessError
from browser.contracts.errors import DuplicateRequest
from browser.contracts.errors import ExecutionUnknown
from browser.contracts.errors import ProviderError
from browser.contracts.errors import ProviderUnavailable
from browser.contracts.errors import RateLimited
from browser.contracts.providers import ProviderHealth
from browser.contracts.states import ConnectionStatus
from browser.health_monitor.compatibility_health import CompatibilityHealth
from browser.health_monitor.provider_health import ProviderHealthMonitor
from browser.recovery.checkpoint_store import trail
from browser.recovery.recovery_controller import RecoveryController
from browser.request_handler.dispatcher import Dispatcher
from browser.scheduler.backpressure import ProviderGate
from browser.scheduler.queue import RequestQueue
from browser.scheduler.retry_policy import RetryPolicy
from browser.scheduler.retry_policy import parse_retry_after
from browser.scheduler.scheduler import Scheduler
from browser.browser_manager.profile_manager import ProfileManager
from browser.contracts.errors import ProfileLocked
from pydantic import ValidationError
from browser.config.settings import BrowserSettings
import os
import subprocess
import sys
from browser.config import settings as module
import sqlite3
from datetime import UTC
from datetime import datetime
from browser.browser_methods.input_delivery import BrowserSubmissionReceipt
from browser.contracts.errors import StorageError
from browser.storage.migrations import MIGRATIONS
from browser.storage.submission_store import SubmissionStore
from test_browser_step1 import isolated_secret_store, settings



# ---- Reconciliation Browser Capture ----

class RecoveredBrowserAdapter:
    def __init__(self, response: BrowserResponse) -> None:
        self.response = response
        self.received_request: BrowserRequest | None = None

    async def lookup_response(self, request: BrowserRequest) -> BrowserResponse:
        self.received_request = request
        return self.response


async def test_reconciliation_persists_response_and_conversation_turn(tmp_path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    conversations = ConversationStore(database)
    request = BrowserRequest(
        provider="chatgpt",
        conversation_id="app-conversation",
        account_id="account-1",
        messages=(BrowserMessage(role="user", content="Follow-up prompt"),),
    )
    previous_request = BrowserRequest(
        provider="chatgpt",
        conversation_id="app-conversation",
        account_id="account-1",
        messages=(BrowserMessage(role="user", content="Original prompt"),),
    )
    previous_response = BrowserResponse(
        request_id=previous_request.request_id,
        correlation_id=previous_request.correlation_id,
        provider="chatgpt",
        text="Original answer",
        status=ExecutionStatus.COMPLETED,
        metadata={"provider_conversation_id": "remote-thread"},
    )
    response = BrowserResponse(
        request_id=request.request_id,
        correlation_id=request.correlation_id,
        provider="chatgpt",
        text="Recovered complete answer",
        status=ExecutionStatus.COMPLETED,
        metadata={"provider_conversation_id": "remote-thread"},
    )

    await database.run(
        lambda db: claim(
            db,
            request,
            reveal=conversations.reveal,
            seal=conversations.seal,
        )
    )

    await database.run(lambda db: conversations.append(db, previous_request, previous_response))
    await database.run(
        lambda db: db.execute(
            "UPDATE requests SET status = ? WHERE request_id = ?",
            (ExecutionStatus.EXECUTION_UNKNOWN.value, request.request_id),
        )
    )

    adapter = RecoveredBrowserAdapter(response)
    reconciler = Reconciler(database, conversations)
    unresolved = UnresolvedRequest(
        request.request_id,
        request.correlation_id,
        request.provider,
        ExecutionStatus.EXECUTION_UNKNOWN,
    )

    assert await reconciler.reconcile(unresolved, adapter, allow_resend=False) == "completed"
    assert adapter.received_request is not None
    assert [message.content for message in adapter.received_request.messages] == [
        "Original prompt",
        "Original answer",
        "Follow-up prompt",
    ]
    assert adapter.received_request.metadata["provider_conversation_id"] == "remote-thread"
    stored = await conversations.get("app-conversation", "chatgpt", "account-1")
    assert stored is not None
    assert [item.message.content for item in stored.messages] == [
        "Original prompt",
        "Original answer",
        "Follow-up prompt",
        "Recovered complete answer",
    ]
    assert stored.provider_conversation_ids["chatgpt"] == "remote-thread"


# ---- Scheduler ----

class Stub:
    def __init__(self, *errors: Exception) -> None:
        self.errors = list(errors)
        self.calls = 0
        self.starts = 0
        self.hold = asyncio.Event()
        self.hold.set()

    async def initialize(self) -> None:
        self.starts += 1

    async def close(self) -> None:
        return None

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(True, None, ConnectionStatus.CONNECTED)

    async def connect(self) -> ConnectionStatus:
        return ConnectionStatus.CONNECTED

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        self.calls += 1
        await self.hold.wait()
        if self.errors:
            raise self.errors.pop(0)
        return BrowserResponse(
            request_id=request.request_id,
            correlation_id=request.correlation_id,
            provider=request.provider,
            text="ok",
            status=ExecutionStatus.COMPLETED,
        )


def ask(provider: str = "stub") -> BrowserRequest:
    return BrowserRequest(provider=provider, messages=(BrowserMessage(role="user", content="hi"),))


async def make(tmp_path: Path) -> tuple[Scheduler, Dispatcher, Database]:
    database = Database(tmp_path / "db" / "browser.db")
    await database.initialize()
    dispatcher = Dispatcher(database, ConversationStore(database))
    scheduler = Scheduler(
        dispatcher,
        RequestQueue(),
        ProviderGate(),
        RetryPolicy(3, 0.001, 0.05),
        ProviderHealthMonitor(),
        CompatibilityHealth(),
        RecoveryController(),
        database,
    )
    return scheduler, dispatcher, database


def test_retry_after_and_backoff() -> None:
    assert parse_retry_after("7") == 7.0
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0
    assert parse_retry_after("soon") is None
    policy = RetryPolicy(5, 1.0, 10.0, jitter=lambda low, high: high)
    assert [policy.delay(n) for n in (1, 2, 3, 6)] == [1.0, 2.0, 4.0, 10.0]
    assert policy.delay(1, 7.0) == 7.0


async def test_retries_then_succeeds_and_keeps_checkpoints(tmp_path: Path) -> None:
    scheduler, _, database = await make(tmp_path)
    stub = Stub(RateLimited("x", retry_after=0.01), ProviderUnavailable("x"))
    request = ask()
    assert (await scheduler.submit(request, stub)).text == "ok"
    assert stub.calls == 3
    history = await database.run(lambda db: trail(db, request.request_id))
    assert history[-1] is ExecutionStatus.COMPLETED


async def test_retry_exhaustion_long_wait_and_non_retryable(tmp_path: Path) -> None:
    scheduler, _, _ = await make(tmp_path)
    stub = Stub(*(ProviderUnavailable("x") for _ in range(5)))
    with pytest.raises(ProviderUnavailable):
        await scheduler.submit(ask(), stub)
    assert stub.calls == 3
    for error in (ProviderError("x"), ExecutionUnknown("x")):
        stub = Stub(error)
        with pytest.raises(type(error)):
            await scheduler.submit(ask(), stub)
        assert stub.calls == 1
    stub = Stub(RateLimited("x", retry_after=3600))
    with pytest.raises(RateLimited):
        await scheduler.submit(ask(), stub)
    with pytest.raises(RateLimited):
        await scheduler.submit(ask(), stub)
    assert stub.calls == 1
    assert (await scheduler.submit(ask("other"), Stub())).text == "ok"


async def test_authentication_pauses_provider(tmp_path: Path) -> None:
    scheduler, _, _ = await make(tmp_path)
    stub = Stub(AuthenticationRequired("expired"))
    for _ in range(2):
        with pytest.raises(AuthenticationRequired):
            await scheduler.submit(ask(), stub)
    assert stub.calls == 1


async def test_requests_run_without_caps(tmp_path: Path) -> None:
    scheduler, _, _ = await make(tmp_path)
    stub = Stub()
    stub.hold.clear()
    tasks = [asyncio.create_task(scheduler.submit(ask(), stub)) for _ in range(5)]
    while stub.calls < 5:
        await asyncio.sleep(0.01)
    assert scheduler.queue.state("stub").running == 5
    stub.hold.set()
    assert len(await asyncio.gather(*tasks)) == 5


async def test_browser_crash_restarts_without_resending(tmp_path: Path) -> None:
    scheduler, _, _ = await make(tmp_path)
    stub = Stub(BrowserProcessError("crashed"))
    request = ask()
    with pytest.raises(BrowserProcessError):
        await scheduler.submit(request, stub)
    assert (stub.calls, stub.starts) == (1, 1)
    with pytest.raises(DuplicateRequest):
        await scheduler.submit(request, stub)


async def test_shutdown_then_reconcile(tmp_path: Path) -> None:
    scheduler, _, database = await make(tmp_path)
    stub = Stub()
    stub.hold.clear()
    request = ask()
    running = asyncio.create_task(scheduler.submit(request, stub))
    while not stub.calls:
        await asyncio.sleep(0.01)
    await scheduler.close(0.05)
    with pytest.raises(ExecutionUnknown):
        await running
    reconciler = Reconciler(database, ConversationStore(database))
    entry = await reconciler.find(request.request_id)
    assert entry is not None and entry.status is ExecutionStatus.EXECUTION_UNKNOWN
    assert await reconciler.reconcile(entry, stub, allow_resend=False) == "unresolved"
    assert await reconciler.reconcile(entry, stub, allow_resend=True) == "resend_allowed"
    scheduler.open()
    changed = request.model_copy(
        update={"messages": (BrowserMessage(role="user", content="different payload"),)}
    )
    with pytest.raises(DuplicateRequest):
        await scheduler.submit(changed, stub)
    stub.hold.set()
    assert (await scheduler.submit(request, stub)).text == "ok"


async def test_recovery_ignores_live_owner(tmp_path: Path) -> None:
    scheduler, _, database = await make(tmp_path)
    stub = Stub()
    stub.hold.clear()
    running = asyncio.create_task(scheduler.submit(ask(), stub))
    while not stub.calls:
        await asyncio.sleep(0.01)
    await Dispatcher(database, ConversationStore(database)).recover_interrupted()
    stub.hold.set()
    assert (await running).text == "ok"


async def test_streaming_retries_only_before_first_delta(tmp_path: Path) -> None:
    from browser.contracts.streaming import BrowserStreamEvent

    class StreamingStub(Stub):
        def __init__(self, fail_first: bool = False, fail_after_delta: bool = False) -> None:
            super().__init__()
            self.fail_first = fail_first
            self.fail_after_delta = fail_after_delta

        async def stream(self, request: BrowserRequest):
            self.calls += 1
            if self.fail_first:
                self.fail_first = False
                raise ProviderUnavailable("temporary before output")
            yield BrowserStreamEvent(type="text.delta", delta="ok")
            if self.fail_after_delta:
                raise ProviderUnavailable("connection dropped after output")
            yield BrowserStreamEvent(
                type="response.completed",
                response=BrowserResponse(
                    request_id=request.request_id,
                    correlation_id=request.correlation_id,
                    provider=request.provider,
                    text="ok",
                    status=ExecutionStatus.COMPLETED,
                    finish_reason="stop",
                ),
            )

    scheduler, _, _ = await make(tmp_path)
    before_output = StreamingStub(fail_first=True)
    events = [event async for event in scheduler.stream(ask(), before_output)]
    assert before_output.calls == 2
    assert [event.type for event in events] == ["text.delta", "response.completed"]

    after_output = StreamingStub(fail_after_delta=True)
    with pytest.raises(ExecutionUnknown):
        _ = [event async for event in scheduler.stream(ask(), after_output)]
    assert after_output.calls == 1


async def test_provider_retry_after_survives_scheduler_restart(tmp_path: Path) -> None:
    scheduler, _, database = await make(tmp_path)
    first = Stub(RateLimited("slow down", retry_after=60.0))
    with pytest.raises(RateLimited):
        await scheduler.submit(ask(), first)
    assert first.calls == 1

    restarted = Scheduler(
        Dispatcher(database, ConversationStore(database)),
        RequestQueue(),
        ProviderGate(),
        RetryPolicy(3, 0.001, 0.05),
        ProviderHealthMonitor(),
        CompatibilityHealth(),
        RecoveryController(),
        database,
    )
    second = Stub()
    with pytest.raises(RateLimited) as error:
        await restarted.submit(ask(), second)
    assert second.calls == 0
    assert error.value.retry_after is not None and error.value.retry_after > 0


async def test_non_retryable_rate_limit_is_not_retried_or_cooled_down(tmp_path: Path) -> None:
    scheduler, _, _ = await make(tmp_path)
    stub = Stub(RateLimited("subscription usage limit reached", retryable=False))
    with pytest.raises(RateLimited):
        await scheduler.submit(ask(), stub)
    assert stub.calls == 1
    assert scheduler._gate.remaining("stub") == 0


# ---- Profiles ----

def test_profiles_are_separated_by_application(tmp_path: Path) -> None:
    manager = ProfileManager(tmp_path)
    chatgpt = manager.prepare("chatgpt")
    gemini = manager.prepare("gemini")
    assert chatgpt != gemini
    assert chatgpt.exists() and gemini.exists()


def test_profile_rejects_path_traversal(tmp_path: Path) -> None:
    manager = ProfileManager(tmp_path)
    path = manager.profile_path("../outside")
    assert manager.root in path.parents
    with pytest.raises(ValueError):
        manager.profile_path("..")


def test_profile_lock_prevents_second_owner(tmp_path: Path) -> None:
    manager = ProfileManager(tmp_path)
    fd = manager.acquire_lock("chatgpt")
    try:
        with pytest.raises(ProfileLocked):
            manager.acquire_lock("chatgpt")
    finally:
        manager.release_lock("chatgpt", fd=fd)


def test_stale_lock_is_reclaimed(tmp_path: Path) -> None:
    manager = ProfileManager(tmp_path)
    manager.prepare("chatgpt")
    manager.lock_path("chatgpt").write_text("999999999")
    fd = manager.acquire_lock("chatgpt")
    manager.release_lock("chatgpt", fd=fd)
    assert not manager.lock_path("chatgpt").exists()


def test_temporary_profiles_are_private_removed_and_swept(tmp_path: Path) -> None:
    import os

    manager = ProfileManager(tmp_path)
    path = manager.create_temporary()
    assert path.parent == manager.temporary_root
    if os.name == "posix":
        assert (path.stat().st_mode & 0o777) == 0o700
        assert (manager.temporary_root.stat().st_mode & 0o777) == 0o700
    manager.remove_temporary(path)
    assert not path.exists()
    with pytest.raises(ValueError):
        manager.remove_temporary(tmp_path)
    orphan = manager.temporary_root / "99999999-dead"
    orphan.mkdir(parents=True)
    live = manager.create_temporary()
    assert manager.sweep_orphaned_temporary() == 1
    assert not orphan.exists() and live.exists()


def test_prepare_restricts_every_directory_level(tmp_path: Path) -> None:
    import os

    manager = ProfileManager(tmp_path)
    path = manager.prepare("app", "acct")
    if os.name == "posix":
        for directory in (manager.root, path.parent, path):
            assert (directory.stat().st_mode & 0o777) == 0o700


def test_delete_account_removes_profile_but_not_neighbours(tmp_path: Path) -> None:
    manager = ProfileManager(tmp_path)
    mine, other = manager.prepare("app", "a"), manager.prepare("app", "b")
    (mine / "Cookies").write_text("x")
    assert manager.delete_account("app", "a") is True
    assert not mine.exists() and other.exists()
    assert manager.delete_account("app", "a") is False


def test_delete_account_refuses_while_locked(tmp_path: Path) -> None:
    manager = ProfileManager(tmp_path)
    fd = manager.acquire_lock("app", "a")
    with pytest.raises(ProfileLocked):
        manager.delete_account("app", "a")
    manager.release_lock("app", "a", fd)
    assert manager.delete_account("app", "a") is True


def test_unsafe_account_ids_do_not_collide_with_sanitized_names(tmp_path: Path) -> None:
    manager = ProfileManager(tmp_path)
    assert manager.profile_path("app", "a/b") != manager.profile_path("app", "a_b")
    assert manager.profile_path("app", "a_b").name == "a_b"


def test_release_lock_does_not_remove_a_replacement_lock(tmp_path: Path) -> None:
    manager = ProfileManager(tmp_path)
    fd = manager.acquire_lock("app", "account")
    lock = manager.lock_path("app", "account")
    lock.unlink()
    lock.write_text("999999999")
    manager.release_lock("app", "account", fd)
    assert lock.read_text() == "999999999"


# ---- Settings ----

def test_settings_default_application() -> None:
    settings = BrowserSettings(_env_file=None)
    assert settings.browser_application == "chatgpt"
    assert settings.browser_chatgpt_mode == "browser"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("browser", "browser"),
        ("http", "http"),
        (" BROWSER ", "browser"),
        (" HTTP ", "http"),
    ],
)
def test_settings_accepts_chatgpt_execution_modes(value: str, expected: str) -> None:
    settings = BrowserSettings(_env_file=None, browser_chatgpt_mode=value)
    assert settings.browser_chatgpt_mode == expected


@pytest.mark.parametrize("value", ["", "api", "playwright", "codex", "unknown"])
def test_settings_rejects_unknown_chatgpt_execution_modes(value: str) -> None:
    with pytest.raises(ValidationError):
        BrowserSettings(_env_file=None, browser_chatgpt_mode=value)


def test_settings_reads_chatgpt_mode_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BROWSER_CHATGPT_MODE", "http")
    settings = BrowserSettings(_env_file=None)
    assert settings.browser_chatgpt_mode == "http"


def test_settings_browser_mode_is_environment_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BROWSER_CHATGPT_MODE", raising=False)
    settings = BrowserSettings(_env_file=None)
    assert settings.browser_chatgpt_mode == "browser"


def test_settings_reject_invalid_log_level() -> None:
    with pytest.raises(ValidationError):
        BrowserSettings(_env_file=None, browser_log_level="VERBOSE")


def test_settings_reject_backoff_max_below_base() -> None:
    with pytest.raises(ValidationError):
        BrowserSettings(
            _env_file=None,
            browser_backoff_base_seconds=5.0,
            browser_backoff_max_seconds=1.0,
        )


def test_settings_reject_empty_application_and_agent_name() -> None:
    with pytest.raises(ValidationError):
        BrowserSettings(_env_file=None, browser_application="  ")
    with pytest.raises(ValidationError):
        BrowserSettings(_env_file=None, browser_chatgpt_agent_name=" ")


def test_settings_reject_invalid_numeric_and_bool_values() -> None:
    with pytest.raises(ValidationError):
        BrowserSettings(_env_file=None, browser_max_attempts=0)
    with pytest.raises(ValidationError):
        BrowserSettings(_env_file=None, browser_headless="maybe")


def test_settings_data_dir_must_not_be_a_file(tmp_path) -> None:
    file = tmp_path / "f"
    file.write_text("x")
    with pytest.raises(ValidationError):
        BrowserSettings(_env_file=None, browser_data_dir=file)


def test_settings_data_dir_is_absolute_and_blank_model_is_none(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    settings = BrowserSettings(_env_file=None, browser_data_dir="rel", browser_model=" ")
    assert settings.browser_data_dir == (tmp_path / "rel").resolve()
    assert settings.browser_model is None


def test_settings_read_environment(monkeypatch) -> None:
    monkeypatch.setenv("BROWSER_APPLICATION", " Gemini ")
    monkeypatch.setenv("BROWSER_LOG_LEVEL", "debug")
    settings = BrowserSettings(_env_file=None)
    assert (settings.browser_application, settings.browser_log_level) == ("gemini", "DEBUG")


# ---- Settings Paths ----

def test_defaults_do_not_depend_on_working_directory(tmp_path: Path) -> None:
    code = (
        "from browser.config.settings import BrowserSettings;"
        "s=BrowserSettings(_env_file=None);print(s.browser_data_dir)"
    )
    env = {key: value for key, value in os.environ.items() if key != "BROWSER_DATA_DIR"}
    env["PYTHONPATH"] = str(module.PACKAGE_ROOT.parent)
    outputs = {
        subprocess.run(
            [sys.executable, "-c", code],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        for cwd in (tmp_path, Path("/"))
    }
    assert len(outputs) == 1 and Path(outputs.pop()).is_absolute()


def test_nested_env_override_is_ignored(monkeypatch, tmp_path: Path) -> None:
    target = tmp_path / "custom.env"
    monkeypatch.setenv("BROWSER_ENV_FILE", str(target))
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
    assert module.default_env_file() == tmp_path / ".env"


# ---- Submission Store ----

def make_receipt(
    *,
    request_id: str = "request-1",
    correlation_id: str = "correlation-1",
    prompt_sha256: str = "a" * 64,
    attachment_names: tuple[str, ...] = ("report.txt",),
    user_message_count_before: int = 2,
    provider_user_message_id: str | None = None,
) -> BrowserSubmissionReceipt:
    return BrowserSubmissionReceipt(
        request_id=request_id,
        correlation_id=correlation_id,
        account_id="default",
        prompt_sha256=prompt_sha256,
        attachment_names=attachment_names,
        submitted_at=datetime.now(UTC),
        user_message_count_before=user_message_count_before,
        submitted=True,
        provider_user_message_id=provider_user_message_id,
    )


@pytest.mark.asyncio
async def test_existing_database_migrates_submission_receipt_schema(tmp_path: Path) -> None:
    database_path = tmp_path / "browser.db"
    connection = sqlite3.connect(database_path)
    for version, migration in enumerate(MIGRATIONS[:-1], start=1):
        connection.executescript(f"BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;")
    connection.close()

    await Database(database_path).initialize()

    connection = sqlite3.connect(database_path)
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        receipt_table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name = 'browser_submission_receipts'"
        ).fetchone()
    finally:
        connection.close()
    assert version == len(MIGRATIONS)
    assert receipt_table == ("browser_submission_receipts",)


@pytest.mark.asyncio
async def test_submission_receipt_survives_store_recreation(tmp_path: Path) -> None:
    database_path = tmp_path / "browser.db"
    database = Database(database_path)
    await database.initialize()
    receipt = make_receipt(provider_user_message_id="msg-123")
    await SubmissionStore(database).save(
        receipt,
        conversation_key="conversation-1",
        provider_conversation_id="remote-1",
    )

    restored = await SubmissionStore(Database(database_path)).get("request-1")

    assert restored is not None
    assert restored.receipt == receipt
    assert restored.conversation_key == "conversation-1"
    assert restored.provider_conversation_id == "remote-1"
    assert restored.state == "submitted"
    assert restored.receipt.provider_user_message_id == "msg-123"


@pytest.mark.asyncio
async def test_submission_receipt_rejects_request_id_reuse(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    store = SubmissionStore(database)
    await store.save(
        make_receipt(),
        conversation_key="conversation-1",
        provider_conversation_id=None,
    )

    with pytest.raises(StorageError, match="different browser task"):
        await store.save(
            make_receipt(correlation_id="different-correlation"),
            conversation_key="conversation-1",
            provider_conversation_id=None,
        )


@pytest.mark.asyncio
async def test_submission_completion_is_durable_and_idempotent(tmp_path: Path) -> None:
    database_path = tmp_path / "browser.db"
    database = Database(database_path)
    await database.initialize()
    store = SubmissionStore(database)
    await store.save(
        make_receipt(),
        conversation_key="conversation-1",
        provider_conversation_id="remote-1",
    )

    await store.mark_completed(
        "request-1",
        response_sha256="b" * 64,
        response_character_count=42,
    )
    first = await SubmissionStore(Database(database_path)).get("request-1")
    await store.mark_completed(
        "request-1",
        response_sha256="b" * 64,
        response_character_count=42,
    )
    second = await store.get("request-1")

    assert first is not None and second is not None
    assert first.state == second.state == "completed"
    assert first.response_sha256 == second.response_sha256 == "b" * 64
    assert first.response_character_count == second.response_character_count == 42
    assert first.completed_at == second.completed_at


@pytest.mark.asyncio
async def test_completion_requires_a_matching_confirmed_receipt(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    store = SubmissionStore(database)

    with pytest.raises(StorageError, match="confirmed submission receipt"):
        await store.mark_completed(
            "missing-request",
            response_sha256="b" * 64,
            response_character_count=42,
        )


@pytest.mark.asyncio
async def test_completion_rejects_conflicting_response_metadata(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    store = SubmissionStore(database)
    await store.save(
        make_receipt(),
        conversation_key="conversation-1",
        provider_conversation_id=None,
    )
    await store.mark_completed(
        "request-1",
        response_sha256="b" * 64,
        response_character_count=42,
    )

    with pytest.raises(StorageError, match="does not match stored receipt"):
        await store.mark_completed(
            "request-1",
            response_sha256="c" * 64,
            response_character_count=42,
        )
