"""Browser regression tests: consolidated step 10."""

from datetime import UTC
from datetime import datetime
import pytest
from browser.browser_gateway import BrowserGateway
from browser.browser_methods.input_delivery import BrowserSubmissionReceipt
from browser.config.settings import BrowserSettings
from browser.contracts.capabilities import CapabilitySupport
from browser.contracts.errors import ConfigurationError
from browser.contracts.requests import BrowserMessage
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from browser.provider_adapters.chatgpt.browser_adapter import BrowserChatGPTAdapter
from browser.contracts.capabilities import CAPABILITY_NAMES
from browser.contracts.states import ConnectionStatus
import sqlite3
from browser.conversation_manager.conversation_mapping import load_mappings
from browser.conversation_manager.conversation_mapping import save_mapping
from browser.storage.database import Database
from browser.storage.migrations import MIGRATIONS
from browser.storage.retention import RetentionManager
from browser.provider_adapters.chatgpt.adapter import ChatGPTAdapter
from cryptography.fernet import Fernet
from browser.conversation_manager.conversation_store import ConversationStore
from browser.request_handler.idempotency import claim
from browser.security.field_cipher import FieldCipher
from browser.contracts.providers import ApplicationDescriptor
from browser.registry.application_registry import ApplicationRegistry
import hashlib
import json
from pydantic import ValidationError
from browser.request_handler.idempotency import fingerprint
from browser.config.validation import validate_selection
from browser.provider_adapters import register_builtin_applications
from browser.registry import CapabilityRegistry
from test_browser_step1 import isolated_secret_store, settings



# ---- Browser Mode Gateway ----

async def test_browser_mode_registers_browser_adapter_and_browser_capabilities(tmp_path) -> None:
    gateway = BrowserGateway(BrowserSettings(_env_file=None, browser_data_dir=tmp_path))

    assert isinstance(gateway._adapter_for("chatgpt"), BrowserChatGPTAdapter)

    capabilities = {item.name: item.support for item in gateway.list_capabilities("chatgpt")}
    assert capabilities["text_generation"] is CapabilitySupport.SUPPORTED
    assert capabilities["conversation_continuation"] is CapabilitySupport.SUPPORTED
    assert capabilities["attachments"] is CapabilitySupport.SUPPORTED
    assert capabilities["streaming"] is CapabilitySupport.UNSUPPORTED
    assert capabilities["usage_reporting"] is CapabilitySupport.UNSUPPORTED
    assert capabilities["cancellation"] is CapabilitySupport.UNSUPPORTED


async def test_http_mode_keeps_existing_adapter_and_capabilities(tmp_path) -> None:
    from browser.provider_adapters.chatgpt.adapter import ChatGPTAdapter

    gateway = BrowserGateway(
        BrowserSettings(
            _env_file=None,
            browser_data_dir=tmp_path,
            browser_chatgpt_mode="http",
        )
    )

    assert isinstance(gateway._adapter_for("chatgpt"), ChatGPTAdapter)
    capabilities = {item.name: item.support for item in gateway.list_capabilities("chatgpt")}
    assert capabilities["streaming"] is CapabilitySupport.SUPPORTED


async def test_browser_status_uses_browser_profile_auth_not_oauth(tmp_path) -> None:
    class AuthManagerSpy:
        def has_strategy(self, provider: str) -> bool:
            return provider == "chatgpt"

        def status(self, provider: str) -> None:
            raise AssertionError("Browser mode must not read OAuth status")

    gateway = BrowserGateway(
        BrowserSettings(_env_file=None, browser_data_dir=tmp_path),
        auth_manager=AuthManagerSpy(),
    )

    status = await gateway.get_provider_status("chatgpt")

    assert status["auth"] == "not_connected"
    assert status["integration"]["authenticated"] is False


async def test_browser_disconnect_does_not_disconnect_http_oauth(tmp_path) -> None:
    class AuthManagerSpy:
        disconnected = False

        def has_strategy(self, provider: str) -> bool:
            return provider == "chatgpt"

        async def disconnect(self, provider: str) -> bool:
            self.disconnected = True
            return True

    auth = AuthManagerSpy()
    gateway = BrowserGateway(
        BrowserSettings(_env_file=None, browser_data_dir=tmp_path),
        auth_manager=auth,
    )

    await gateway.disconnect("chatgpt")

    assert auth.disconnected is False


async def test_gateway_exposes_independent_browser_input_and_output(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gateway = BrowserGateway(BrowserSettings(_env_file=None, browser_data_dir=tmp_path))
    gateway._initialized = True
    adapter = gateway._adapter_for("chatgpt")
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="hello"),),
    )
    receipt = BrowserSubmissionReceipt(
        request_id=request.request_id,
        correlation_id=request.correlation_id,
        account_id=request.account_id,
        prompt_sha256="a" * 64,
        attachment_names=(),
        submitted_at=datetime.now(UTC),
        user_message_count_before=0,
        submitted=True,
    )
    response = BrowserResponse(
        request_id=request.request_id,
        correlation_id=request.correlation_id,
        provider="chatgpt",
        text="response",
        status=ExecutionStatus.COMPLETED,
    )
    calls: list[tuple[str, object]] = []

    async def ensure_started(provider: str) -> None:
        calls.append(("start", provider))

    async def send_input(received_request: BrowserRequest) -> BrowserSubmissionReceipt:
        calls.append(("send", received_request))
        return receipt

    async def receive_output(
        received_request: BrowserRequest, received_receipt: BrowserSubmissionReceipt | None
    ) -> BrowserResponse:
        calls.append(("receive", (received_request, received_receipt)))
        return response

    monkeypatch.setattr(gateway, "_ensure_started", ensure_started)
    monkeypatch.setattr(adapter, "send_input", send_input)
    monkeypatch.setattr(adapter, "receive_output", receive_output)

    assert await gateway.send_input(request) == receipt
    assert await gateway.receive_output(request, receipt) == response
    assert calls == [
        ("start", "chatgpt"),
        ("send", request),
        ("start", "chatgpt"),
        ("receive", (request, receipt)),
    ]


async def test_gateway_rejects_independent_io_before_initialization(tmp_path) -> None:
    gateway = BrowserGateway(BrowserSettings(_env_file=None, browser_data_dir=tmp_path))
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="hello"),),
    )

    with pytest.raises(ConfigurationError, match="initialize"):
        await gateway.send_input(request)
    with pytest.raises(ConfigurationError, match="initialize"):
        await gateway.receive_output(request)


# ---- Builtin Applications ----

async def test_chatgpt_and_gemini_registered_and_truthful() -> None:
    gateway = BrowserGateway(BrowserSettings(_env_file=None))
    apps = gateway.application_registry
    assert {d.application_id for d in apps.list()} == {"chatgpt", "gemini"}
    chatgpt_health = await apps.get("chatgpt").health_check()
    gemini_health = await apps.get("gemini").health_check()
    assert chatgpt_health.status is ConnectionStatus.AUTHENTICATION_REQUIRED
    assert gemini_health.status is ConnectionStatus.UNAVAILABLE
    for app_id in ("chatgpt", "gemini"):
        declared = {c.name: c.support for c in gateway.capability_registry.list(app_id)}
        assert set(declared) == set(CAPABILITY_NAMES)
    gemini = gateway.capability_registry.list("gemini")
    assert {c.support for c in gemini} == {CapabilitySupport.UNSUPPORTED}


# ---- Conversation Mapping Account Scope ----

def test_provider_conversation_mappings_are_account_scoped() -> None:
    db = sqlite3.connect(":memory:")
    db.execute(
        """
        CREATE TABLE provider_conversations_scoped (
            conversation_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            account_id TEXT NOT NULL,
            provider_conversation_id TEXT NOT NULL,
            PRIMARY KEY (conversation_id, provider, account_id)
        )
        """
    )

    save_mapping(db, "app-conversation", "chatgpt", "account-a", "remote-a")
    save_mapping(db, "app-conversation", "chatgpt", "account-b", "remote-b")

    assert load_mappings(db, "app-conversation", "account-a") == {"chatgpt": "remote-a"}
    assert load_mappings(db, "app-conversation", "account-b") == {"chatgpt": "remote-b"}
    assert load_mappings(db, "app-conversation", "account-c") == {}

    db.close()


async def test_migration_preserves_existing_provider_conversation_mapping(tmp_path) -> None:
    path = tmp_path / "legacy.db"
    connection = sqlite3.connect(path)
    for version, migration in enumerate(MIGRATIONS[:4], start=1):
        connection.executescript(migration)
        connection.execute(f"PRAGMA user_version = {version}")
    connection.execute(
        "INSERT INTO conversations "
        "(conversation_id, created_at, updated_at, provider, account_id) "
        "VALUES ('app-conversation', 't', 't', 'chatgpt', 'account-a')"
    )
    connection.execute(
        "INSERT INTO provider_conversations "
        "(conversation_id, provider, provider_conversation_id) "
        "VALUES ('app-conversation', 'chatgpt', 'legacy-remote-thread')"
    )
    connection.commit()
    connection.close()

    await Database(path).initialize()

    migrated = sqlite3.connect(path)
    try:
        row = migrated.execute(
            "SELECT provider_conversation_id FROM provider_conversations_scoped "
            "WHERE conversation_id = ? AND provider = ? AND account_id = ?",
            ("app-conversation", "chatgpt", "account-a"),
        ).fetchone()
        assert row == ("legacy-remote-thread",)
    finally:
        migrated.close()


async def test_retention_deletes_scoped_provider_mapping(tmp_path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()

    def seed(db: sqlite3.Connection) -> None:
        db.execute(
            "INSERT INTO conversations "
            "(conversation_id, created_at, updated_at, provider, account_id) "
            "VALUES ('conversation', 't', 't', 'chatgpt', 'account-a')"
        )
        save_mapping(db, "conversation", "chatgpt", "account-a", "remote-thread")

    await database.run(seed)
    assert await RetentionManager(database).delete_conversation("conversation")
    remaining = await database.run(
        lambda db: db.execute("SELECT COUNT(*) FROM provider_conversations_scoped").fetchone()[0]
    )
    assert remaining == 0


# ---- Gateway Config ----

async def test_gateway_instantiates_with_browser_mode_by_default(tmp_path) -> None:
    settings = BrowserSettings(_env_file=None, browser_data_dir=tmp_path)
    gateway = BrowserGateway(settings)

    assert gateway.settings.browser_application == "chatgpt"
    assert gateway.settings.browser_chatgpt_mode == "browser"
    assert isinstance(gateway._adapter_for("chatgpt"), BrowserChatGPTAdapter)


async def test_gateway_preserves_explicit_http_mode(tmp_path) -> None:
    settings = BrowserSettings(
        _env_file=None,
        browser_data_dir=tmp_path,
        browser_chatgpt_mode="http",
    )
    gateway = BrowserGateway(settings)

    assert gateway.settings.browser_chatgpt_mode == "http"
    assert isinstance(gateway._adapter_for("chatgpt"), ChatGPTAdapter)


async def test_gateway_rejects_unknown_application(tmp_path) -> None:
    settings = BrowserSettings(
        _env_file=None,
        browser_data_dir=tmp_path,
        browser_application="nope",
    )
    gateway = BrowserGateway(settings)

    with pytest.raises(ConfigurationError, match="nope"):
        await gateway.initialize()


# ---- Idempotency Request Payload ----

async def test_claim_persists_request_payload_for_reconciliation(tmp_path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    key = Fernet.generate_key().decode("ascii")
    conversations = ConversationStore(database, FieldCipher(lambda: key))
    request = BrowserRequest(
        provider="chatgpt",
        conversation_id="conversation-1",
        account_id="account-1",
        messages=(BrowserMessage(role="user", content="Capture this answer"),),
    )

    await database.run(
        lambda db: claim(
            db,
            request,
            reveal=conversations.reveal,
            seal=conversations.seal,
        )
    )

    payload = await database.run(
        lambda db: db.execute(
            "SELECT request_payload FROM requests WHERE request_id = ?",
            (request.request_id,),
        ).fetchone()[0]
    )
    assert payload != request.model_dump_json()
    restored = BrowserRequest.model_validate_json(conversations.reveal(payload))
    assert restored == request


async def test_claim_requires_a_payload_sealer(tmp_path) -> None:
    import pytest

    from browser.contracts.errors import StorageError

    database = Database(tmp_path / "browser.db")
    await database.initialize()
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="Do not store in plaintext"),),
    )

    with pytest.raises(StorageError, match="retain request payload"):
        await database.run(lambda db: claim(db, request))


# ---- Registry ----

class DummyAdapter:
    async def initialize(self) -> None: ...
    async def health_check(self): ...
    async def connect(self): ...
    async def generate(self, request): ...
    async def close(self) -> None: ...


def test_registers_and_resolves_adapter() -> None:
    registry = ApplicationRegistry()
    adapter = DummyAdapter()
    registry.register(ApplicationDescriptor("mock_app", "Mock"), adapter)
    assert registry.get("MOCK_APP") is adapter
    assert registry.descriptor("mock_app").display_name == "Mock"


def test_rejects_duplicate_ids_unless_replace() -> None:
    registry = ApplicationRegistry()
    descriptor = ApplicationDescriptor("mock_app", "Mock")
    registry.register(descriptor, DummyAdapter())
    with pytest.raises(ConfigurationError):
        registry.register(descriptor, DummyAdapter())
    replacement = DummyAdapter()
    registry.register(descriptor, replacement, replace=True)
    assert registry.get("mock_app") is replacement


def test_unknown_application() -> None:
    with pytest.raises(ConfigurationError):
        ApplicationRegistry().get("missing")


def test_rejects_invalid_adapter() -> None:
    with pytest.raises(ConfigurationError):
        ApplicationRegistry().register(ApplicationDescriptor("bad", "Bad"), object())


# ---- Request Attachments ----

def test_request_normalizes_attachment_paths() -> None:
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="Summarize these files"),),
        attachments=("  /tmp/report.txt ", "/tmp/image.png"),
    )

    assert request.attachments == ("/tmp/report.txt", "/tmp/image.png")


@pytest.mark.parametrize("attachments", [("",), ("  ",)])
def test_request_rejects_blank_attachment_paths(attachments: tuple[str, ...]) -> None:
    with pytest.raises(ValidationError, match="Attachment paths"):
        BrowserRequest(
            provider="chatgpt",
            messages=(BrowserMessage(role="user", content="Read the file"),),
            attachments=attachments,
        )


def test_request_fingerprint_includes_attachment_paths() -> None:
    first = BrowserRequest(
        request_id="same-request",
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="Read file"),),
        attachments=("/tmp/first.txt",),
    )
    second = first.model_copy(update={"attachments": ("/tmp/second.txt",)})

    assert fingerprint(first) != fingerprint(second)


def test_empty_attachments_preserve_legacy_fingerprint() -> None:
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="Read file"),),
    )
    legacy_data = request.model_dump(
        mode="json",
        include={
            "correlation_id",
            "provider",
            "model",
            "conversation_id",
            "account_id",
            "messages",
            "output_requirements",
            "timeout_seconds",
        },
    )

    expected = hashlib.sha256(json.dumps(legacy_data, sort_keys=True).encode()).hexdigest()
    assert fingerprint(request) == expected


# ---- Validation ----

def test_application_selection() -> None:
    apps = ApplicationRegistry()
    register_builtin_applications(apps, CapabilityRegistry())
    validate_selection(BrowserSettings(_env_file=None), apps)
    with pytest.raises(ConfigurationError):
        validate_selection(BrowserSettings(_env_file=None, browser_application="nope"), apps)
