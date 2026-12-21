"""Browser regression tests: consolidated step 4."""
from __future__ import annotations

import hashlib
from datetime import UTC
from datetime import datetime
from typing import Any
import pytest
from browser.browser_methods.input_delivery import BrowserSubmissionReceipt
from browser.contracts.errors import AuthenticationRequired
from browser.contracts.errors import ConfigurationError
from browser.contracts.errors import ExecutionTimeout
from browser.contracts.errors import RateLimited
from browser.contracts.errors import ResponseIncomplete
from browser.contracts.errors import ResponseInvalid
from browser.contracts.providers import ProviderHealth
from browser.contracts.requests import BrowserMessage
from browser.contracts.requests import BrowserRequest
from browser.contracts.states import ConnectionStatus
from browser.contracts.states import ExecutionStatus
from browser.provider_adapters.chatgpt.browser_adapter import BrowserChatGPTAdapter
from browser.provider_adapters.chatgpt.browser_adapter import BrowserInteractionResult
from pathlib import Path
from browser.browser_methods.input_delivery import InputDelivery
from browser.contracts.errors import AttachmentInvalid
from typing import cast
from playwright.async_api import Page
from browser.browser_methods.output_capture import OutputCapture
from test_browser_step1 import isolated_secret_store, settings



# ---- Browser Adapter ----

class FakeChatGPTBrowserClient:
    def __init__(self) -> None:
        self.initialized = False
        self.closed = False
        self.connected = False
        self.result = BrowserInteractionResult(
            text="Captured answer",
            provider_conversation_id="chatgpt-thread-123",
            model="ChatGPT website selected model",
            finish_reason="stop",
            metadata={
                "capture_source": "chatgpt_ui",
                "response_completed": True,
                "response_sha256": hashlib.sha256(b"Captured answer").hexdigest(),
                "response_character_count": len("Captured answer"),
            },
        )
        self.received_request: BrowserRequest | None = None
        self.error: Exception | None = None
        self.lookup_result: BrowserInteractionResult | None = None
        self.lookup_calls: list[BrowserRequest] = []
        self.sent_inputs: list[BrowserRequest] = []
        self.received_outputs: list[tuple[BrowserRequest, BrowserSubmissionReceipt | None]] = []
        self.receipt = BrowserSubmissionReceipt(
            request_id="request-id",
            correlation_id="correlation-id",
            account_id="default",
            prompt_sha256="a" * 64,
            attachment_names=(),
            submitted_at=datetime.now(UTC),
            user_message_count_before=0,
            submitted=True,
        )

    async def initialize(self) -> None:
        self.initialized = True

    async def health_check(self) -> ProviderHealth:
        if self.connected:
            return ProviderHealth(True, None, ConnectionStatus.CONNECTED)
        return ProviderHealth(
            False,
            "ChatGPT website login is required",
            ConnectionStatus.AUTHENTICATION_REQUIRED,
        )

    def integration_status(self) -> dict[str, Any]:
        return {"configured": True, "authenticated": self.connected}

    async def connect(self) -> ConnectionStatus:
        self.connected = True
        return ConnectionStatus.CONNECTED

    async def submit_and_capture(self, request: BrowserRequest) -> BrowserInteractionResult:
        self.received_request = request
        if self.error is not None:
            raise self.error
        return self.result

    async def lookup_response(self, request: BrowserRequest) -> BrowserInteractionResult | None:
        self.lookup_calls.append(request)
        return self.lookup_result

    async def send_input(self, request: BrowserRequest) -> BrowserSubmissionReceipt:
        self.sent_inputs.append(request)
        return self.receipt

    async def receive_output(
        self, request: BrowserRequest, receipt: BrowserSubmissionReceipt | None = None
    ) -> BrowserInteractionResult:
        self.received_outputs.append((request, receipt))
        return self.result

    async def close(self) -> None:
        self.closed = True


def make_request(**overrides: Any) -> BrowserRequest:
    values: dict[str, Any] = {
        "provider": "chatgpt",
        "messages": (
            BrowserMessage(role="system", content="Be concise."),
            BrowserMessage(role="user", content="Explain browser automation."),
        ),
    }
    values.update(overrides)
    return BrowserRequest(**values)


@pytest.fixture
def client() -> FakeChatGPTBrowserClient:
    return FakeChatGPTBrowserClient()


@pytest.fixture
def adapter(client: FakeChatGPTBrowserClient) -> BrowserChatGPTAdapter:
    return BrowserChatGPTAdapter(client)


async def test_initialize_delegates_to_browser_client(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    assert client.initialized is True


async def test_health_check_requires_authentication_before_initialization(
    adapter: BrowserChatGPTAdapter,
) -> None:
    health = await adapter.health_check()
    assert health.available is False
    assert health.status is ConnectionStatus.AUTHENTICATION_REQUIRED


async def test_health_check_delegates_after_initialization(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    health = await adapter.health_check()
    assert health.status is ConnectionStatus.AUTHENTICATION_REQUIRED
    assert "login" in (health.detail or "")


async def test_connect_delegates_to_browser_client(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    status = await adapter.connect()
    assert status is ConnectionStatus.CONNECTED
    assert client.initialized is True
    assert client.connected is True


async def test_generate_maps_captured_answer_to_browser_response(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    request = make_request(model="requested-model")

    response = await adapter.generate(request)

    assert client.received_request is request
    assert response.request_id == request.request_id
    assert response.correlation_id == request.correlation_id
    assert response.provider == "chatgpt"
    assert response.text == "Captured answer"
    assert response.status is ExecutionStatus.COMPLETED
    assert response.finish_reason == "stop"
    assert response.input_tokens is None
    assert response.output_tokens is None
    assert response.cost_usd is None
    assert response.metadata["execution_mode"] == "browser"
    assert response.metadata["provider_conversation_id"] == "chatgpt-thread-123"
    assert response.metadata["model"] == "ChatGPT website selected model"
    assert response.metadata["capture_source"] == "chatgpt_ui"


async def test_generate_requires_initialization(
    adapter: BrowserChatGPTAdapter,
) -> None:
    with pytest.raises(ConfigurationError, match="initialize"):
        await adapter.generate(make_request())


async def test_generate_rejects_non_chatgpt_provider(
    adapter: BrowserChatGPTAdapter,
) -> None:
    await adapter.initialize()
    with pytest.raises(ConfigurationError, match="cannot handle provider"):
        await adapter.generate(make_request(provider="gemini"))


async def test_generate_requires_final_user_message(
    adapter: BrowserChatGPTAdapter,
) -> None:
    await adapter.initialize()
    request = make_request(messages=(BrowserMessage(role="assistant", content="Previous answer"),))
    with pytest.raises(ConfigurationError, match="end with a user message"):
        await adapter.generate(request)


async def test_generate_rejects_empty_captured_response(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    client.result = BrowserInteractionResult(
        text="  ",
        metadata={
            "response_completed": True,
            "response_sha256": hashlib.sha256(b"  ").hexdigest(),
            "response_character_count": 2,
        },
    )

    with pytest.raises(ResponseIncomplete):
        await adapter.generate(make_request())


async def test_generate_requires_verified_completion_metadata(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    client.result = BrowserInteractionResult(
        text="Captured answer",
        metadata={
            "response_sha256": hashlib.sha256(b"Captured answer").hexdigest(),
            "response_character_count": len("Captured answer"),
        },
    )

    with pytest.raises(ResponseIncomplete, match="explicitly marked complete"):
        await adapter.generate(make_request())


@pytest.mark.parametrize(
    ("metadata", "message"),
    [
        (
            {
                "response_completed": True,
                "response_sha256": "z" * 64,
                "response_character_count": len("Captured answer"),
            },
            "malformed",
        ),
        (
            {
                "response_completed": True,
                "response_sha256": hashlib.sha256(b"Captured answer").hexdigest(),
                "response_character_count": 1,
            },
            "length",
        ),
    ],
)
async def test_generate_rejects_invalid_integrity_metadata(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
    metadata: dict[str, Any],
    message: str,
) -> None:
    await adapter.initialize()
    client.result = BrowserInteractionResult(text="Captured answer", metadata=metadata)

    with pytest.raises(ResponseInvalid, match=message):
        await adapter.generate(make_request())


async def test_generate_marks_client_timeout_as_unknown_provider_outcome() -> None:
    class TimeoutClient(FakeChatGPTBrowserClient):
        async def submit_and_capture(self, request: BrowserRequest) -> BrowserInteractionResult:
            raise TimeoutError

    timeout_adapter = BrowserChatGPTAdapter(TimeoutClient())
    await timeout_adapter.initialize()
    with pytest.raises(ExecutionTimeout):
        await timeout_adapter.generate(make_request())


@pytest.mark.parametrize(
    "error",
    [
        AuthenticationRequired("ChatGPT website login is required"),
        RateLimited("ChatGPT account usage limit reached"),
    ],
)
async def test_generate_propagates_browser_client_provider_errors(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
    error: Exception,
) -> None:
    await adapter.initialize()
    client.error = error

    with pytest.raises(type(error)):
        await adapter.generate(make_request())


async def test_lookup_response_maps_existing_capture_without_submitting(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    request = make_request()
    client.lookup_result = client.result

    response = await adapter.lookup_response(request)

    assert client.lookup_calls == [request]
    assert client.received_request is None
    assert response is not None
    assert response.text == "Captured answer"
    assert response.metadata["execution_mode"] == "browser"


async def test_send_input_returns_browser_submission_receipt(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    request = make_request(
        request_id=client.receipt.request_id, correlation_id=client.receipt.correlation_id
    )

    receipt = await adapter.send_input(request)

    assert receipt is client.receipt
    assert client.sent_inputs == [request]


async def test_receive_output_maps_existing_submission_to_response(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    request = make_request()

    response = await adapter.receive_output(request, client.receipt)

    assert response.text == "Captured answer"
    assert response.status is ExecutionStatus.COMPLETED
    assert client.received_outputs == [(request, client.receipt)]


async def test_close_delegates_to_browser_client(
    adapter: BrowserChatGPTAdapter,
    client: FakeChatGPTBrowserClient,
) -> None:
    await adapter.initialize()
    await adapter.close()

    assert client.closed is True


# ---- Input Delivery ----

def test_resolve_files_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(AttachmentInvalid, match="does not exist"):
        InputDelivery.resolve_files((str(tmp_path / "missing.txt"),))


def test_resolve_files_rejects_directory(tmp_path: Path) -> None:
    with pytest.raises(AttachmentInvalid, match="not a regular file"):
        InputDelivery.resolve_files((str(tmp_path),))


def test_resolve_files_rejects_empty_file(tmp_path: Path) -> None:
    file_path = tmp_path / "empty.txt"
    file_path.touch()

    with pytest.raises(AttachmentInvalid, match="is empty"):
        InputDelivery.resolve_files((str(file_path),))


def test_resolve_files_accepts_multiple_files(tmp_path: Path) -> None:
    first = tmp_path / "first.txt"
    second = tmp_path / "second.json"
    first.write_text("first", encoding="utf-8")
    second.write_text('{"ok": true}', encoding="utf-8")

    assert InputDelivery.resolve_files((str(first), str(second))) == (
        first.resolve(),
        second.resolve(),
    )


def test_resolve_files_preserves_input_order(tmp_path: Path) -> None:
    paths = []
    for name in ("third.txt", "first.txt", "second.txt"):
        path = tmp_path / name
        path.write_text(name, encoding="utf-8")
        paths.append(str(path))

    resolved = InputDelivery.resolve_files(tuple(paths))

    assert tuple(path.name for path in resolved) == (
        "third.txt",
        "first.txt",
        "second.txt",
    )


# ---- Output Capture ----

class FakeLocator:
    def __init__(self, nodes: list[dict[str, str]]) -> None:
        self.nodes = nodes

    async def evaluate_all(self, _script: str) -> list[dict[str, str]]:
        return self.nodes

    async def count(self) -> int:
        return len(self.nodes)

    def nth(self, index: int) -> FakeAssistant:
        return FakeAssistant(self.nodes[index]["text"])


class FakeAssistant:
    def __init__(self, text: str) -> None:
        self.text = text

    async def inner_text(self) -> str:
        return self.text


class FakePage:
    def __init__(self, messages: list[dict[str, str]]) -> None:
        self.messages = messages

    def locator(self, selector: str) -> FakeLocator:
        if selector == "[data-message-author-role]":
            return FakeLocator(self.messages)
        if selector == '[data-message-author-role="assistant"]':
            return FakeLocator([item for item in self.messages if item["role"] == "assistant"])
        raise AssertionError(f"Unexpected selector: {selector}")


def receipt(
    user_message_count_before: int,
    provider_user_message_id: str | None = None,
) -> BrowserSubmissionReceipt:
    return BrowserSubmissionReceipt(
        request_id="request-1",
        correlation_id="correlation-1",
        account_id="default",
        prompt_sha256="0" * 64,
        attachment_names=(),
        submitted_at=datetime.now(UTC),
        user_message_count_before=user_message_count_before,
        submitted=True,
        provider_user_message_id=provider_user_message_id,
    )


@pytest.mark.asyncio
async def test_extract_returns_correlated_completed_text_and_hash() -> None:
    page = FakePage(
        [
            {"role": "user", "text": "old prompt"},
            {"role": "assistant", "text": "old answer"},
            {"role": "user", "text": "current prompt"},
            {"role": "assistant", "text": "current answer"},
        ]
    )

    result = await OutputCapture().extract(cast(Page, page), "current prompt", receipt(1))

    assert result.text == "current answer"
    assert result.sha256 == hashlib.sha256(b"current answer").hexdigest()
    assert result.character_count == len("current answer")
    assert result.assistant_message_index == 1
    assert OutputCapture.metadata(result)["completion_verified"] is True


@pytest.mark.asyncio
async def test_extract_rejects_mismatched_receipt_user_message() -> None:
    page = FakePage(
        [
            {"role": "user", "text": "different prompt"},
            {"role": "assistant", "text": "answer"},
        ]
    )

    with pytest.raises(ResponseIncomplete, match="does not match"):
        await OutputCapture().extract(cast(Page, page), "expected prompt", receipt(0))


@pytest.mark.asyncio
async def test_extract_rejects_missing_assistant_response() -> None:
    page = FakePage([{"role": "user", "text": "prompt"}])

    with pytest.raises(ResponseIncomplete, match="No assistant response"):
        await OutputCapture().extract(cast(Page, page), "prompt", receipt(0))


@pytest.mark.asyncio
async def test_extract_rejects_empty_assistant_response() -> None:
    page = FakePage(
        [
            {"role": "user", "text": "prompt"},
            {"role": "assistant", "text": "   "},
        ]
    )

    with pytest.raises(ResponseIncomplete, match="empty"):
        await OutputCapture().extract(cast(Page, page), "prompt", receipt(0))


@pytest.mark.asyncio
async def test_extract_uses_receipt_to_ignore_later_turns() -> None:
    page = FakePage(
        [
            {"role": "user", "text": "earlier prompt"},
            {"role": "assistant", "text": "earlier answer"},
            {"role": "user", "text": "submitted prompt"},
            {"role": "assistant", "text": "intermediate answer block"},
            {"role": "assistant", "text": "submitted answer"},
            {"role": "user", "text": "later prompt"},
            {"role": "assistant", "text": "later answer"},
        ]
    )

    result = await OutputCapture().extract(cast(Page, page), "submitted prompt", receipt(1))

    assert result.text == "submitted answer"
    assert result.assistant_message_index == 2


@pytest.mark.asyncio
async def test_extract_prefers_provider_message_id_when_turn_order_changes() -> None:
    page = FakePage(
        [
            {"role": "user", "text": "submitted prompt", "messageId": "msg-current"},
            {"role": "assistant", "text": "submitted answer"},
        ]
    )

    result = await OutputCapture().extract(
        cast(Page, page),
        "submitted prompt",
        receipt(7, "msg-current"),
    )

    assert result.text == "submitted answer"


@pytest.mark.asyncio
async def test_extract_rejects_ambiguous_provider_message_id() -> None:
    page = FakePage(
        [
            {"role": "user", "text": "submitted prompt", "messageId": "msg-duplicate"},
            {"role": "assistant", "text": "first answer"},
            {"role": "user", "text": "submitted prompt", "messageId": "msg-duplicate"},
            {"role": "assistant", "text": "second answer"},
        ]
    )

    with pytest.raises(ResponseIncomplete, match="missing or ambiguous"):
        await OutputCapture().extract(
            cast(Page, page),
            "submitted prompt",
            receipt(0, "msg-duplicate"),
        )
