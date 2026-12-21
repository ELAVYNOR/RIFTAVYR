"""Browser regression tests: consolidated step 5."""

import hashlib
from dataclasses import replace
from datetime import UTC
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from typing import cast
import pytest
from browser.browser_methods.input_delivery import BrowserSubmissionReceipt
from browser.browser_methods.output_capture import CapturedOutput
from browser.config.settings import BrowserSettings
from browser.contracts.errors import AuthenticationRequired
from browser.contracts.errors import ConversationMappingMissing
from browser.contracts.errors import RateLimited
from browser.contracts.errors import SubmissionNotConfirmed
from browser.contracts.providers import ProviderHealth
from browser.contracts.requests import BrowserMessage
from browser.contracts.requests import BrowserRequest
from browser.contracts.states import ConnectionStatus
from browser.provider_adapters.chatgpt.browser_adapter import BrowserInteractionResult
from browser.provider_adapters.chatgpt.ui_client import ASSISTANT_SELECTOR
from browser.provider_adapters.chatgpt.ui_client import COMPOSER_SELECTORS
from browser.provider_adapters.chatgpt.ui_client import ChatGPTUIClient
from browser.provider_adapters.chatgpt.ui_client import _AccountSession
import json
import httpx
from pydantic import SecretStr
from browser.contracts.errors import ResponseIncomplete
from browser.contracts.errors import ResponseInvalid
from browser.provider_adapters.chatgpt.transport import iter_response
from test_browser_step1 import isolated_secret_store, settings



# ---- Ui Client ----

class FakeLocator:
    def __init__(self, *, visible: bool = False) -> None:
        self.visible = visible

    @property
    def last(self) -> "FakeLocator":
        return self

    async def count(self) -> int:
        return 1 if self.visible else 0

    async def is_visible(self) -> bool:
        return self.visible


class FakePage:
    def __init__(self, visible_selector: str) -> None:
        self.visible_selector = visible_selector

    def locator(self, selector: str) -> FakeLocator:
        return FakeLocator(visible=selector == self.visible_selector)

    def get_by_role(self, *_args: object, **_kwargs: object) -> FakeLocator:
        return FakeLocator()


@pytest.fixture
def client(tmp_path: Path) -> ChatGPTUIClient:
    settings = BrowserSettings(_env_file=None, browser_data_dir=tmp_path)
    return ChatGPTUIClient(settings)


def test_ui_client_starts_without_an_initialized_session(client: ChatGPTUIClient) -> None:
    assert client._sessions == {}
    assert client._initialized is False


async def test_send_input_returns_receipt_without_capturing_output(
    client: ChatGPTUIClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="Send only"),),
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
    calls: list[str] = []

    async def send_locked(_request: BrowserRequest) -> SimpleNamespace:
        calls.append("send")
        return SimpleNamespace(receipt=receipt)

    monkeypatch.setattr(client, "_send_input_locked", send_locked)
    client._initialized = True

    actual = await client.send_input(request)

    assert actual is receipt
    assert calls == ["send"]


async def test_receive_output_requires_the_persisted_receipt(
    client: ChatGPTUIClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await client._submission_database.initialize()
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="Capture only"),),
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
    await client._submission_store.save(
        receipt,
        conversation_key=request.request_id,
        provider_conversation_id="remote-1",
    )
    result = BrowserInteractionResult(
        text="captured only",
        metadata={
            "response_completed": True,
            "response_sha256": "b" * 64,
            "response_character_count": len("captured only"),
        },
    )
    client._initialized = True

    async def receive_locked(
        _request: BrowserRequest,
        stored_receipt: BrowserSubmissionReceipt,
        _stored: object,
    ) -> BrowserInteractionResult:
        assert stored_receipt == receipt
        return result

    monkeypatch.setattr(client, "_receive_output_locked", receive_locked)

    assert await client.receive_output(request, receipt) is result

    conflicting = replace(receipt, prompt_sha256="c" * 64)
    with pytest.raises(SubmissionNotConfirmed, match="does not match persisted receipt"):
        await client.receive_output(request, conflicting)


async def test_initialize_starts_persistent_chatgpt_session(
    client: ChatGPTUIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = object()
    session = SimpleNamespace()
    calls: list[object] = []

    async def get_session(account_id: str) -> object:
        calls.append(("session", account_id))
        return session

    async def get_page(_session: object, key: str) -> object:
        calls.append(("page", key))
        return page

    async def open_page(_page: object, url: str) -> None:
        calls.append(("open", url))

    async def inspect_page(_page: object) -> None:
        calls.append(("inspect",))

    async def find_composer(_page: object) -> object:
        calls.append(("composer",))
        return object()

    monkeypatch.setattr(client, "_get_session", get_session)
    monkeypatch.setattr(client, "_get_or_create_page", get_page)
    monkeypatch.setattr(client, "_open_chatgpt", open_page)
    monkeypatch.setattr(client, "_raise_for_blocking_state", inspect_page)
    monkeypatch.setattr(client, "_find_composer", find_composer)

    await client.initialize()

    assert client._initialized is True
    assert "default" in client._authenticated_accounts
    assert calls == [
        ("session", "default"),
        ("page", "default"),
        ("open", "https://chatgpt.com/"),
        ("inspect",),
        ("composer",),
    ]


async def test_initialize_keeps_browser_available_when_login_is_required(
    client: ChatGPTUIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client, "_get_session", _async_return(SimpleNamespace()))
    monkeypatch.setattr(client, "_get_or_create_page", _async_return(object()))
    monkeypatch.setattr(client, "_open_chatgpt", _async_return(None))
    monkeypatch.setattr(
        client,
        "_raise_for_blocking_state",
        _async_raise(AuthenticationRequired("login required")),
    )

    await client.initialize()

    assert client._initialized is True
    assert "default" not in client._authenticated_accounts


def _async_return(value: Any):
    async def result(*_args: object, **_kwargs: object) -> Any:
        return value

    return result


def _async_raise(error: Exception):
    async def result(*_args: object, **_kwargs: object) -> None:
        raise error

    return result


async def test_health_check_reports_disconnected_browser(client: ChatGPTUIClient) -> None:
    client._sessions["default"] = cast(
        _AccountSession,
        SimpleNamespace(engine=SimpleNamespace(connected=False)),
    )

    health = await client.health_check()

    assert health.status is ConnectionStatus.DISCONNECTED
    assert health.detail == "ChatGPT browser process is not running"
    assert "default" not in client._authenticated_accounts


async def test_health_check_reports_rate_limit_as_unavailable(
    client: ChatGPTUIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = cast(_AccountSession, SimpleNamespace(engine=SimpleNamespace(connected=True)))
    client._sessions["default"] = session
    monkeypatch.setattr(client, "_first_live_page", lambda _session: object())
    monkeypatch.setattr(
        client, "_raise_for_blocking_state", _async_raise(RateLimited("limit reached"))
    )

    health = await client.health_check()

    assert health.status is ConnectionStatus.UNAVAILABLE
    assert health.detail == "limit reached"


async def test_connect_returns_health_check_status(
    client: ChatGPTUIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = ProviderHealth(False, "login required", ConnectionStatus.AUTHENTICATION_REQUIRED)

    async def initialize() -> None:
        client._initialized = True

    async def health_check() -> ProviderHealth:
        return expected

    monkeypatch.setattr(client, "initialize", initialize)
    monkeypatch.setattr(client, "health_check", health_check)

    assert await client.connect() is ConnectionStatus.AUTHENTICATION_REQUIRED


async def test_default_page_reuses_existing_live_context_page(
    client: ChatGPTUIClient,
) -> None:
    class ExistingPage:
        def __init__(self) -> None:
            self.default_timeout: float | None = None

        def is_closed(self) -> bool:
            return False

        def set_default_timeout(self, timeout: float) -> None:
            self.default_timeout = timeout

    page = ExistingPage()
    session = cast(
        _AccountSession,
        SimpleNamespace(
            pages={"conversation": page},
            managed=SimpleNamespace(
                context=SimpleNamespace(pages=[page]),
                new_page=lambda: pytest.fail("Should reuse the existing page"),
            ),
        ),
    )

    result = await client._get_or_create_page(session, "default")

    assert session.pages["default"] is result
    assert page.default_timeout == 0


async def test_initialize_account_creates_and_tracks_account_session(
    client: ChatGPTUIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = SimpleNamespace()
    page = object()
    monkeypatch.setattr(client, "_get_session", _async_return(session))
    monkeypatch.setattr(client, "_get_or_create_page", _async_return(page))
    monkeypatch.setattr(client, "_open_chatgpt", _async_return(None))
    monkeypatch.setattr(client, "_raise_for_blocking_state", _async_return(None))
    monkeypatch.setattr(client, "_find_composer", _async_return(object()))

    health = await client.initialize_account("account-2")

    assert health.status is ConnectionStatus.CONNECTED
    assert "account-2" in client._authenticated_accounts


async def test_initialize_account_reports_authentication_required(
    client: ChatGPTUIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client, "_get_session", _async_return(SimpleNamespace()))
    monkeypatch.setattr(client, "_get_or_create_page", _async_return(object()))
    monkeypatch.setattr(client, "_open_chatgpt", _async_return(None))
    monkeypatch.setattr(
        client,
        "_raise_for_blocking_state",
        _async_raise(AuthenticationRequired("login required")),
    )

    health = await client.initialize_account("account-2")

    assert health.status is ConnectionStatus.AUTHENTICATION_REQUIRED
    assert "account-2" not in client._authenticated_accounts


@pytest.mark.parametrize("account_id", ["", "  "])
async def test_initialize_account_rejects_blank_account_id(
    client: ChatGPTUIClient, account_id: str
) -> None:
    with pytest.raises(ValueError, match="account_id must be non-empty"):
        await client.initialize_account(account_id)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://chatgpt.com/c/thread_123", "thread_123"),
        ("https://chatgpt.com/", None),
        ("https://chatgpt.com/c/a-b_2?foo=bar", "a-b_2"),
    ],
)
def test_thread_id_extraction(url: str, expected: str | None) -> None:
    assert ChatGPTUIClient._thread_id_from_url(url) == expected


def test_initial_prompt_maps_system_message_once() -> None:
    request = BrowserRequest(
        provider="chatgpt",
        conversation_id="app-conversation",
        messages=(
            BrowserMessage(role="system", content="Use concise language."),
            BrowserMessage(role="user", content="Explain Playwright."),
        ),
    )
    prompt, metadata = ChatGPTUIClient._build_prompt(request, continuing=False)
    assert "Use concise language." in prompt
    assert "Explain Playwright." in prompt
    assert metadata["system_message_mapping"] == "prepended_to_first_user_message"


def test_continuation_sends_only_latest_user_message() -> None:
    request = BrowserRequest(
        provider="chatgpt",
        conversation_id="app-conversation",
        messages=(
            BrowserMessage(role="system", content="Use concise language."),
            BrowserMessage(role="user", content="First question."),
            BrowserMessage(role="assistant", content="First answer."),
            BrowserMessage(role="user", content="Follow-up."),
        ),
    )
    prompt, metadata = ChatGPTUIClient._build_prompt(request, continuing=True)
    assert prompt == "Follow-up."
    assert "system_message_mapping" not in metadata


def test_output_requirements_are_not_discarded() -> None:
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="Return data."),),
        output_requirements={"format": "json", "required": ["name"]},
    )
    prompt, metadata = ChatGPTUIClient._build_prompt(request, continuing=False)
    assert '"format": "json"' in prompt
    assert metadata["output_requirements_mapping"] == "appended_to_user_prompt"


def test_existing_history_without_remote_mapping_fails_explicitly() -> None:
    request = BrowserRequest(
        provider="chatgpt",
        conversation_id="existing-app-conversation",
        messages=(
            BrowserMessage(role="user", content="Previous question."),
            BrowserMessage(role="assistant", content="Previous answer."),
            BrowserMessage(role="user", content="Continue."),
        ),
    )
    with pytest.raises(ConversationMappingMissing):
        ChatGPTUIClient._validate_history_mapping(request, None)


def test_existing_history_with_remote_mapping_is_accepted() -> None:
    request = BrowserRequest(
        provider="chatgpt",
        conversation_id="existing-app-conversation",
        messages=(
            BrowserMessage(role="user", content="Previous question."),
            BrowserMessage(role="assistant", content="Previous answer."),
            BrowserMessage(role="user", content="Continue."),
        ),
    )
    ChatGPTUIClient._validate_history_mapping(request, "remote-thread")


@pytest.mark.parametrize("selector", COMPOSER_SELECTORS)
async def test_composer_selector_candidates_are_supported(selector: str) -> None:
    client = ChatGPTUIClient(BrowserSettings(_env_file=None))
    composer = await client._find_composer(FakePage(selector))
    assert composer is not None


async def test_composer_discovery_returns_none_when_no_candidate_matches() -> None:
    client = ChatGPTUIClient(BrowserSettings(_env_file=None))
    assert await client._find_composer(FakePage("no-match")) is None


async def test_lookup_response_uses_persisted_receipt_and_provider_thread(
    client: ChatGPTUIClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await client._submission_database.initialize()
    request = BrowserRequest(
        provider="chatgpt",
        account_id="default",
        messages=(BrowserMessage(role="user", content="Persisted prompt"),),
    )
    receipt = BrowserSubmissionReceipt(
        request_id=request.request_id,
        correlation_id=request.correlation_id,
        account_id=request.account_id,
        prompt_sha256=hashlib.sha256(b"Persisted prompt").hexdigest(),
        attachment_names=(),
        submitted_at=datetime.now(UTC),
        user_message_count_before=2,
        submitted=True,
    )
    await client._submission_store.save(
        receipt,
        conversation_key=request.request_id,
        provider_conversation_id="remote-thread",
    )
    client._initialized = True
    page = SimpleNamespace(url="https://chatgpt.com/c/remote-thread")
    state_args: dict[str, Any] = {}
    opened_urls: list[str] = []

    async def get_session(_account_id: str) -> object:
        return object()

    async def get_page(
        _session: object, _key: str, *, remote_id: str | None = None
    ) -> SimpleNamespace:
        assert remote_id == "remote-thread"
        return page

    async def open_chatgpt(_page: object, url: str) -> None:
        opened_urls.append(url)

    async def no_blocking_state(_page: object) -> None:
        return None

    async def evaluate(_script: str, args: dict[str, Any]) -> dict[str, str]:
        state_args.update(args)
        return {"state": "complete"}

    async def extract(
        _page: object, _prompt: str, stored_receipt: BrowserSubmissionReceipt
    ) -> CapturedOutput:
        assert stored_receipt == receipt
        return CapturedOutput(
            text="durable answer",
            sha256="a" * 64,
            character_count=len("durable answer"),
            captured_at=datetime.now(UTC),
            assistant_message_index=2,
        )

    monkeypatch.setattr(page, "evaluate", evaluate, raising=False)
    monkeypatch.setattr(client, "_get_session", get_session)
    monkeypatch.setattr(client, "_get_or_create_page", get_page)
    monkeypatch.setattr(client, "_open_chatgpt", open_chatgpt)
    monkeypatch.setattr(client, "_raise_for_blocking_state", no_blocking_state)
    monkeypatch.setattr(client._output_capture, "extract", extract)

    result = await client.lookup_response(request)

    assert result is not None
    assert result.text == "durable answer"
    assert opened_urls == ["https://chatgpt.com/c/remote-thread"]
    assert state_args["userOrdinal"] == 2
    stored = await client._submission_store.get(request.request_id)
    assert stored is not None
    assert stored.state == "completed"


def test_assistant_message_selector_is_role_scoped() -> None:
    assert ASSISTANT_SELECTOR == '[data-message-author-role="assistant"]'


def test_correlated_assistant_index_uses_latest_matching_user_turn() -> None:
    messages = [
        {"role": "user", "text": "First question"},
        {"role": "assistant", "text": "First answer"},
        {"role": "user", "text": "Follow-up"},
        {"role": "assistant", "text": "Follow-up answer"},
    ]

    assert ChatGPTUIClient._correlated_assistant_index(messages, "Follow-up") == 1


def test_correlated_assistant_index_rejects_stale_answer() -> None:
    messages = [
        {"role": "user", "text": "Earlier question"},
        {"role": "assistant", "text": "Earlier answer"},
        {"role": "user", "text": "Current question"},
    ]

    assert ChatGPTUIClient._correlated_assistant_index(messages, "Current question") is None


def test_correlated_assistant_index_rejects_non_latest_matching_prompt() -> None:
    messages = [
        {"role": "user", "text": "Repeated question"},
        {"role": "assistant", "text": "Old answer"},
        {"role": "user", "text": "Different question"},
    ]

    assert ChatGPTUIClient._correlated_assistant_index(messages, "Repeated question") is None


def test_correlated_assistant_index_preserves_multiple_assistant_blocks() -> None:
    messages = [
        {"role": "user", "text": "Question"},
        {"role": "assistant", "text": "Intermediate block"},
        {"role": "assistant", "text": "Final answer"},
    ]

    assert ChatGPTUIClient._correlated_assistant_index(messages, "Question") == 1


def test_correlated_assistant_index_uses_submission_ordinal_not_latest_turn() -> None:
    messages = [
        {"role": "user", "text": "Submitted question"},
        {"role": "assistant", "text": "Submitted answer"},
        {"role": "user", "text": "Later question"},
        {"role": "assistant", "text": "Later answer"},
    ]

    assert (
        ChatGPTUIClient._correlated_assistant_index(
            messages, "Submitted question", user_message_count_before=0
        )
        == 0
    )


def test_correlated_assistant_index_prefers_provider_user_id() -> None:
    messages = [
        {"role": "user", "text": "Submitted question", "messageId": "msg-1"},
        {"role": "assistant", "text": "Submitted answer"},
        {"role": "user", "text": "Later question", "messageId": "msg-2"},
        {"role": "assistant", "text": "Later answer"},
    ]

    assert (
        ChatGPTUIClient._correlated_assistant_index(
            messages, "Submitted question", user_message_count_before=99, user_message_id="msg-1"
        )
        == 0
    )


def test_message_normalization_handles_dom_whitespace() -> None:
    assert ChatGPTUIClient._normalize_message_text("line one\n  line two") == ("line one line two")


# ---- Chatgpt Streaming ----

def event(value: dict[str, object]) -> str:
    return f"data: {json.dumps(value)}\n\n"


async def test_responses_stream_yields_deltas_and_completion() -> None:
    body = (
        event({"type": "response.created"})
        + event({"type": "response.output_text.delta", "delta": "Hello"})
        + event({"type": "response.output_text.delta", "delta": ", world"})
        + event({"type": "response.completed", "response": {"id": "resp_1"}})
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, text=body))
    ) as client:
        events = [
            item
            async for item in iter_response(
                client,
                SecretStr("oauth-token"),
                {"model": "test-model", "store": False, "stream": True},
            )
        ]
    assert [item["type"] for item in events] == [
        "text.delta",
        "text.delta",
        "response.completed",
    ]
    assert events[-1]["response"] == {"id": "resp_1"}


async def test_responses_stream_rejects_malformed_event() -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, text="data: not-json\n\n"))
    ) as client:
        with pytest.raises(ResponseInvalid):
            _ = [
                item
                async for item in iter_response(
                    client, SecretStr("token"), {"stream": True, "store": False}
                )
            ]


async def test_responses_stream_requires_terminal_completion() -> None:
    body = event({"type": "response.output_text.delta", "delta": "partial"})
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, text=body))
    ) as client:
        with pytest.raises(ResponseIncomplete):
            _ = [
                item
                async for item in iter_response(
                    client, SecretStr("token"), {"stream": True, "store": False}
                )
            ]


async def test_responses_stream_yields_refusal_deltas() -> None:
    body = event({"type": "response.refusal.delta", "delta": "I cannot help"})
    body += event(
        {
            "type": "response.completed",
            "response": {"output_text": "I cannot help"},
        }
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, text=body))
    ) as client:
        events = [
            item
            async for item in iter_response(
                client, SecretStr("token"), {"stream": True, "store": False}
            )
        ]
    assert events[0] == {"type": "text.delta", "delta": "I cannot help"}
