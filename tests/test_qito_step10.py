from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from playwright.async_api import async_playwright  # noqa: E402

from browser.browser_manager.process_manager import BrowserProcessManager  # noqa: E402
from browser.config.settings import BrowserSettings  # noqa: E402
from browser.contracts.errors import BrowserProcessError, HumanVerificationRequired, RateLimited  # noqa: E402
from browser.provider_adapters.chatgpt import ui_client as ui  # noqa: E402
from browser.provider_adapters.chatgpt.ui_client import ChatGPTUIClient  # noqa: E402
from qito.browser_transport import BrowserGatewayTransport  # noqa: E402
from qito.contracts import QitoRequest  # noqa: E402
from qito.executor import ExecutionRequest, ExecutionRoute, stable_conversation_id  # noqa: E402
from qito.runtime_config import AIExecutionSettings, BrowserTransportSettings, load_ai_execution_settings  # noqa: E402


def _client(tmp_path, **kw):
    return ChatGPTUIClient(BrowserSettings(_env_file=None, browser_data_dir=tmp_path, **kw))


@pytest.fixture
async def page():
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        pg = await browser.new_page()
        yield pg
        await browser.close()


def _msg(role, text):
    return f'<div data-message-author-role="{role}" data-message-id="{role}1"><p>{text}</p></div>'


async def test_prompt_with_429_text_does_not_raise(page, tmp_path):
    await page.set_content(f"<body>{_msg('user', '429 Too Many Requests, verify you are human')}</body>")
    await _client(tmp_path)._raise_for_blocking_state(page)


async def test_answer_with_block_phrases_completes(page):
    prompt = "scan"
    await page.set_content(
        f"<body>{_msg('user', prompt)}{_msg('assistant', 'unusual activity and network error were found')}"
        '<button data-testid="regenerate-button">r</button></body>'
    )
    args = ChatGPTUIClient._response_state_args(
        prompt, SimpleNamespace(user_message_count_before=0, provider_user_message_id=None)
    )
    args.update(userMessageId=None)
    assert await page.evaluate(ui.RESPONSE_STATE_SCRIPT, args) == {"state": "complete"}


async def test_banner_outside_messages_still_raises(page, tmp_path):
    client = _client(tmp_path)
    await page.set_content(f"<body>{_msg('user', 'hi')}<div role='dialog'>Too many requests</div></body>")
    with pytest.raises(RateLimited):
        await client._raise_for_blocking_state(page)
    await page.set_content("<body><div role='dialog'>Please verify you are human</div></body>")
    with pytest.raises(HumanVerificationRequired):
        await client._raise_for_blocking_state(page)
    args = ChatGPTUIClient._response_state_args(
        "hi", SimpleNamespace(user_message_count_before=0, provider_user_message_id=None)
    )
    await page.set_content(
        f"<body>{_msg('user', 'hi')}{_msg('assistant', 'x')}<div role='alert'>Network error</div></body>"
    )
    assert await page.evaluate(ui.RESPONSE_STATE_SCRIPT, args) == {"state": "interrupted"}


async def test_profile_name_is_honored(tmp_path, monkeypatch):
    settings = AIExecutionSettings(
        enabled=True, transport="browser",
        browser=BrowserTransportSettings(provider="chatgpt", profile="work", headless=True),
    )
    transport = BrowserGatewayTransport(settings)
    browser_settings = transport._gateway.settings
    assert browser_settings.browser_account_id == "work"
    assert browser_settings.browser_headless is True
    client = _client(tmp_path, browser_account_id="work")
    seen = []

    async def fake_init(account_id):
        seen.append(account_id)

    monkeypatch.setattr(client, "initialize_account", fake_init)
    await client._submission_database.initialize()
    await client.initialize()
    assert seen == ["work"]
    assert client._account_id == "work"


async def test_no_display_message(tmp_path):
    class _Chromium:
        async def launch_persistent_context(self, **kw):
            raise RuntimeError("Missing X server or $DISPLAY")

        launch = launch_persistent_context

    manager = BrowserProcessManager(SimpleNamespace(chromium=_Chromium()))
    with pytest.raises(BrowserProcessError, match="no display"):
        await manager.launch(headless=False, user_data_dir=tmp_path / "p")


def test_headless_setting_loads(tmp_path):
    f = tmp_path / "settings.yaml"
    f.write_text("ai:\n  enabled: true\n  transport: browser\n  browser:\n    provider: chatgpt\n    profile: default\n    headless: true\n")
    assert load_ai_execution_settings(f).browser.headless is True


def test_stable_conversation_id_across_two_turns():
    def req(messages, **kw):
        return ExecutionRequest(
            request=QitoRequest(application="a", messages=messages, model="m", provider="p",
                                metadata={"conversation_id": "task-1"}),
            project="t", routes=(ExecutionRoute("p", "m"),), **kw)

    first = req([{"role": "user", "content": "one"}])
    second = req([{"role": "user", "content": "one"}, {"role": "assistant", "content": "a"},
                  {"role": "user", "content": "two"}])
    assert stable_conversation_id(first, first.request.metadata, "r1") == "task-1"
    assert stable_conversation_id(second, second.request.metadata, "r2") == "task-1"
    bare = req([{"role": "user", "content": "x"}], correlation_id="corr-9")
    bare.request.metadata.pop("conversation_id")
    assert stable_conversation_id(bare, bare.request.metadata, "r3") == "corr-9"
