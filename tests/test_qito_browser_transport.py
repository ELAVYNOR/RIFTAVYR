from __future__ import annotations

import asyncio
import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from qito.api import QITO  # noqa: E402
from qito.browser_transport import BrowserGatewayTransport  # noqa: E402
from qito.contracts import QitoRequest  # noqa: E402
from qito.executor import ExecutionRequest, ExecutionRoute  # noqa: E402
from qito.runtime_config import AIExecutionSettings, BrowserTransportSettings  # noqa: E402
from qito.task_package import build_task_package, serialize_json  # noqa: E402
from qito.transport import TransportError, TransportRequest  # noqa: E402


def _settings() -> AIExecutionSettings:
    return AIExecutionSettings(
        enabled=True,
        transport="browser",
        browser=BrowserTransportSettings(provider="chatgpt", profile="test-profile"),
    )


def _execution_request() -> ExecutionRequest:
    return ExecutionRequest(
        request=QitoRequest(
            application="test",
            messages=[{"role": "user", "content": "hello"}],
            model="caller-model",
            provider="caller-provider",
        ),
        project="test",
        routes=(ExecutionRoute("caller-provider", "caller-model"),),
    )


def test_qito_registers_browser_gateway_as_selected_transport() -> None:
    qito = QITO(ai_settings=_settings())
    qito._ensure_configured_transport()

    assert qito.transport_names() == ["chatgpt"]
    registered = qito._transports.approve("chatgpt", "chatgpt-web")
    assert isinstance(registered.transport, BrowserGatewayTransport)


def test_browser_mode_overrides_caller_provider_and_model() -> None:
    qito = QITO(ai_settings=_settings())
    authoritative = qito._authoritative_request(_execution_request())

    assert authoritative.request.provider == "chatgpt"
    assert authoritative.request.model == "chatgpt-web"
    assert authoritative.routes == (ExecutionRoute("chatgpt", "chatgpt-web"),)


def _package_request(*, messages, request_id="request-1", conversation_id="conversation-1"):
    package = build_task_package(
        request_id=request_id,
        conversation_id=conversation_id,
        instruction=next((m["content"] for m in reversed(messages) if m["role"] == "user"), "task"),
        messages=messages,
        transport="browser",
        provider="chatgpt",
        model="chatgpt-web",
    )
    return package, serialize_json(package)


def test_browser_transport_forces_browser_mode_and_maps_messages(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    captured: dict[str, object] = {}

    from browser.contracts.states import ExecutionStatus

    class FakeGateway:
        def __init__(self, settings):
            captured["settings"] = settings

        async def initialize(self):
            captured["initialized"] = True

        async def generate(self, request):
            captured["request"] = request
            return SimpleNamespace(
                metadata={"submission_confirmed": True, "completion_verified": True,
                          "submitted_attachment_names": [Path(p).name for p in request.attachments],
                          "submitted_prompt_sha256": hashlib.sha256(request.messages[-1].content.encode()).hexdigest(),
                          "response_sha256": hashlib.sha256(b"response").hexdigest(),
                          "response_character_count": len("response")},
                status=ExecutionStatus.COMPLETED,
                provider=request.provider,
                text="response",
                input_tokens=None,
                output_tokens=None,
                cost_usd=None,
                finish_reason="stop",
                request_id=request.request_id,
                correlation_id=request.correlation_id,
            )

        async def shutdown(self):
            captured["shutdown"] = True

    monkeypatch.setattr("qito.browser_transport.BrowserGateway", FakeGateway)
    transport = BrowserGatewayTransport(_settings())
    messages = (
        {"role": "system", "content": "system"},
        {"role": "user", "content": "hello"},
    )
    package, serialized = _package_request(messages=messages)
    path = tmp_path / "task.json"
    path.write_bytes(serialized)
    request = TransportRequest(
        provider="chatgpt",
        model="chatgpt-web",
        messages=messages,
        request_id="request-1",
        correlation_id="correlation-1",
        task_package=package,
        serialized_package=serialized, task_json_path=str(path),
    )

    reply = asyncio.run(transport.generate(request))
    browser_settings = captured["settings"]
    browser_request = captured["request"]

    assert browser_settings.browser_chatgpt_mode == "browser"
    assert browser_settings.browser_application == "chatgpt"
    assert browser_settings.browser_model is None
    assert browser_request.account_id == "test-profile"
    assert browser_request.conversation_id == "conversation-1"
    assert browser_request.model is None  # QITO's internal route label is not a ChatGPT UI model name.
    assert len(browser_request.messages) == 1
    assert "Current objective: hello" in browser_request.messages[0].content
    assert browser_request.attachments == (str(path.resolve()),)
    assert path.read_bytes() == serialized
    assert reply.text == "response"
    asyncio.run(transport.aclose())
    assert captured["shutdown"] is True


def test_browser_transport_uses_validated_json_for_messages(tmp_path: Path) -> None:
    transport = BrowserGatewayTransport(_settings())
    messages = ({"role": "user", "content": "hello"},)
    package, serialized = _package_request(messages=messages)
    path = tmp_path / "task.json"
    path.write_bytes(serialized)
    request = TransportRequest(
        provider="chatgpt", model="chatgpt-web", messages=messages,
        tools=({"type": "function"},), request_id=package.request_id,
        task_package=package, serialized_package=serialized, task_json_path=str(path),
    )

    browser_request = transport._browser_request(request)
    assert "Current objective: hello" in browser_request.messages[0].content
    assert browser_request.attachments == (str(path.resolve()),)


def test_browser_transport_rejects_message_mismatch_with_validated_package() -> None:
    transport = BrowserGatewayTransport(_settings())
    messages = ({"role": "user", "content": "canonical package content"},)
    package, serialized = _package_request(messages=messages)
    request = TransportRequest(
        provider="chatgpt",
        model="chatgpt-web",
        messages=({"role": "user", "content": "untrusted override"},),
        request_id=package.request_id,
        task_package=package,
        serialized_package=serialized,
    )

    with pytest.raises(TransportError, match="messages do not match"):
        transport._browser_request(request)


def test_browser_profile_rejects_path_traversal_and_unsafe_names() -> None:
    from qito.runtime_config import AIExecutionSettings, BrowserTransportSettings

    for profile in ("../outside", "..", "/tmp/profile", "nested/profile", "profile\\name"):
        settings = AIExecutionSettings(
            enabled=True,
            transport="browser",
            browser=BrowserTransportSettings(provider="chatgpt", profile=profile),
        )
        with pytest.raises(ValueError, match="ai.browser.profile"):
            settings.validate()


def test_browser_profile_accepts_safe_named_profile() -> None:
    settings = AIExecutionSettings(
        enabled=True,
        transport="browser",
        browser=BrowserTransportSettings(provider="chatgpt", profile="work-profile_01"),
    )
    assert settings.validate() is settings


def test_browser_transport_rejects_response_for_another_request(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from browser.contracts.states import ExecutionStatus

    class WrongIdentityGateway:
        def __init__(self, settings):
            pass

        async def initialize(self):
            pass

        async def generate(self, request):
            return SimpleNamespace(
                status=ExecutionStatus.COMPLETED,
                provider=request.provider,
                text="unrelated response",
                request_id="different-request",
                correlation_id=request.correlation_id,
                input_tokens=None,
                output_tokens=None,
                cost_usd=None,
                finish_reason="stop",
            )

    monkeypatch.setattr("qito.browser_transport.BrowserGateway", WrongIdentityGateway)
    transport = BrowserGatewayTransport(_settings())
    messages = ({"role": "user", "content": "hello"},)
    package, serialized = _package_request(messages=messages)
    path = tmp_path / "task.json"
    path.write_bytes(serialized)
    request = TransportRequest(
        provider="chatgpt", model="chatgpt-web", messages=messages,
        request_id=package.request_id, correlation_id="corr-1",
        task_package=package, serialized_package=serialized, task_json_path=str(path),
    )
    with pytest.raises(TransportError, match="identity does not match"):
        asyncio.run(transport.generate(request))
