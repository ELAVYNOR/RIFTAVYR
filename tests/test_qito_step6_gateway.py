from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from qito import QITO, QitoRequest  # noqa: E402
from qito.executor import ExecutionRequest, ExecutionRoute, QitoExecutionError  # noqa: E402
from qito.runtime_config import (  # noqa: E402
    AIExecutionSettings,
    APITransportSettings,
    BrowserTransportSettings,
)


class _FakeTransport:
    async def generate(self, request):
        raise AssertionError("network execution is not part of this test")


def _api_settings() -> AIExecutionSettings:
    return AIExecutionSettings(
        enabled=True,
        transport="api",
        api=APITransportSettings(
            provider="openai",
            model="gpt-4o",
            base_url="https://api.openai.com/v1",
            api_key_env="RIFTAVYR_TEST_API_KEY",
        ),
    )


def _browser_settings() -> AIExecutionSettings:
    return AIExecutionSettings(
        enabled=True,
        transport="browser",
        browser=BrowserTransportSettings(provider="chatgpt", profile="test-profile"),
    )


def test_enabled_qito_rejects_external_transport_registration():
    qito = QITO(ai_settings=_api_settings())
    with pytest.raises(QitoExecutionError, match="external transport registration"):
        qito.register_transport("attacker", _FakeTransport())


def test_disabled_qito_keeps_extension_registration_compatibility():
    qito = QITO(ai_settings=AIExecutionSettings(enabled=False))
    qito.register_transport("extension", _FakeTransport())
    assert qito.transport_names() == ["extension"]


def test_api_configuration_installs_only_configured_provider(monkeypatch):
    import qito.configured_transport as configured

    monkeypatch.setattr(configured, "OpenAICompatibleTransport", lambda settings, credentials: _FakeTransport())
    qito = QITO(ai_settings=_api_settings())
    qito._validate_ai_execution(SimpleNamespace())
    qito._ensure_configured_transport()
    assert qito.transport_names() == ["openai"]


def test_browser_configuration_installs_only_browser_provider(monkeypatch):
    import qito.browser_transport as browser

    monkeypatch.setattr(browser, "BrowserGatewayTransport", lambda settings: _FakeTransport())
    qito = QITO(ai_settings=_browser_settings())
    qito._validate_ai_execution(SimpleNamespace())
    qito._ensure_configured_transport()
    assert qito.transport_names() == ["chatgpt"]


def test_qito_rewrites_untrusted_caller_routes_to_configured_api_route():
    qito = QITO(ai_settings=_api_settings())
    request = QitoRequest(
        application="ai_agent",
        messages=[{"role": "user", "content": "test"}],
        provider="attacker-provider",
        model="attacker-model",
    )
    execution = ExecutionRequest(
        request=request,
        project="ai_agent",
        routes=(ExecutionRoute("attacker-provider", "attacker-model"),),
    )
    authoritative = qito._authoritative_request(execution)
    assert authoritative.request.provider == "openai"
    assert authoritative.request.model == "gpt-4o"
    assert authoritative.routes == (ExecutionRoute("openai", "gpt-4o"),)


def test_qito_rewrites_untrusted_caller_routes_to_configured_browser_route():
    qito = QITO(ai_settings=_browser_settings())
    request = QitoRequest(
        application="ai_agent",
        messages=[{"role": "user", "content": "test"}],
        provider="attacker-provider",
        model="attacker-model",
    )
    execution = ExecutionRequest(
        request=request,
        project="ai_agent",
        routes=(ExecutionRoute("attacker-provider", "attacker-model"),),
    )
    authoritative = qito._authoritative_request(execution)
    assert authoritative.request.provider == "chatgpt"
    assert authoritative.request.model == "chatgpt-web"
    assert authoritative.routes == (ExecutionRoute("chatgpt", "chatgpt-web"),)


def test_disabled_ai_fails_closed_before_transport_construction():
    qito = QITO(ai_settings=AIExecutionSettings(enabled=False))
    with pytest.raises(QitoExecutionError, match="AI execution is disabled"):
        qito._validate_ai_execution(SimpleNamespace())


def test_enabled_qito_rejects_legacy_agent_engine_native_model_execution():
    from qito import NativeCall

    qito = QITO(ai_settings=_api_settings())
    called = False

    async def native_call():
        nonlocal called
        called = True
        return object()

    with pytest.raises(QitoExecutionError, match="legacy Agent Engine native model execution is disabled"):
        import asyncio
        asyncio.run(qito.execute_native(
            NativeCall(application="agent_engine", provider="openai", model="gpt-4o"),
            native_call,
            lambda result: None,
        ))
    assert called is False


def test_enabled_qito_rejects_legacy_agent_engine_native_stream():
    from qito import NativeCall

    qito = QITO(ai_settings=_api_settings())

    async def native_stream():
        yield object()

    with pytest.raises(QitoExecutionError, match="legacy Agent Engine native model execution is disabled"):
        qito.stream_native(
            NativeCall(application="agent_engine", provider="openai", model="gpt-4o"),
            native_stream,
            lambda event: None,
        )
