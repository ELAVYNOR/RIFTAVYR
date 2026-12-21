from __future__ import annotations

from qito.api import QITO
from qito.credentials import CredentialResolver
from qito.executor import ExecutionRequest, ExecutionRoute
from qito.runtime_config import AIExecutionSettings, APITransportSettings
from qito.contracts import QitoRequest
from qito.configured_transport import OpenAICompatibleTransport


def _settings() -> AIExecutionSettings:
    return AIExecutionSettings(
        enabled=True,
        transport="api",
        api=APITransportSettings(
            provider="meta",
            model="muse-spark-1.3",
            base_url="https://api.meta.ai/v1",
            api_key_env="RIFTAVYR_LLM_API_KEY",
        ),
    )


def test_qito_registers_its_configured_api_transport() -> None:
    qito = QITO(ai_settings=_settings())
    qito._ensure_configured_transport()

    assert qito.transport_names() == ["meta"]
    registered = qito._transports.approve("meta", "muse-spark-1.3")
    assert isinstance(registered.transport, OpenAICompatibleTransport)


def test_qito_replaces_caller_routes_with_authoritative_settings() -> None:
    qito = QITO(ai_settings=_settings())
    request = ExecutionRequest(
        request=QitoRequest(
            application="test",
            messages=[{"role": "user", "content": "hello"}],
            model="attacker-selected-model",
            provider="attacker-selected-provider",
        ),
        project="test",
        routes=(ExecutionRoute("attacker-selected-provider", "attacker-selected-model"),),
    )

    authoritative = qito._authoritative_request(request)

    assert authoritative.request.provider == "meta"
    assert authoritative.request.model == "muse-spark-1.3"
    assert authoritative.routes == (ExecutionRoute("meta", "muse-spark-1.3"),)


def test_qito_driver_uses_qito_credential_resolver_only() -> None:
    settings = _settings()
    resolver = CredentialResolver(settings, {"RIFTAVYR_LLM_API_KEY": "test-secret"})
    driver = OpenAICompatibleTransport(settings, resolver)

    assert driver._credentials is resolver
    assert driver._provider == "meta"
    assert driver._model == "muse-spark-1.3"
