from __future__ import annotations

from types import SimpleNamespace

import pytest

import json

from qito.executor import ExecutionRoute, QitoExecutor
from qito.credentials import CredentialResolver
from qito.configured_transport import OpenAICompatibleTransport
from qito.runtime_config import AIExecutionSettings, APITransportSettings
from qito.task_package import build_task_package, deserialize_json, serialize_json
from qito.transport import TransportError, TransportRegistry, TransportRequest, validated_task_package


def _package(*, transport: str = "api", provider: str = "meta", model: str = "muse-spark-1.3"):
    return build_task_package(
        request_id="request-1",
        conversation_id="conversation-1",
        instruction="Do the task",
        messages=({"role": "user", "content": "Do the task"},),
        transport=transport,
        provider=provider,
        model=model,
    )


def test_transport_request_requires_validated_serialized_package():
    package = _package()
    request = TransportRequest(
        provider="meta", model="muse-spark-1.3",
        messages=tuple(package.messages), request_id=package.request_id,
        task_package=package, serialized_package=serialize_json(package),
    )
    assert validated_task_package(request) == package


def test_transport_rejects_tampered_serialized_package():
    package = _package()
    request = TransportRequest(
        provider="meta", model="muse-spark-1.3",
        messages=tuple(package.messages), request_id=package.request_id,
        task_package=package,
        serialized_package=serialize_json(package).replace(b"Do the task", b"Tampered task"),
    )
    with pytest.raises(TransportError, match="invalid serialized"):
        validated_task_package(request)


def test_transport_rejects_route_mismatch_with_package():
    package = _package()
    request = TransportRequest(
        provider="other", model="other-model",
        messages=tuple(package.messages), request_id=package.request_id,
        task_package=package, serialized_package=serialize_json(package),
    )
    with pytest.raises(TransportError, match="route"):
        validated_task_package(request)


def test_executor_builds_package_after_optimization_using_qito_route():
    qito = SimpleNamespace(ai_settings=SimpleNamespace(transport="browser"))
    executor = QitoExecutor(qito, TransportRegistry())
    request = SimpleNamespace(
        request=SimpleNamespace(
            metadata={"conversation_id": "stable-conversation", "stage": "analysis"},
            application="riftavyr",
            task_type="general",
        ),
        project="riftavyr",
        correlation_id="corr-1",
        max_tokens=512,
        temperature=0.1,
        timeout_sec=30,
        json_schema=None,
        tools=(),
        options={},
        attachments=(),
    )
    optimized = SimpleNamespace(messages=[
        {"role": "system", "content": "System"},
        {"role": "user", "content": "Optimized instruction"},
    ])

    transport_request = executor._treq(
        request, ExecutionRoute("chatgpt", "chatgpt-web"), optimized, "request-1"
    )
    package = deserialize_json(transport_request.serialized_package)

    assert package == transport_request.task_package
    assert package.execution.transport == "browser"
    assert package.execution.provider == "chatgpt"
    assert package.execution.model == "chatgpt-web"
    assert package.conversation_id == "stable-conversation"
    assert package.instruction == "Optimized instruction"
    assert package.messages[0]["content"] == "System"
    assert package.metadata["application"] == "riftavyr"



def test_api_transport_builds_provider_body_from_validated_package(monkeypatch):
    settings = AIExecutionSettings(
        enabled=True,
        transport="api",
        api=APITransportSettings(
            provider="meta",
            model="muse-spark-1.3",
            base_url="https://api.meta.ai/v1",
            api_key_env="RIFTAVYR_LLM_API_KEY",
        ),
    )
    credentials = CredentialResolver(settings, {"RIFTAVYR_LLM_API_KEY": "unit-test-secret"})
    driver = OpenAICompatibleTransport(settings, credentials)
    package = _package()
    request = TransportRequest(
        provider="meta",
        model="muse-spark-1.3",
        messages=tuple(package.messages),
        request_id=package.request_id,
        task_package=package,
        serialized_package=serialize_json(package),
    )
    captured = {}

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def read(self):
            return json.dumps({
                "choices": [{"message": {"content": "provider response"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2},
            }).encode()

    def fake_urlopen(http_request, timeout):
        captured["url"] = http_request.full_url
        captured["body"] = json.loads(http_request.data)
        captured["authorization"] = http_request.get_header("Authorization")
        return _Response()

    monkeypatch.setattr("qito.configured_transport.urllib.request.urlopen", fake_urlopen)
    reply = driver._generate_sync(request)

    assert captured["url"] == "https://api.meta.ai/v1/chat/completions"
    assert captured["body"]["model"] == "muse-spark-1.3"
    assert captured["body"]["messages"] == [dict(message) for message in package.messages]
    assert captured["authorization"] == "Bearer unit-test-secret"
    assert reply.text == "provider response"
