from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from qito.configured_transport import OpenAICompatibleTransport
from qito.credentials import CredentialResolver
from qito.runtime_config import AIExecutionSettings, APITransportSettings
from qito.task_package.serializer import build_task_package, serialize_json
from qito.transport import TransportError, TransportRequest


def _settings() -> AIExecutionSettings:
    return AIExecutionSettings(
        enabled=True,
        transport="api",
        api=APITransportSettings(
            provider="openai",
            model="gpt-4o",
            base_url="https://api.example.test/v1",
            api_key_env="RIFTAVYR_TEST_API_KEY",
        ),
    )


def _request() -> TransportRequest:
    package = build_task_package(
        request_id="request-1",
        conversation_id="conversation-1",
        instruction="Say hello",
        messages=({"role": "user", "content": "Say hello"},),
        transport="api",
        provider="openai",
        model="gpt-4o",
    )
    return TransportRequest(
        provider="openai",
        model="gpt-4o",
        messages=package.messages,
        request_id=package.request_id,
        correlation_id=package.request_id,
        task_package=package,
        serialized_package=serialize_json(package),
        timeout_sec=5,
    )


def _resolver() -> CredentialResolver:
    return CredentialResolver(_settings(), {"RIFTAVYR_TEST_API_KEY": "test-secret"})


def _sse(*events: dict | str) -> bytes:
    lines = []
    for event in events:
        if event == "[DONE]":
            lines.append("data: [DONE]\n\n")
        else:
            lines.append("data: " + json.dumps(event) + "\n\n")
    return "".join(lines).encode()


def test_api_stream_emits_incremental_text_and_final_usage() -> None:
    body = _sse(
        {"choices": [{"delta": {"content": "Hello "}, "finish_reason": None}]},
        {"choices": [{"delta": {"content": "world"}, "finish_reason": None}]},
        {"choices": [{"delta": {}, "finish_reason": "stop"}]},
        {"choices": [], "usage": {"prompt_tokens": 12, "completion_tokens": 2}},
        "[DONE]",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == "https://api.example.test/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer test-secret"
        payload = json.loads(request.content)
        assert payload["stream"] is True
        assert payload["stream_options"] == {"include_usage": True}
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    transport = OpenAICompatibleTransport(_settings(), _resolver(), http_transport=httpx.MockTransport(handler))

    async def run():
        chunks = [chunk async for chunk in transport.stream(_request())]
        return chunks

    chunks = asyncio.run(run())
    assert "".join(chunk.text for chunk in chunks) == "Hello world"
    assert chunks[-1].input_tokens == 12
    assert chunks[-1].output_tokens == 2
    assert chunks[-2].finish_reason == "stop"


def test_api_stream_rejects_package_route_mismatch_before_network() -> None:
    request = _request()
    transport = OpenAICompatibleTransport(
        _settings(), _resolver(),
        http_transport=httpx.MockTransport(lambda _: pytest.fail("network must not be called")),
    )
    invalid = TransportRequest(
        provider=request.provider,
        model="different-model",
        messages=request.messages,
        request_id=request.request_id,
        task_package=request.task_package,
        serialized_package=request.serialized_package,
    )

    async def run():
        with pytest.raises(TransportError, match="route"):
            async for _ in transport.stream(invalid):
                pass

    asyncio.run(run())


def test_api_stream_reports_http_status_without_exposing_body() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(503, content=b"private provider response body")

    transport = OpenAICompatibleTransport(
        _settings(), _resolver(), http_transport=httpx.MockTransport(handler)
    )

    async def run():
        with pytest.raises(TransportError) as caught:
            async for _ in transport.stream(_request()):
                pass
        assert caught.value.retryable
        assert "private provider response body" not in str(caught.value)

    asyncio.run(run())


def test_api_stream_rejects_malformed_event() -> None:
    transport = OpenAICompatibleTransport(
        _settings(),
        _resolver(),
        http_transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=b"data: {not-json}\n\n")
        ),
    )

    async def run():
        with pytest.raises(TransportError, match="malformed"):
            async for _ in transport.stream(_request()):
                pass

    asyncio.run(run())


def test_api_stream_rejects_truncated_stream() -> None:
    transport = OpenAICompatibleTransport(
        _settings(),
        _resolver(),
        http_transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                content=_sse({"choices": [{"delta": {"content": "partial"}, "finish_reason": None}]}),
            )
        ),
    )

    async def run():
        with pytest.raises(TransportError, match="completion marker"):
            async for _ in transport.stream(_request()):
                pass

    asyncio.run(run())


def test_api_stream_cancellation_closes_response_stream() -> None:
    class BlockingStream(httpx.AsyncByteStream):
        def __init__(self) -> None:
            self.sent = False
            self.closed = asyncio.Event()

        async def __aiter__(self):
            if not self.sent:
                self.sent = True
                yield b'data: {"choices":[{"delta":{"content":"first"},"finish_reason":null}]}\n\n'
            await asyncio.Event().wait()

        async def aclose(self) -> None:
            self.closed.set()

    stream = BlockingStream()

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream, headers={"content-type": "text/event-stream"})

    transport = OpenAICompatibleTransport(
        _settings(), _resolver(), http_transport=httpx.MockTransport(handler)
    )

    async def run():
        received = asyncio.Event()

        async def consume():
            async for _ in transport.stream(_request()):
                received.set()

        task = asyncio.create_task(consume())
        await asyncio.wait_for(received.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stream.closed.is_set()

    asyncio.run(run())


def test_api_stream_requires_configured_credential() -> None:
    missing = CredentialResolver(_settings(), {})
    transport = OpenAICompatibleTransport(
        _settings(),
        missing,
        http_transport=httpx.MockTransport(lambda _: pytest.fail("network must not be called")),
    )

    async def run():
        with pytest.raises(Exception, match="RIFTAVYR_TEST_API_KEY"):
            async for _ in transport.stream(_request()):
                pass

    asyncio.run(run())


def test_qito_executor_records_partial_usage_when_stream_is_cancelled(tmp_path, monkeypatch) -> None:
    from qito.api import QITO
    from qito.contracts import QitoRequest
    from qito.executor import ExecutionRequest, ExecutionRoute
    from qito.transport import TransportChunk

    class BlockingTransport:
        async def generate(self, request):
            raise AssertionError("stream path expected")

        async def stream(self, request):
            yield TransportChunk(text="partial", input_tokens=7, output_tokens=3)
            await asyncio.Event().wait()

    qito = QITO(ai_settings=AIExecutionSettings(enabled=False))
    qito.register_transport("test-provider", BlockingTransport())
    recorded = []

    async def record(_request, **kwargs):
        recorded.append(kwargs)
        return ""

    monkeypatch.setattr(qito._executor, "_record", record)
    execution = ExecutionRequest(
        request=QitoRequest(
            application="stream-test",
            messages=[{"role": "user", "content": "stream"}],
            model="test-model",
            provider="test-provider",
            request_id="cancelled-stream",
        ),
        project="stream-test",
        project_root=tmp_path,
        scan_id="scan-stream",
        db_path=tmp_path / "usage.sqlite3",
        routes=(ExecutionRoute("test-provider", "test-model"),),
    )
    stream = qito._executor.stream(execution)

    async def run():
        started = asyncio.Event()

        async def consume():
            async for _ in stream:
                started.set()

        task = asyncio.create_task(consume())
        await asyncio.wait_for(started.wait(), timeout=20)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert recorded
    assert recorded[0]["status"] == "cancelled"
    assert recorded[0]["tin"] == 7
    assert recorded[0]["tout"] == 3


def test_qito_executor_uses_transport_stream_and_returns_normalized_result() -> None:
    from qito.api import QITO
    from qito.contracts import QitoRequest
    from qito.executor import ExecutionRequest, ExecutionRoute
    from qito.transport import TransportChunk

    class StreamingTransport:
        async def generate(self, request):
            raise AssertionError("QITO must consume the streaming interface")

        async def stream(self, request):
            yield TransportChunk(text="incremental ")
            yield TransportChunk(text="response", input_tokens=9, output_tokens=2, finish_reason="stop")

    qito = QITO(ai_settings=AIExecutionSettings(enabled=False))
    qito.register_transport("stream-provider", StreamingTransport())
    execution = ExecutionRequest(
        request=QitoRequest(
            application="stream-test",
            messages=[{"role": "user", "content": "stream"}],
            model="stream-model",
            provider="stream-provider",
            request_id="stream-complete",
            conversation_id="stream-conversation",
        ),
        project="stream-test",
        routes=(ExecutionRoute("stream-provider", "stream-model"),),
    )
    stream = qito._executor.stream(execution)

    async def run():
        chunks = [chunk async for chunk in stream]
        return chunks, stream.result

    chunks, result = asyncio.run(run())
    assert "".join(chunk.text for chunk in chunks) == "incremental response"
    assert result is not None
    assert result.response_original == "incremental response"
    assert result.input_tokens == 9 and result.output_tokens == 2
    assert result.normalized_response.request_id == "stream-complete"
    assert result.normalized_response.conversation_id == "stream-conversation"


def test_qito_executor_rejects_completed_stream_without_text() -> None:
    from qito.api import QITO
    from qito.contracts import QitoRequest
    from qito.executor import ExecutionRequest, ExecutionRoute
    from qito.transport import TransportChunk

    class EmptyTransport:
        async def generate(self, request):
            raise AssertionError("stream path expected")

        async def stream(self, request):
            yield TransportChunk(input_tokens=4, output_tokens=0, finish_reason="stop")

    qito = QITO(ai_settings=AIExecutionSettings(enabled=False))
    qito.register_transport("empty-provider", EmptyTransport())
    execution = ExecutionRequest(
        request=QitoRequest(
            application="stream-test",
            messages=[{"role": "user", "content": "stream"}],
            model="empty-model",
            provider="empty-provider",
        ),
        project="stream-test",
        routes=(ExecutionRoute("empty-provider", "empty-model"),),
    )
    stream = qito._executor.stream(execution)

    async def run():
        with pytest.raises(Exception, match="without response text"):
            async for _ in stream:
                pass

    asyncio.run(run())


def test_api_stream_supports_multiline_sse_data_fields() -> None:
    # SSE defines one event as the newline-joined value of repeated data fields.
    body = (
        b'data: {"choices":[{"delta":{"content":"multi"},\n'
        b'data: "finish_reason":null}]}\n\n'
        b'data: [DONE]\n\n'
    )
    transport = OpenAICompatibleTransport(
        _settings(), _resolver(),
        http_transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})
        ),
    )

    async def run():
        return [chunk async for chunk in transport.stream(_request())]

    chunks = asyncio.run(run())
    assert "".join(chunk.text for chunk in chunks) == "multi"


def test_qito_executor_records_usage_when_stream_fails_after_partial_output(tmp_path, monkeypatch) -> None:
    from qito.api import QITO
    from qito.contracts import QitoRequest
    from qito.executor import ExecutionRequest, ExecutionRoute
    from qito.transport import TransportChunk, TransportError

    class FailingTransport:
        async def generate(self, request):
            raise AssertionError("stream path expected")

        async def stream(self, request):
            yield TransportChunk(text="partial", input_tokens=11, output_tokens=4, cost_usd=0.02)
            raise TransportError("provider disconnected", retryable=True)

    controller = QITO(ai_settings=AIExecutionSettings(enabled=False))
    controller.register_transport("partial-provider", FailingTransport())
    recorded = []

    async def record(_request, **kwargs):
        recorded.append(kwargs)
        return ""

    monkeypatch.setattr(controller._executor, "_record", record)
    execution = ExecutionRequest(
        request=QitoRequest(
            application="stream-test", messages=[{"role": "user", "content": "stream"}],
            model="partial-model", provider="partial-provider", request_id="partial-failure",
        ),
        project="stream-test", project_root=tmp_path, scan_id="scan-partial",
        db_path=tmp_path / "usage.sqlite3",
        routes=(ExecutionRoute("partial-provider", "partial-model"),),
    )
    stream = controller._executor.stream(execution)

    async def run():
        with pytest.raises(Exception, match="provider disconnected"):
            async for _ in stream:
                pass

    asyncio.run(run())
    assert len(recorded) == 1
    assert recorded[0]["status"] == "partial_failed"
    assert recorded[0]["tin"] == 11
    assert recorded[0]["tout"] == 4
    assert recorded[0]["cost"] == 0.02


def test_qito_executor_records_consumer_closed_stream_as_incomplete(tmp_path, monkeypatch) -> None:
    from qito.api import QITO
    from qito.contracts import QitoRequest
    from qito.executor import ExecutionRequest, ExecutionRoute
    from qito.transport import TransportChunk

    class LongTransport:
        async def generate(self, request):
            raise AssertionError("stream path expected")

        async def stream(self, request):
            yield TransportChunk(text="first", input_tokens=5, output_tokens=1)
            yield TransportChunk(text="second")

    controller = QITO(ai_settings=AIExecutionSettings(enabled=False))
    controller.register_transport("close-provider", LongTransport())
    recorded = []

    async def record(_request, **kwargs):
        recorded.append(kwargs)
        return ""

    monkeypatch.setattr(controller._executor, "_record", record)
    execution = ExecutionRequest(
        request=QitoRequest(
            application="stream-test", messages=[{"role": "user", "content": "stream"}],
            model="close-model", provider="close-provider", request_id="consumer-close",
        ),
        project="stream-test", project_root=tmp_path, scan_id="scan-close",
        db_path=tmp_path / "usage.sqlite3",
        routes=(ExecutionRoute("close-provider", "close-model"),),
    )
    stream = controller._executor.stream(execution)

    async def run():
        iterator = stream.__aiter__()
        first = await anext(iterator)
        assert first.text == "first"
        await stream.aclose()

    asyncio.run(run())
    assert len(recorded) == 1
    assert recorded[0]["status"] == "consumer_closed"
    assert recorded[0]["tin"] == 5
    assert recorded[0]["tout"] == 1
