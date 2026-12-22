from __future__ import annotations

import asyncio
import json

import pytest

from qito import QITO, ExecutionRequest, QitoRequest
from qito.runtime_config import AIExecutionSettings, APITransportSettings, BrowserTransportSettings
from qito.transport import TransportChunk, TransportReply, TransportRequest

SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}}}
TOOL = {"name": "lookup", "description": "look up", "parameters": {"type": "object"}}


class FakeTransport:
    def __init__(self, text: str = '{"verdict": "ok"}') -> None:
        self.text, self.requests, self.loops = text, [], []

    async def generate(self, request):
        self.requests.append(request)
        self.loops.append(asyncio.get_running_loop())
        return TransportReply(text=self.text, input_tokens=5, output_tokens=2, model=request.model)

    async def stream(self, request):
        self.requests.append(request)
        yield TransportChunk(text="a ")
        yield TransportChunk(text="b")
        yield TransportChunk(input_tokens=5, output_tokens=2)


@pytest.fixture(autouse=True)
def _root(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.yaml").write_text("ai:\n  enabled: true\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))


def _qito(kind: str, transport: FakeTransport) -> QITO:
    if kind == "api":
        settings = AIExecutionSettings(enabled=True, transport="api", api=APITransportSettings(
            provider="meta", model="muse-spark-1.3", base_url="https://api.meta.ai/v1"))
        name, models = "meta", ("muse-spark-1.3",)
    else:
        settings = AIExecutionSettings(enabled=True, transport="browser",
                                       browser=BrowserTransportSettings("chatgpt", "default"))
        name, models = "chatgpt", ()
    qito = QITO(ai_settings=settings)
    qito._transports.register(name, transport, local=False, models=models, replace=False)
    qito._configured_transport_ready = True
    return qito


def _req(metadata=None, **kw) -> ExecutionRequest:
    request = QitoRequest(application="agent_engine", model="x", provider="x",
                          messages=[{"role": "user", "content": "go"}], metadata=metadata or {})
    return ExecutionRequest(request=request, project="p", scan_id="s", **kw)


@pytest.mark.parametrize("kind", ["api", "browser"])
async def test_structured_request_same_result_shape(kind: str) -> None:
    transport = FakeTransport()
    result = await _qito(kind, transport).execute(_req(options={"expected_output": {"schema": SCHEMA}}))
    assert result.structured == {"verdict": "ok"}
    assert result.normalized_response.format == "json"
    assert "verdict" in transport.requests[0].messages[0]["content"]


@pytest.mark.parametrize("kind", ["api", "browser"])
async def test_tool_call_text_is_parsed_back(kind: str) -> None:
    reply = '```tool_calls\n[{"name": "lookup", "arguments": {"h": "a"}}]\n```'
    transport = FakeTransport(reply)
    result = await _qito(kind, transport).execute(_req(tools=(TOOL,)))
    assert result.tool_calls[0]["name"] == "lookup"
    assert transport.requests[0].tools == ()
    assert "lookup" in transport.requests[0].messages[0]["content"]


async def test_browser_transport_accepts_schema_and_tools(tmp_path) -> None:
    pytest.importorskip("browser.browser_gateway")
    from qito.browser_transport import BrowserGatewayTransport
    from qito.task_package import build_task_package, serialize_json

    package = build_task_package(request_id="r", conversation_id="c", instruction="go",
                                 messages=({"role": "user", "content": "go"},), transport="browser",
                                 provider="chatgpt", model="chatgpt-web")
    transport = BrowserGatewayTransport.__new__(BrowserGatewayTransport)
    transport._settings = AIExecutionSettings(enabled=True, transport="browser")
    path = tmp_path / "task.json"
    path.write_bytes(serialize_json(package))
    browser_request = transport._browser_request(TransportRequest(
        provider="chatgpt", model="chatgpt-web", messages=package.messages, request_id="r",
        task_package=package, serialized_package=serialize_json(package),
        json_schema=SCHEMA, tools=(TOOL,), task_json_path=str(path)))
    assert "Current objective: go" in browser_request.messages[0].content
    assert browser_request.attachments == (str(path.resolve()),)


@pytest.mark.parametrize("kind", ["api", "browser"])
async def test_stream_result_is_set_with_usage(kind: str) -> None:
    stream = _qito(kind, FakeTransport()).stream(_req())
    text = "".join([chunk.text async for chunk in stream])
    assert text == "a b"
    assert stream.result is not None
    assert (stream.result.input_tokens, stream.result.output_tokens) == (5, 2)
    assert stream.result.receipt_token is not None


def test_execute_sync_twice_uses_one_loop() -> None:
    transport = FakeTransport()
    qito = _qito("browser", transport)
    first, second = qito.execute_sync(_req()), qito.execute_sync(_req())
    assert first.response_processed == second.response_processed
    assert len(transport.loops) == 2 and transport.loops[0] is transport.loops[1]


async def test_only_settings_choose_transport(monkeypatch) -> None:
    monkeypatch.setenv("RIFTAVYR_AI_TRANSPORT", "browser")
    transport = FakeTransport()
    result = await _qito("api", transport).execute(_req(
        options={"transport": "browser"}, metadata={"transport": "browser"}))
    assert json.loads(transport.requests[0].serialized_package)["execution"]["transport"] == "api"
    assert result.provider == "meta"
