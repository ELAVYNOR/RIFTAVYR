from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from agents import FunctionTool
from agents.model_settings import ModelSettings

from ai_agent.engine.agent_engine.config import models as engine_models
from ai_agent.engine.agent_engine.config import qito_model
from ai_agent.engine.agent_engine.config.models import _TurnGuardModel
from ai_agent.engine.agent_engine.config.qito_model import QitoBackedModel
from qito import QITO
from qito.runtime_config import AIExecutionSettings, APITransportSettings
from qito.transport import TransportChunk, TransportReply

PROVIDER, MODEL = "meta", "muse-spark-1.3"
TOOL_REPLY = '```tool_calls\n[{"name": "lookup", "arguments": {"host": "a.example"}}]\n```'


class FakeTransport:
    def __init__(self, text: str = "hello from qito", pieces: tuple[str, ...] = ()) -> None:
        self.text, self.pieces, self.requests = text, pieces, []

    async def generate(self, request):
        self.requests.append(request)
        return TransportReply(text=self.text, input_tokens=7, output_tokens=3, model=MODEL)

    async def stream(self, request):
        self.requests.append(request)
        for piece in self.pieces:
            yield TransportChunk(text=piece)
        yield TransportChunk(text="", input_tokens=7, output_tokens=3)


@pytest.fixture(autouse=True)
def _project_root(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.yaml").write_text(
        "ai:\n  enabled: true\n  transport: api\n  api:\n    provider: meta\n    model: muse-spark-1.3\n"
        "    base_url: https://api.meta.ai/v1\n    api_key_env: RIFTAVYR_LLM_API_KEY\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))


def _controller(transport: FakeTransport) -> QITO:
    settings = AIExecutionSettings(
        enabled=True, transport="api",
        api=APITransportSettings(provider=PROVIDER, model=MODEL, base_url="https://api.meta.ai/v1"),
    )
    qito = QITO(ai_settings=settings)
    qito._transports.register(PROVIDER, transport, local=False, models=(MODEL,), replace=False)
    qito._configured_transport_ready = True
    return qito


def _guarded(qito: QITO) -> _TurnGuardModel:
    return _TurnGuardModel(QitoBackedModel(MODEL, controller=qito), model_name=MODEL)


def _tool() -> FunctionTool:
    async def invoke(ctx, args):  # pragma: no cover - never invoked
        return "ok"

    return FunctionTool(
        name="lookup", description="look up a host",
        params_json_schema={"type": "object", "properties": {"host": {"type": "string"}}},
        on_invoke_tool=invoke,
    )


async def _call(model, tools=()):
    return await model.get_response(
        "You are an agent.", [{"role": "user", "content": "scan it"}], ModelSettings(), list(tools),
        None, [], None, previous_response_id=None, conversation_id=None, prompt=None,
    )


async def test_engine_call_reaches_qito_and_returns_text() -> None:
    transport = FakeTransport()
    response = await _call(_guarded(_controller(transport)))
    assert response.output[0].content[0].text == "hello from qito"
    assert response.usage.input_tokens == 7 and response.usage.output_tokens == 3
    assert len(transport.requests) == 1
    assert "scan it" in json.dumps(list(transport.requests[0].messages))


async def test_stream_returns_chunks_in_order() -> None:
    transport = FakeTransport(pieces=("one ", "two ", "three"))
    model = _guarded(_controller(transport))
    events = [
        event async for event in model.stream_response(
            "sys", [{"role": "user", "content": "go"}], ModelSettings(), [], None, [], None,
            previous_response_id=None, conversation_id=None, prompt=None,
        )
    ]
    deltas = [e.delta for e in events if e.type == "response.output_text.delta"]
    assert "".join(deltas) == "one two three"
    assert events[-1].type == "response.completed"
    assert events[-1].response.output[0].content[0].text == "one two three"


async def test_tool_call_becomes_engine_tool_call() -> None:
    transport = FakeTransport(text=TOOL_REPLY)
    response = await _call(_guarded(_controller(transport)), tools=[_tool()])
    call = next(item for item in response.output if item.type == "function_call")
    assert call.name == "lookup" and json.loads(call.arguments) == {"host": "a.example"}
    assert "lookup" in json.dumps(list(transport.requests[0].messages))


def test_engine_never_reads_provider_key_or_url(monkeypatch) -> None:
    source = Path(qito_model.__file__).read_text(encoding="utf-8")
    for forbidden in ("api_key", "base_url", "api_base", "OPENAI_", "os.environ", "dispatch_native", "NativeCall"):
        assert forbidden not in source
    for name in ("OPENAI_API_KEY", "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(qito_model, "qito_ai_enabled", lambda: True)
    settings = type("S", (), {
        "llm": type("L", (), {"model": MODEL, "api_key": "sk-secret", "api_base": "https://x.example"})(),
        "telemetry": type("T", (), {"run_record_timings": False})(),
    })()
    monkeypatch.setattr(engine_models._engine_host, "load", lambda *args, **kwargs: (lambda *a, **k: None))
    engine_models.configure_sdk_model_defaults(settings)
    assert "OPENAI_API_KEY" not in os.environ and "OPENAI_BASE_URL" not in os.environ
    assert not hasattr(engine_models, "dispatch_native")
    assert "dispatch_native" not in Path(engine_models.__file__).read_text(encoding="utf-8")
