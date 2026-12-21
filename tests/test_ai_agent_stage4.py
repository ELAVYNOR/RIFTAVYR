import asyncio
import json
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from ai_agent.contracts.common import AIRequest, ExecutionState, ProjectIdentity, TaskType
from ai_agent.core.errors import AIAgentError, InvalidModelOutputError
from ai_agent.engine.intelligence.agent_quality import evaluate_agent_quality
from ai_agent.integrations.qito.client import QitoContextClient
from ai_agent.main import AIAgentApp
from ai_agent.monitoring.telemetry import Telemetry
from ai_agent.verification.output import OutputVerifier, validate_schema
from ai_agent.verification.response import extract_chat_text, extract_json_object, finish_reason


def test_telemetry_nested_isolation(caplog):
    caplog.set_level("DEBUG", logger="ai_agent")
    events = []
    telemetry = Telemetry()
    marker = "synthetic-private-marker"
    data = {"layers": [{"Authorization": marker, "prompt": marker, "tokens": 6,
                        "response": {"completion": marker}, "latency_ms": 1.5,
                        "password": 123456, "cached_input_tokens": 4}],
            "tuple": ({"api_key": marker},)}
    data["cycle"] = data

    def mutate(event, fields):
        fields["metadata"]["layers"].clear()
        raise ValueError(marker)

    telemetry.add_sink(mutate)
    telemetry.add_sink(lambda event, fields: events.append(fields))
    telemetry.emit("example", metadata=data, project="demo", prompt_id="ref")
    data["layers"].clear()
    first = telemetry.snapshot()
    assert marker not in repr((first, events, caplog.text))
    assert first["counters"] == {"example": 1}
    row = first["events"][0]["metadata"]["layers"][0]
    assert row["password"] == "[redacted]"
    assert (row["tokens"], row["cached_input_tokens"], row["latency_ms"]) == (6, 4, 1.5)
    assert events[0]["metadata"]["layers"][0] == row
    row.clear()
    assert telemetry.snapshot()["events"][0]["metadata"]["layers"][0]["tokens"] == 6


def test_project_sink_routing():
    t = Telemetry()
    received, global_events = [], []
    t.add_sink(lambda event, fields: received.append(event), project="demo")
    t.add_sink(lambda event, fields: global_events.append(event))
    t.emit("lifecycle")
    t.emit("other", project="other")
    t.emit("own", project="demo")
    assert received == ["own"]
    assert global_events == ["lifecycle", "other", "own"]


@pytest.mark.parametrize("schema", [{"type": 1}, {"type": []}, {"type": "unknown"},
                                    {"required": None}, {"properties": None}, {"enum": 1}])
def test_invalid_schema_diagnostics(schema):
    assert validate_schema({}, schema)
    with pytest.raises(InvalidModelOutputError):
        OutputVerifier().verify("{}", schema)


@pytest.mark.parametrize("value,schema", [
    (True, {"enum": [1]}), ({"x": [False]}, {"const": {"x": [0]}}),
    (3, {"minimum": None}), ("hi", {"minLength": "3"}), ([], {"maxItems": {}}),
])
def test_invalid_schema_comparisons(value, schema):
    assert validate_schema(value, schema)


def test_reference_corpus():
    schema = {"type": "object", "required": ["ref", "rows", "ok"],
              "properties": {"ref": {"type": "string"}, "ok": {"type": "boolean"},
                             "rows": {"type": "array", "items": {"type": ["integer", "null"]}}}}
    for index in range(120):
        source = {"ref": f'नमस्ते {{id}} "item" {index}', "ok": bool(index % 2),
                  "rows": [None, index, -index], "label": "line\nbreak"}
        raw = json.dumps(source, ensure_ascii=bool(index % 2))
        envelope = (raw, "```json\n" + raw + "\n```", "Sample {placeholder}: " + raw)[index % 3]
        assert OutputVerifier().verify(envelope, schema) == source
        assert extract_json_object(envelope) == source
    for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":1e500}', '{} {}', '[{"x":1}]'):
        assert extract_json_object(raw) is None
    for bad in (None, 1, {"choices": [3]}, {"choices": [{"message": "wrong"}]}):
        assert extract_chat_text(bad) == finish_reason(bad) == ""


def test_report_reference_counts():
    rows = [{"agent_id": "a", "evidence_ids": ["fixture-1"]},
            {"agent_id": "a", "evidence_refs": [" "]},
            {"agent_id": "a", "http_exchange_ids": [None]},
            {"agent_id": "a", "http_exchange_ids": ["fixture-2"]}]
    data = evaluate_agent_quality(reports=rows)
    assert data["overall"]["traceable_report_count"] == 2
    assert data["agents"][0]["report_traceability_rate"] == 0.5
    assert data["evidence_verification_verified_test_count"] == 0


def test_run_history_bad_records(tmp_path):
    from ai_agent.engine.agent_engine.report.runs import _load_json, _summarize

    file = tmp_path / "run.json"
    file.write_bytes(b"\xff")
    assert _load_json(file, default={}) == {}
    summary = _summarize(tmp_path, {"status": "failed", "targets_info": 1, "instruction": "demo"})
    assert asdict(summary)["status"] == "failed" and summary.target == "demo"


class LocalController:
    def __init__(self, **changes):
        self.seen = []
        self.changes = changes

    async def execute(self, request):
        self.seen.append(request)
        fields = dict(response_processed="green", provider="fixture", model="fixture-model",
                      input_tokens=9, output_tokens=2, cost_usd=None, cost_known=False,
                      conversation_id=request.request.conversation_id, finish_reason="stop",
                      usage_details={"cached_input_tokens": 4, "provider_token_source": "provider_reported"})
        return SimpleNamespace(**{**fields, **self.changes})


def request():
    return AIRequest(project=ProjectIdentity("demo"), task_type=TaskType.GENERATE,
                     prompt="Name a color", conversation_id="demo-conversation", correlation_id="trace-1")


@pytest.mark.asyncio
async def test_qito_roundtrip_and_accounting():
    controller = LocalController()
    app = await AIAgentApp({}, qito=QitoContextClient(controller)).start()
    try:
        response = await app.execute(request())
        wire, = controller.seen
        assert wire.routes == ()
        assert (wire.request.provider, wire.request.model) == ("qito", "qito-configured")
        assert response.text == "green"
        assert response.execution.conversation_id == "demo-conversation"
        assert response.usage.total_tokens == 11
        assert app.usage.summary()["calls"] == 1
        event = app.telemetry.snapshot()["events"][-1]
        assert event["cached_input_tokens"] == 4 and event["tokens"] == 11
        assert event["provider_token_source"] == "provider_reported"
        assert event["cost_known"] is False and event["cost_usd"] is None
        assert event["model"] == "fixture-model"
    finally:
        await app.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [{"finish_reason": "length"},
                                     {"normalized_response": {"status": "incomplete"}},
                                     {"normalized_response": {"metadata": {"finish_reason": "max_tokens"}}}])
async def test_partial_reply_is_not_success(fields):
    controller = LocalController(**fields)
    app = await AIAgentApp({}, qito=QitoContextClient(controller)).start()
    req = request()
    try:
        with pytest.raises(InvalidModelOutputError):
            await app.execute(req)
        assert app.status(req.request_id).state == ExecutionState.FAILED
        assert app.usage.summary()["attempts"]["failed"] == 1
        assert app.usage.summary()["input_tokens"] == 9
        event = app.telemetry.snapshot()["events"][-1]
        assert event["status"] == "incomplete" and event["correlation_id"] == "trace-1"
    finally:
        await app.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [True, False])
async def test_terminal_events(cancel):
    class Broken:
        async def execute(self, request):
            if cancel:
                raise asyncio.CancelledError()
            raise RuntimeError("private-marker")

    app = await AIAgentApp({}, qito=QitoContextClient(Broken())).start()
    try:
        req = request()
        with pytest.raises(asyncio.CancelledError if cancel else AIAgentError):
            await app.execute(req)
        terminal = app.telemetry.snapshot()["events"][-1]
        status = "cancelled" if cancel else "failed"
        assert terminal["event"] == "request_" + status
        assert terminal["status"] == status
        assert terminal["duration_ms"] >= 0 and terminal["request_id"] == req.request_id
        assert terminal["correlation_id"] == "trace-1" and "private-marker" not in repr(terminal)
        assert app.usage.summary()["attempts"]["failed"] == 1
    finally:
        await app.stop()


@pytest.mark.asyncio
async def test_connection_helpers_do_not_retain_caller_secrets(monkeypatch):
    from ai_agent.integrations import completion, connection

    seen = []

    class App(AIAgentApp):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            seen.append((dict(self._env), self.config.providers))

    monkeypatch.setattr(completion, "AIAgentApp", App)
    monkeypatch.setattr(connection, "AIAgentApp", App)
    monkeypatch.setattr(completion, "_POOL", {})
    marker = "dummy-caller-key"
    controller = LocalController()
    gateway = QitoContextClient(controller)
    try:
        await completion.complete_text(
            completion.ConnectionSpec("legacy", "model", "https://example.invalid", marker),
            project="demo", prompt="Name a color", max_tokens=20, timeout_sec=5, gateway=gateway)
        await connection.complete_with_connection(
            {"litellm_id": "legacy/model", "key": marker}, project="demo", system="", user="Name a color",
            max_tokens=20, timeout=5, gateway=QitoContextClient(controller))
        assert len(seen) == len(controller.seen) == 2
        assert marker not in repr((seen, controller.seen))
        assert all(not spec.api_key_env for _, specs in seen for spec in specs)
        assert all(not call.routes for call in controller.seen)
    finally:
        for app, _ in completion._POOL.values():
            await app.stop()


@pytest.mark.asyncio
async def test_stream_without_result_has_no_completed_event():
    from ai_agent.engine.agent_engine.config.qito_model import QitoBackedModel

    class MissingResult:
        result = None

        async def __aiter__(self):
            yield SimpleNamespace(text="partial")

    model = QitoBackedModel(controller=SimpleNamespace(stream=lambda request: MissingResult()))
    events = []
    with pytest.raises(InvalidModelOutputError):
        async for event in model.stream_response("demo", "Name a color", None, [], None, [], None):
            events.append(event.type)
    assert "response.completed" not in events


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["api", "browser"])
async def test_real_qito_with_offline_transport(mode, tmp_path, monkeypatch):
    from qito import QITO
    from qito.runtime_config import AIExecutionSettings, APITransportSettings
    from qito.transport import TransportReply

    (tmp_path / "config").mkdir()
    (tmp_path / "config/settings.yaml").write_text("assessment: {}\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
    settings = AIExecutionSettings(enabled=True, transport=mode, api=APITransportSettings(
        provider="fixture", model="color", base_url="https://example.invalid/v1",
        input_cost_per_1k=1.0, output_cost_per_1k=2.0, cached_input_cost_per_1k=0.5))
    controller = QITO(ai_settings=settings)
    chosen = ("fixture", "color") if mode == "api" else ("chatgpt", "chatgpt-web")
    seen = []

    class OfflineTransport:
        async def generate(self, req):
            seen.append((req.provider, req.model))
            assert b"Name a color" in req.serialized_package
            assert json.loads(req.serialized_package)["execution"]["transport"] == mode
            return TransportReply(text="green", input_tokens=9, output_tokens=2, cached_input_tokens=4,
                                  finish_reason="stop", model=req.model)

    transport_class = ("qito.configured_transport.OpenAICompatibleTransport" if mode == "api"
                       else "qito.browser_transport.BrowserGatewayTransport")
    monkeypatch.setattr(transport_class + ".generate", OfflineTransport.generate)
    app = await AIAgentApp({}, qito=QitoContextClient(controller)).start()
    try:
        for _ in range(2):
            answer = await app.execute(request())
            assert answer.text == "green"
            assert answer.execution.conversation_id == "demo-conversation"
            assert (answer.execution.provider, answer.execution.model) == chosen
            assert answer.execution.cached_input_tokens == 4
            if mode == "api":
                assert answer.usage.cost_usd == pytest.approx(0.011)
                assert answer.execution.cost_source == "estimated_cached_rates"
        assert seen == [chosen, chosen]
        assert app.usage.summary()["input_tokens"] == 18
    finally:
        await app.stop()
        await controller.aclose()


@pytest.mark.asyncio
async def test_report_provenance_matches_benign_source():
    sources = {"letter-1": "blue", "letter-2": "green"}
    record = {"source": "letter-2", "value": "green"}
    optimization = SimpleNamespace(evidence_refs=sources, integrity_ok=True)
    controller = LocalController(response_processed=json.dumps(record), optimization=optimization)
    app = await AIAgentApp({}, qito=QitoContextClient(controller)).start()
    try:
        result = await app.execute(AIRequest(
            project=ProjectIdentity("demo"), task_type=TaskType.STRUCTURED, prompt="Return the second color",
            output_schema={"type": "object", "required": ["source", "value"],
                           "properties": {"source": {"enum": list(sources)}, "value": {"type": "string"}}}))
        saved = json.loads(json.dumps(result.to_dict()))
        assert saved["output"] == record
        assert saved["output"]["source"] in saved["execution"]["evidence_refs"]
        assert saved["output"]["value"] == sources[saved["output"]["source"]]
    finally:
        await app.stop()
