from __future__ import annotations

import json
from pathlib import Path

from agents.model_settings import ModelSettings

from ai_agent.engine.agent_engine.config.models import _TurnGuardModel
from ai_agent.engine.agent_engine.config.qito_model import QitoBackedModel
from qito import QITO, ExecutionRequest, QitoRequest
from qito.runtime_config import AIExecutionSettings, APITransportSettings
from qito.transport import TransportReply

PROVIDER, MODEL = "meta", "muse-spark-1.3"


class FakeTransport:
    def __init__(self) -> None:
        self.requests = []

    async def generate(self, request):
        self.requests.append(request)
        return TransportReply(text="agent answer", input_tokens=4, output_tokens=2, model=MODEL)


def _qito(transport: FakeTransport) -> QITO:
    qito = QITO(ai_settings=AIExecutionSettings(
        enabled=True, transport="api",
        api=APITransportSettings(provider=PROVIDER, model=MODEL, base_url="https://api.meta.ai/v1")))
    qito._transports.register(PROVIDER, transport, local=False, models=(MODEL,), replace=False)
    qito._configured_transport_ready = True
    return qito


async def test_workflow_to_json_txt_to_prompt_to_answer(qito_project_root: Path) -> None:
    transport = FakeTransport()
    request = QitoRequest(
        application="agent_engine", model="agent-model", provider="agent-provider", request_id="req-s16",
        messages=[{"role": "system", "content": "You are an agent."},
                  {"role": "user", "content": "enumerate the hosts"}])
    result = await _qito(transport).execute(
        ExecutionRequest(request=request, project="p", scan_id="scan-16"))
    assert result.response_processed == "agent answer"
    json_path, txt_path = Path(result.artifacts["json"]), Path(result.artifacts["txt"])
    assert json_path.is_file() and txt_path.is_file() and "req-s16" in json_path.name
    assert json.loads(json_path.read_text())["metadata"]["intake"]["instruction"] == "enumerate the hosts"
    sent = transport.requests[0]
    assert (sent.provider, sent.model) == (PROVIDER, MODEL)
    assert "enumerate the hosts" in json.dumps(list(sent.messages))
    assert json.loads(sent.serialized_package)["execution"]["transport"] == "api"


async def test_engine_model_returns_answer_and_ignores_agent_fields(qito_project_root: Path) -> None:
    transport = FakeTransport()
    model = _TurnGuardModel(QitoBackedModel("agent-chosen-model", controller=_qito(transport)), model_name="agent-chosen-model")
    response = await model.get_response(
        "You are an agent.", [{"role": "user", "content": "scan it"}], ModelSettings(), [], None, [], None,
        previous_response_id=None, conversation_id=None, prompt=None)
    assert response.output[0].content[0].text == "agent answer"
    assert (transport.requests[0].provider, transport.requests[0].model) == (PROVIDER, MODEL)
