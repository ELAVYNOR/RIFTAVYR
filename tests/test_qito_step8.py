from __future__ import annotations

import json
from pathlib import Path

import pytest

from qito import QITO, ExecutionRequest, QitoRequest
from qito.runtime_config import AIExecutionSettings, APITransportSettings
from qito.transport import TransportReply

PROVIDER, MODEL = "meta", "muse-spark-1.3"
SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}}}


class FakeTransport:
    def __init__(self) -> None:
        self.requests = []

    async def generate(self, request):
        self.requests.append(request)
        return TransportReply(text='{"verdict":"done"}', input_tokens=5, output_tokens=2, model=MODEL)


@pytest.fixture()
def root(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.yaml").write_text("ai:\n  enabled: true\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
    return tmp_path


def _qito(transport: FakeTransport) -> QITO:
    qito = QITO(ai_settings=AIExecutionSettings(
        enabled=True, transport="api",
        api=APITransportSettings(provider=PROVIDER, model=MODEL, base_url="https://api.meta.ai/v1")))
    qito._transports.register(PROVIDER, transport, local=False, models=(MODEL,), replace=False)
    qito._configured_transport_ready = True
    return qito


def _request(**extra) -> ExecutionRequest:
    request = QitoRequest(
        application="agent_engine", model="agent-chosen", provider="agent-chosen", request_id="req-step8",
        messages=[{"role": "system", "content": "You are an agent."}, {"role": "user", "content": "scan it"}],
        metadata=extra.pop("metadata", {}))
    return ExecutionRequest(request=request, project="p", scan_id="scan-1", **extra)


async def test_json_and_txt_files_created_and_returned(root: Path) -> None:
    result = await _qito(FakeTransport()).execute(_request(
        options={"expected_output": {"format": "json", "schema": SCHEMA}},
        metadata={"constraints": ["be brief"]}))
    json_path, txt_path = Path(result.artifacts["json"]), Path(result.artifacts["txt"])
    assert json_path.name == "qito-req-step8.json" and txt_path.name == "qito-req-step8.txt"
    assert json_path.parent == root / "output" / "scan-1" / "qito" / "tasks"
    data = json.loads(json_path.read_text())
    assert data["metadata"]["intake"]["instruction"] == "scan it"
    assert data["metadata"]["intake"]["expected_output"]["schema"] == SCHEMA
    text = txt_path.read_text()
    assert "[EXPECTED_OUTPUT]" in text and "be brief" in text
    assert result.normalized_response.provider_metadata["qito_artifacts"] == result.artifacts


async def test_final_prompt_is_built_from_artifacts(root: Path) -> None:
    transport = FakeTransport()
    result = await _qito(transport).execute(_request(
        options={"expected_output": {"format": "json", "schema": SCHEMA}}, metadata={"constraints": ["be brief"]}))
    sent = transport.requests[0]
    stored = json.loads(Path(result.artifacts["json"]).read_text())["task"]["messages"]
    assert [m["content"] for m in sent.messages][1:] == [m["content"] for m in stored][1:]
    system = sent.messages[0]["content"]
    assert system.startswith("You are an agent.") and "be brief" in system and '"verdict"' in system
    assert json.loads(sent.serialized_package)["metadata"]["artifact_json"] == result.artifacts["json"]


async def test_agent_supplied_model_provider_transport_fields_are_ignored(root: Path) -> None:
    transport = FakeTransport()
    junk = {"model": "evil", "provider": "evil", "transport": "browser", "api_key": "sk-x", "base_url": "https://evil"}
    result = await _qito(transport).execute(_request(metadata=dict(junk), options=dict(junk)))
    sent = transport.requests[0]
    assert (sent.provider, sent.model) == (PROVIDER, MODEL)
    assert dict(sent.options) == {}
    blob = Path(result.artifacts["json"]).read_text() + Path(result.artifacts["txt"]).read_text()
    for value in ("evil", "sk-x", "browser"):
        assert value not in blob
    assert json.loads(sent.serialized_package)["execution"] == {"transport": "api", "provider": PROVIDER, "model": MODEL}
