from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from qito import QITO, ExecutionRequest, QitoRequest, load_ai_execution_settings
from qito.transport import TransportReply

API = ("ai:\n  enabled: true\n  transport: api\n  api:\n    provider: meta\n    model: muse-spark-1.3\n"
       "    base_url: https://api.meta.ai/v1\n    api_key_env: RIFTAVYR_LLM_API_KEY\n"
       "  browser:\n    provider: chatgpt\n    profile: default\n")


class FakeAPI:
    def __init__(self) -> None:
        self.requests = []

    async def generate(self, request):
        self.requests.append(request)
        return TransportReply(text="same answer", input_tokens=4, output_tokens=2, model=request.model)


class FakeGateway:
    def __init__(self) -> None:
        self.requests: list[BrowserRequest] = []

    async def initialize(self) -> None:
        return None

    async def generate(self, request: BrowserRequest) -> BrowserResponse:
        self.requests.append(request)
        return BrowserResponse(
            request_id=request.request_id, correlation_id=request.correlation_id, provider=request.provider,
            text="same answer", status=ExecutionStatus.COMPLETED, finish_reason="stop",
            input_tokens=4, output_tokens=2,
            metadata={"submission_confirmed": True, "completion_verified": True,
                      "submitted_attachment_names": [Path(p).name for p in request.attachments],
                      "submitted_prompt_sha256": hashlib.sha256(request.messages[-1].content.encode()).hexdigest(),
                      "response_sha256": hashlib.sha256(b"same answer").hexdigest(),
                      "response_character_count": len("same answer")})


async def _run(root: Path, transport: str):
    settings_file = root / "config" / "settings.yaml"
    settings_file.write_text(API.replace("transport: api", f"transport: {transport}"), encoding="utf-8")
    qito = QITO(ai_settings=load_ai_execution_settings(settings_file))
    if transport == "api":
        fake = FakeAPI()
        qito._transports.register("meta", fake, local=False, models=("muse-spark-1.3",), replace=False)
        qito._configured_transport_ready = True
    else:
        qito._ensure_configured_transport()
        fake = FakeGateway()
        qito._browser_transport._gateway = fake
        qito._browser_transport._initialized = True
    request = QitoRequest(application="agent_engine", model="agent-model", provider="agent-provider",
                          request_id="req-s11",
                          messages=[{"role": "user", "content": "enumerate the hosts"}])
    result = await qito.execute(ExecutionRequest(request=request, project="p", scan_id="scan-11"))
    return result, fake


@pytest.mark.parametrize("transport", ["api", "browser"])
async def test_only_the_setting_switches_the_transport(qito_project_root: Path, transport: str) -> None:
    result, fake = await _run(qito_project_root, transport)
    assert result.response_processed == "same answer"
    assert Path(result.artifacts["json"]).is_file()
    assert result.input_tokens == 4 and result.output_tokens == 2
    if transport == "api":
        assert Path(result.artifacts["txt"]).is_file()
        sent = fake.requests[0]
        assert json.loads(sent.serialized_package)["execution"]["transport"] == "api"
        assert "enumerate the hosts" in json.dumps(list(sent.messages))
    else:
        sent = fake.requests[0]
        assert sent.provider == "chatgpt" and sent.model is None
        assert "enumerate the hosts" in sent.messages[-1].content
        assert "txt" not in result.artifacts
        assert sent.attachments == (result.artifacts["json"],)
