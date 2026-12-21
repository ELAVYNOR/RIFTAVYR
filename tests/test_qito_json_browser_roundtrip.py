from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from ai_agent.config.schema import AIAgentConfig
from ai_agent.contracts.common import AIRequest, ProjectIdentity, TaskType
from ai_agent.integrations.qito.client import QitoContextClient
from ai_agent.main import AIAgentApp
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from qito import QITO, ExecutionRequest, QitoRequest, QitoExecutionError
from qito.runtime_config import AIExecutionSettings, BrowserTransportSettings
from qito.task_package import deserialize_json
from qito.transport import TransportError

SCHEMA = {"type": "object", "required": ["label"], "additionalProperties": False,
          "properties": {"label": {"type": "string"}}}


class MockGateway:
    def __init__(self, settings=None):
        self.requests = []
        self.mode = "valid"
        self.packages = []

    async def initialize(self):
        pass

    async def shutdown(self):
        pass

    async def generate(self, request):
        self.requests.append(request)
        assert len(request.attachments) == 1
        path = Path(request.attachments[0])
        assert path.suffix == ".json"
        package = deserialize_json(path.read_bytes())
        self.packages.append(package)
        assert package.request_id == request.request_id
        assert package.conversation_id == request.conversation_id
        assert package.instruction in request.messages[-1].content
        label = package.instruction.split()[-1].rstrip(".")
        text = json.dumps({"label": label})
        if self.mode == "blank":
            text = "  "
        if self.mode == "schema":
            text = '{"unexpected": 7}'
        metadata = {
            "submission_confirmed": True, "completion_verified": True,
            "submitted_attachment_names": [path.name],
            "submitted_prompt_sha256": hashlib.sha256(request.messages[-1].content.encode()).hexdigest(),
            "response_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "response_character_count": len(text),
        }
        if self.mode == "missing_attachment":
            metadata["submitted_attachment_names"] = []
        if self.mode == "wrong_hash":
            metadata["response_sha256"] = "0" * 64
        return BrowserResponse(
            request_id=request.request_id, correlation_id=request.correlation_id,
            provider=request.provider, text=text, status=ExecutionStatus.COMPLETED,
            finish_reason="stop", metadata=metadata)

    async def stream(self, request):
        result = await self.generate(request)
        yield SimpleNamespace(type="text.delta", delta=result.text[:3], response=None)
        if self.mode != "missing_completion":
            yield SimpleNamespace(type="response.completed", delta=None, response=result)


def controller(monkeypatch):
    gateway = MockGateway()
    monkeypatch.setattr("qito.browser_transport.BrowserGateway", lambda _settings: gateway)
    return QITO(ai_settings=AIExecutionSettings(enabled=True, transport="browser",
                browser=BrowserTransportSettings(provider="chatgpt", profile="test-profile"))), gateway


def execution(root, request_id):
    return ExecutionRequest(
        request=QitoRequest(application="benign-demo", model="qito-configured",
                            request_id=request_id, conversation_id="demo-conversation",
                            messages=[{"role": "user", "content": "Return label blue."}]),
        project="benign-demo", project_root=str(root), scan_id="demo",
        db_path=str(root / "usage.sqlite3"), json_schema=SCHEMA)


@pytest.mark.asyncio
async def test_agent_qito_json_attachment_prompt_and_complete_output(qito_project_root, monkeypatch):
    qito, gateway = controller(monkeypatch)
    app = await AIAgentApp(AIAgentConfig(), qito=QitoContextClient(controller=qito)).start()
    try:
        for index, label in enumerate(("blue", "green")):
            response = await app.execute(AIRequest(
                project=ProjectIdentity("benign-demo"), task_type=TaskType.STRUCTURED,
                prompt=f"Return label {label}.", request_id=f"demo-{index}",
                conversation_id="demo-conversation", output_schema=SCHEMA,
                metadata={"project_root": str(qito_project_root), "scan_id": "demo"}))
            assert response.output == {"label": label}
            assert json.loads(response.text) == response.output
            assert response.execution.response_sha256 == hashlib.sha256(response.text.encode()).hexdigest()
            assert response.execution.conversation_id == "demo-conversation"
        assert gateway.requests[0].messages != gateway.requests[1].messages
        assert gateway.requests[0].attachments != gateway.requests[1].attachments
        assert all(p.metadata["expected_output"]["schema"] == SCHEMA for p in gateway.packages)
        assert not list((qito_project_root / "output" / "demo" / "qito" / "tasks").glob("*.txt"))
    finally:
        await app.stop()
        await qito.aclose()


@pytest.mark.parametrize("mode", ["blank", "schema", "missing_attachment", "wrong_hash"])
@pytest.mark.asyncio
async def test_invalid_browser_output_never_records_success(qito_project_root, monkeypatch, mode):
    qito, gateway = controller(monkeypatch)
    gateway.mode = mode
    try:
        with pytest.raises(QitoExecutionError):
            await qito.execute(execution(qito_project_root, "failure-" + mode))
        with sqlite3.connect(qito_project_root / "usage.sqlite3") as db:
            statuses = [row[0] for row in db.execute("select status from ai_usage_events")]
        assert statuses and "ok" not in statuses
    finally:
        await qito.aclose()


@pytest.mark.asyncio
async def test_browser_stream_returns_complete_capture_not_partial_delta(qito_project_root, monkeypatch):
    qito, gateway = controller(monkeypatch)
    try:
        stream = qito.stream(execution(qito_project_root, "stream-complete"))
        text = "".join([chunk.text async for chunk in stream])
        assert json.loads(text) == {"label": "blue"}
        assert stream.result.response_processed == text
        assert stream.result.normalized_response.provider_metadata["provider_metadata"]["completion_verified"]
        gateway.mode = "missing_completion"
        stream = qito.stream(execution(qito_project_root, "stream-incomplete"))
        with pytest.raises(QitoExecutionError):
            _ = [chunk async for chunk in stream]
        assert stream.result is None
    finally:
        await qito.aclose()


@pytest.mark.asyncio
async def test_delivery_requires_attachment_confirmation_before_and_after_send(tmp_path):
    from browser.browser_methods.input_delivery import InputDelivery
    from browser.browser_methods.output_capture import OutputCapture

    events = []
    path = tmp_path / "task.json"
    path.write_text('{"instruction":"Return blue"}')
    prompt = "Read the attached JSON and return blue."

    class Locator:
        @property
        def last(self):
            return self

        async def count(self):
            return 1

        async def set_input_files(self, paths):
            assert paths == [{"name": path.name, "mimeType": "application/json", "buffer": path.read_bytes()}]
            events.append("upload")

        async def fill(self, value):
            assert value == prompt
            events.append("fill")

        async def input_value(self):
            return prompt

        async def is_enabled(self):
            return True

        async def click(self):
            events.append("send")

        def nth(self, _index):
            return self

        async def get_attribute(self, name):
            return "user-id" if name == "data-message-id" else None

    class Page:
        def locator(self, _selector):
            return Locator()

        async def wait_for_function(self, _script, *, arg, timeout):
            assert arg["names"] == [path.name]
            events.append("submitted-attachment" if "ordinal" in arg else "upload-confirmed")

    async def is_textarea(_locator):
        return True

    async def confirm_submission(_page, index, submitted):
        assert index == 0 and submitted == prompt
        events.append("prompt-confirmed")

    receipt = await InputDelivery().deliver(
        page=Page(), composer=Locator(), send_button=Locator(), prompt=prompt,
        attachment_paths=(str(path),), request_id="r", correlation_id="c",
        account_id="demo", user_message_count_before=0, is_textarea=is_textarea,
        normalize_text=OutputCapture.normalize, confirm_submission=confirm_submission,
        attachment_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    assert events == ["upload", "upload-confirmed", "fill", "send",
                      "prompt-confirmed", "submitted-attachment"]
    assert receipt.attachment_names == (path.name,)
    assert receipt.submitted