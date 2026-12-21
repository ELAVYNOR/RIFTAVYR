"""Agent Engine model that gets every answer from QITO. It never sees a provider, URL or API key."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

from agents.items import ModelResponse
from agents.models.interface import Model
from agents.usage import Usage
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
    ResponseTextDeltaEvent,
)

from ai_agent.verification.response import verify_completion

_PROJECT = "riftavyr-agent-engine"


def _qito() -> Any:
    from qito import shared_controller

    return shared_controller()


def qito_ai_enabled() -> bool:
    try:
        return bool(_qito().ai_settings.enabled)
    except ImportError:
        return False


def _dump(item: Any) -> Any:
    if callable(getattr(item, "model_dump", None)):
        return item.model_dump(exclude_none=True)
    return item


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for part in content or []:
        part = _dump(part)
        if isinstance(part, dict):
            parts.append(str(part.get("text") or part.get("refusal") or ""))
        else:
            parts.append(str(part))
    return "\n".join(p for p in parts if p)


def _tool_specs(tools: list[Any], handoffs: list[Any]) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for tool in tools:
        name = getattr(tool, "name", None)
        if name:
            specs.append({"name": name, "description": getattr(tool, "description", "") or "",
                          "parameters": getattr(tool, "params_json_schema", None) or {}})
    for handoff in handoffs:
        name = getattr(handoff, "tool_name", None)
        if name:
            specs.append({"name": name, "description": getattr(handoff, "tool_description", "") or "",
                          "parameters": getattr(handoff, "input_json_schema", None) or {}})
    return specs


def _messages(system: str | None, model_input: str | list[Any]) -> list[dict[str, Any]]:
    from qito.tool_calls import render_tool_calls

    messages: list[dict[str, Any]] = []
    if system:
        messages.append({"role": "system", "content": system})
    if isinstance(model_input, str):
        messages.append({"role": "user", "content": model_input})
        return messages
    for raw in model_input:
        item = _dump(raw)
        if not isinstance(item, dict):
            messages.append({"role": "user", "content": str(item)})
            continue
        kind = item.get("type")
        if kind == "function_call":
            call = {"id": item.get("call_id", ""), "name": item.get("name", ""),
                    "arguments": _loads(item.get("arguments"))}
            messages.append({"role": "assistant", "content": render_tool_calls([call])})
        elif kind == "function_call_output":
            out = item.get("output")
            messages.append({"role": "user", "content":
                             f"Tool result (call_id={item.get('call_id', '')}):\n{_text(out) if not isinstance(out, str) else out}"})
        elif kind == "reasoning":
            continue
        else:
            role = str(item.get("role") or "user")
            messages.append({"role": "system" if role == "developer" else role,
                             "content": _text(item.get("content"))})
    return messages


def _loads(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {}
    return value if value is not None else {}


def _output_items(text: str) -> list[Any]:
    from qito.tool_calls import parse_tool_calls

    clean, calls = parse_tool_calls(text)
    items: list[Any] = []
    if clean or not calls:
        items.append(ResponseOutputMessage(
            id=f"msg_{uuid.uuid4().hex}", type="message", role="assistant", status="completed",
            content=[ResponseOutputText(text=clean, type="output_text", annotations=[])]))
    for call in calls:
        items.append(ResponseFunctionToolCall(
            id=f"fc_{uuid.uuid4().hex}", call_id=call["id"] or f"call_{uuid.uuid4().hex}",
            name=call["name"], arguments=call["arguments"], type="function_call", status="completed"))
    return items


def _usage(result: Any) -> Usage:
    tin = int(getattr(result, "input_tokens", None) or 0)
    tout = int(getattr(result, "output_tokens", None) or 0)
    return Usage(requests=1, input_tokens=tin, output_tokens=tout, total_tokens=tin + tout)


class QitoBackedModel(Model):
    """Packs an engine turn into a QITO request and converts QITO's answer back."""

    def __init__(self, model_name: str = "", *, controller: Any | None = None, project: str = _PROJECT) -> None:
        self._model_name = model_name or "qito-configured"
        self._controller = controller
        self._project = project
        self._conversation_id = uuid.uuid4().hex

    def _qito(self) -> Any:
        return self._controller if self._controller is not None else _qito()

    async def close(self) -> None:
        return None

    def _request(self, system, model_input, model_settings, tools, handoffs, output_schema, conversation_id):
        from qito import ExecutionRequest, QitoRequest
        from qito.tool_calls import render_tools_prompt

        system_parts = [system or ""]
        tools_prompt = render_tools_prompt(_tool_specs(list(tools or []), list(handoffs or [])))
        if tools_prompt:
            system_parts.append(tools_prompt)
        expected = ({"format": "json", "schema": output_schema.json_schema()}
                    if output_schema is not None and not output_schema.is_plain_text() else {})
        messages = _messages("\n\n".join(p for p in system_parts if p) or None, model_input)
        conversation = conversation_id or self._conversation_id
        qreq = QitoRequest(
            application="agent_engine", messages=messages, model=self._model_name, provider="qito",
            task_type="general", request_id=uuid.uuid4().hex, conversation_id=conversation,
            metadata={"conversation_id": conversation, "stage": "ai_agent_investigation"})
        return ExecutionRequest(
            request=qreq, project=self._project, routes=(),
            max_tokens=getattr(model_settings, "max_tokens", None),
            temperature=getattr(model_settings, "temperature", None),
            options={"expected_output": expected} if expected else {}, max_retries=5, backoff_sec=2.0)

    async def get_response(self, system_instructions, input, model_settings, tools, output_schema,  # noqa: A002
                           handoffs, tracing, *, previous_response_id=None, conversation_id=None,
                           prompt=None) -> ModelResponse:
        request = self._request(system_instructions, input, model_settings, tools, handoffs,
                                output_schema, conversation_id)
        result = await self._qito().execute(request)
        verify_completion(result)
        return ModelResponse(output=_output_items(result.response_processed), usage=_usage(result),
                             response_id=None)

    async def stream_response(self, system_instructions, input, model_settings, tools, output_schema,  # noqa: A002
                              handoffs, tracing, *, previous_response_id=None, conversation_id=None,
                              prompt=None) -> AsyncIterator[Any]:
        from ai_agent.engine.agent_engine.config.models import _completed_stream_event
        from qito.tool_calls import visible_text

        request = self._request(system_instructions, input, model_settings, tools, handoffs,
                                output_schema, conversation_id)
        stream = self._qito().stream(request)
        buffer, sent, sequence, item_id = "", 0, 0, f"msg_{uuid.uuid4().hex}"
        async for chunk in stream:
            buffer += chunk.text
            shown = visible_text(buffer)
            if len(shown) > sent:
                sequence += 1
                yield ResponseTextDeltaEvent(
                    content_index=0, delta=shown[sent:], item_id=item_id, logprobs=[], output_index=0,
                    sequence_number=sequence, type="response.output_text.delta")
                sent = len(shown)
        result = stream.result
        verify_completion(result)
        response = ModelResponse(output=_output_items(result.response_processed),
                                 usage=_usage(result),
                                 response_id=None)
        yield _completed_stream_event(response, self._model_name)
