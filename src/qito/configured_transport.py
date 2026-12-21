"""QITO-owned API transport for OpenAI-compatible providers.

The driver receives credentials only from QITO's CredentialResolver. It never
imports AI Agent modules and never reads environment variables directly.
"""
from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from typing import Any, AsyncIterator

import httpx

from .usage import parse_compatible_usage
from .credentials import CredentialResolver
from .runtime_config import AIExecutionSettings
from .transport import TransportChunk, TransportError, TransportReply, TransportRequest, validated_task_package


class OpenAICompatibleTransport:
    def __init__(
        self,
        settings: AIExecutionSettings,
        credentials: CredentialResolver,
        *,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._credentials = credentials
        self._base_url = settings.api.base_url.rstrip("/")
        self._provider = settings.api.provider.strip().lower()
        self._model = settings.api.model.strip()
        # An injected transport is useful for deterministic tests. Production
        # requests use httpx's normal async transport and close it per stream.
        self._http_transport = http_transport

    async def generate(self, request: TransportRequest) -> TransportReply:
        if request.provider.strip().lower() != self._provider or request.model != self._model:
            raise TransportError("request route does not match QITO's configured provider/model")
        validated_task_package(request)
        return await asyncio.to_thread(self._generate_sync, request)

    def _generate_sync(self, request: TransportRequest) -> TransportReply:
        package = validated_task_package(request)
        if package.execution.transport != "api":
            raise TransportError("task package transport does not match the configured API transport")
        key = self._credentials.resolve(self._provider)
        body: dict[str, Any] = {
            "model": package.execution.model,
            "messages": [dict(message) for message in package.messages],
            "max_tokens": int(request.max_tokens or 2048),
            "temperature": float(request.temperature or 0.0),
        }
        if request.json_schema is not None:
            body["response_format"] = {"type": "json_object"}
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        http_request = urllib.request.Request(
            f"{self._base_url}/chat/completions",
            data=data,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(http_request, timeout=float(request.timeout_sec or 60.0)) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            # Never include response bodies or request headers; they may contain secrets.
            raise TransportError(f"provider returned HTTP {exc.code}", retryable=exc.code >= 500) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TransportError(f"provider connection failed: {type(exc).__name__}", retryable=True) from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TransportError("provider returned invalid JSON") from exc

        try:
            text = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise TransportError("provider response has an invalid completion shape") from exc
        if not isinstance(text, str):
            raise TransportError("provider response content is not text")
        usage = parse_compatible_usage(payload.get("usage"), self._provider)
        return TransportReply(
            text=text,
            input_tokens=usage.input_tokens,
            output_tokens=usage.output_tokens,
            cached_input_tokens=usage.cached_input_tokens,
            cost_usd=usage.cost_usd,
            model=payload.get("model") if isinstance(payload.get("model"), str) else self._model,
            finish_reason=str((payload.get("choices") or [{}])[0].get("finish_reason") or ""),
        )


    async def stream(self, request: TransportRequest) -> AsyncIterator[TransportChunk]:
        """Stream OpenAI-compatible SSE deltas through QITO.

        The AsyncClient and response context are scoped to this stream. Closing
        or cancelling the consumer therefore closes the response socket without
        affecting later requests handled by the same QITO controller.
        """
        if request.provider.strip().lower() != self._provider or request.model != self._model:
            raise TransportError("request route does not match QITO's configured provider/model")
        package = validated_task_package(request)
        if package.execution.transport != "api":
            raise TransportError("task package transport does not match the configured API transport")

        key = self._credentials.resolve(self._provider)
        body: dict[str, Any] = {
            "model": package.execution.model,
            "messages": [dict(message) for message in package.messages],
            "max_tokens": int(request.max_tokens or 2048),
            "temperature": float(request.temperature or 0.0),
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if request.json_schema is not None:
            body["response_format"] = {"type": "json_object"}

        timeout = float(request.timeout_sec or 60.0)
        client_kwargs: dict[str, Any] = {"timeout": httpx.Timeout(timeout)}
        if self._http_transport is not None:
            client_kwargs["transport"] = self._http_transport

        saw_done = False
        response_model = ""
        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                async with client.stream(
                    "POST",
                    f"{self._base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {key}",
                        "Content-Type": "application/json",
                        "Accept": "text/event-stream",
                    },
                    json=body,
                ) as response:
                    if response.status_code < 200 or response.status_code >= 300:
                        # Read only to release the response; never expose provider
                        # bodies because they can echo prompts or sensitive data.
                        await response.aread()
                        raise TransportError(
                            f"provider returned HTTP {response.status_code}",
                            retryable=response.status_code == 429 or response.status_code >= 500,
                        )

                    async for data in _iter_sse_data(response):
                        if data == "[DONE]":
                            saw_done = True
                            break
                        try:
                            event = json.loads(data)
                        except (TypeError, ValueError) as exc:
                            raise TransportError("provider returned malformed streaming JSON") from exc
                        if not isinstance(event, dict):
                            raise TransportError("provider returned an invalid streaming event")

                        usage = parse_compatible_usage(event.get("usage"), self._provider)
                        if isinstance(event.get("model"), str) and event["model"].strip():
                            response_model = event["model"]
                        choices = event.get("choices")
                        if choices is None:
                            choices = []
                        if not isinstance(choices, list):
                            raise TransportError("provider returned an invalid streaming choices field")

                        delta_text = ""
                        finish_reason = ""
                        for choice in choices:
                            if not isinstance(choice, dict):
                                raise TransportError("provider returned an invalid streaming choice")
                            delta = choice.get("delta") or {}
                            if not isinstance(delta, dict):
                                raise TransportError("provider returned an invalid streaming delta")
                            content = delta.get("content")
                            if isinstance(content, str):
                                delta_text += content
                            elif isinstance(content, list):
                                for part in content:
                                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                                        delta_text += part["text"]
                            elif content is not None:
                                raise TransportError("provider returned a non-text streaming delta")
                            refusal = delta.get("refusal")
                            if isinstance(refusal, str):
                                delta_text += refusal
                            reason = choice.get("finish_reason")
                            if reason is not None:
                                if not isinstance(reason, str):
                                    raise TransportError("provider returned an invalid finish reason")
                                finish_reason = reason

                        if (delta_text or finish_reason or any(value is not None for value in (
                                usage.input_tokens, usage.output_tokens, usage.cached_input_tokens, usage.cost_usd))):
                            yield TransportChunk(
                                text=delta_text,
                                input_tokens=usage.input_tokens,
                                output_tokens=usage.output_tokens,
                                cached_input_tokens=usage.cached_input_tokens,
                                cost_usd=usage.cost_usd,
                                model=response_model,
                                finish_reason=finish_reason,
                            )

        except asyncio.CancelledError:
            # Exiting both async contexts closes the response and its socket.
            raise
        except httpx.TimeoutException as exc:
            raise TransportError("provider streaming request timed out", retryable=True) from exc
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise TransportError("provider connection failed", retryable=True) from exc
        except httpx.HTTPError as exc:
            raise TransportError(
                f"provider streaming connection failed: {type(exc).__name__}",
                retryable=True,
            ) from exc

        if not saw_done:
            raise TransportError("provider stream ended before the completion marker", retryable=True)

    async def aclose(self) -> None:
        # HTTP clients are scoped to each operation; no persistent socket pool is owned.
        return None


async def _iter_sse_data(response: httpx.Response) -> AsyncIterator[str]:
    """Yield complete SSE event data, joining repeated ``data:`` fields.

    SSE comments and non-data fields are ignored. A blank line dispatches the
    accumulated event. A final unterminated event is dispatched at EOF so the
    caller can report a missing provider completion marker accurately.
    """
    data_lines: list[str] = []
    async for line in response.aiter_lines():
        if line == "":
            if data_lines:
                yield "\n".join(data_lines)
                data_lines.clear()
            continue
        if line.startswith(":"):
            continue
        field, separator, value = line.partition(":")
        if not separator:
            value = ""
        elif value.startswith(" "):
            value = value[1:]
        if field == "data":
            data_lines.append(value)
    if data_lines:
        yield "\n".join(data_lines)


def _optional_int(value: Any) -> int | None:
    from .usage import optional_count
    return optional_count(value)


__all__ = ["OpenAICompatibleTransport"]
