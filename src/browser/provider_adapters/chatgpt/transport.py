import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
from pydantic import SecretStr

from browser.contracts.errors import ProviderUnavailable, ResponseIncomplete, ResponseInvalid
from browser.provider_adapters.chatgpt.auth import RESOURCE
from browser.provider_adapters.chatgpt.errors import map_error


def _headers(token: SecretStr) -> dict[str, str]:
    return {"Authorization": f"Bearer {token.get_secret_value()}"}


def _code(body: Any) -> str | None:
    error = body.get("error") if isinstance(body, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) else None


def _status_error(response: httpx.Response) -> Exception:
    try:
        body = response.json()
    except ValueError:
        body = None
    detail = body.get("detail") if isinstance(body, dict) else None
    code = _code(body)
    if code is None and isinstance(detail, str):
        code = detail
    return map_error(response.status_code, code, response.headers.get("retry-after"))


async def list_models(http: httpx.AsyncClient, token: SecretStr) -> tuple[str, ...]:
    try:
        response = await http.get(f"{RESOURCE}/models", headers=_headers(token))
    except (httpx.ConnectError, httpx.ConnectTimeout):
        raise ProviderUnavailable("ChatGPT is unreachable") from None
    except httpx.HTTPError:
        raise ProviderUnavailable("ChatGPT model list unreachable") from None
    if response.status_code != 200:
        raise _status_error(response)
    try:
        models = response.json()["models"]
        return tuple(m["slug"] for m in models if m.get("visibility") == "list")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ProviderUnavailable("ChatGPT model list is malformed") from None


async def iter_response(
    http: httpx.AsyncClient, token: SecretStr, payload: dict[str, Any]
) -> AsyncIterator[dict[str, Any]]:
    """Yield text deltas and a terminal completion from the public Responses API."""
    completed = False
    try:
        async with http.stream(
            "POST", f"{RESOURCE}/responses", headers=_headers(token), json=payload
        ) as response:
            if response.status_code != 200:
                await response.aread()
                raise _status_error(response)
            async for line in response.aiter_lines():
                if not line or line.startswith(":") or not line.startswith("data:"):
                    continue
                raw = line[5:].strip()
                if raw == "[DONE]":
                    continue
                try:
                    event = json.loads(raw)
                except (ValueError, TypeError):
                    raise ResponseInvalid("ChatGPT returned malformed stream data") from None
                if not isinstance(event, dict) or not isinstance(event.get("type"), str):
                    raise ResponseInvalid("ChatGPT returned an invalid stream event")
                kind = event["type"]
                if kind in {"response.output_text.delta", "response.refusal.delta"}:
                    delta = event.get("delta")
                    if not isinstance(delta, str):
                        raise ResponseInvalid("ChatGPT returned an invalid text delta")
                    if delta:
                        yield {"type": "text.delta", "delta": delta}
                elif kind == "response.completed":
                    body = event.get("response")
                    if not isinstance(body, dict):
                        raise ResponseIncomplete("ChatGPT completion event is malformed")
                    completed = True
                    yield {"type": "response.completed", "response": body}
                    return
                elif kind == "response.incomplete":
                    raise ResponseIncomplete("ChatGPT marked the response incomplete")
                elif kind in {"response.failed", "error"}:
                    failed = event.get("response") or event
                    code = _code(failed)
                    raise map_error(200, code or event.get("code"))
    except (httpx.ConnectError, httpx.ConnectTimeout):
        raise ProviderUnavailable("ChatGPT is unreachable") from None
    except httpx.HTTPError:
        raise ResponseIncomplete(
            "Connection lost; provider outcome is unknown and must be reconciled"
        ) from None
    if not completed:
        raise ResponseIncomplete("Stream ended before response.completed")


async def stream_response(
    http: httpx.AsyncClient, token: SecretStr, payload: dict[str, Any]
) -> tuple[str, dict[str, Any]]:
    """Compatibility collector for callers that need a completed response."""
    chunks: list[str] = []
    async for event in iter_response(http, token, payload):
        if event["type"] == "text.delta":
            chunks.append(event["delta"])
        else:
            return "".join(chunks), event["response"]
    raise ResponseIncomplete("Stream ended before response.completed")
