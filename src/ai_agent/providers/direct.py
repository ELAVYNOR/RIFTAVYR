"""Bounded synchronous JSON POST for callers that keep their own budget and endpoint gates."""
from __future__ import annotations

from typing import Any

from ai_agent.providers import transport
from ai_agent.providers.bounded import read_json_bounded

__all__ = ["post_json_bounded"]


def _redacted(value: Any) -> Any:
    from qito.compression.integrity import redact_secrets

    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [_redacted(item) for item in value]
    if isinstance(value, dict):
        return {key: _redacted(item) for key, item in value.items()}
    return value


def _through_qito(payload: dict[str, Any]) -> dict[str, Any]:
    """Optimize chat messages and redact every other text field before dispatch."""
    from qito import shared_controller

    body = {key: (value if key == "messages" else _redacted(value)) for key, value in payload.items()}
    if isinstance(body.get("messages"), list):
        optimized = shared_controller().optimize_messages(
            body["messages"], model=str(body.get("model") or ""), stage="direct_post")
        body["messages"] = [{k: v for k, v in m.items() if k != "_qito_optimized"} if isinstance(m, dict) else m
                            for m in optimized]
    return body


def post_json_bounded(endpoint: str, headers: dict[str, str], payload: dict[str, Any], timeout_sec: float,
                      *, limit: int = 512 * 1024, label: str = "AI triage response") -> dict[str, Any]:
    response = transport.http_post(
        endpoint, headers=headers, json=_through_qito(payload), timeout=(min(10.0, timeout_sec), timeout_sec), stream=True)
    response.raise_for_status()
    return read_json_bounded(response, limit, label)
