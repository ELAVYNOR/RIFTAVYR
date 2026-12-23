"""Null-safe extraction of text / JSON from LLM chat responses.

Reasoning-style models (and some OpenAI-compatible gateways) can return
``message.content = null`` -- for example when the token budget is consumed by
hidden reasoning, or when the answer is placed in ``reasoning_content`` or a
list of content parts. Indexing such a body blindly raises AttributeError /
TypeError. Everything here degrades to ``""`` / ``None`` instead of raising.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ai_agent.core.errors import InvalidModelOutputError
from ai_agent.verification.output import parse_json_object


def _parts_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, (list, tuple)):  # OpenAI "content parts" / Anthropic blocks
        out: list[str] = []
        for part in content:
            if isinstance(part, str):
                out.append(part)
            elif isinstance(part, Mapping):
                txt = part.get("text")
                if isinstance(txt, str):
                    out.append(txt)
        return "".join(out)
    return ""


def _first_choice(body: Any) -> Mapping[str, Any]:
    if not isinstance(body, Mapping):
        return {}
    choices = body.get("choices")
    if not isinstance(choices, (list, tuple)) or not choices:
        return {}
    first = choices[0]
    return first if isinstance(first, Mapping) else {}


def extract_chat_text(body: Any, *, allow_reasoning_fallback: bool = True) -> str:
    """Return the assistant text from an OpenAI-compatible chat completion body."""
    message = _first_choice(body).get("message")
    if not isinstance(message, Mapping):
        return ""
    text = _parts_to_text(message.get("content")).strip()
    if text:
        return text
    if allow_reasoning_fallback:
        for key in ("reasoning_content", "reasoning", "refusal"):
            text = _parts_to_text(message.get(key)).strip()
            if text and "{" in text:
                return text
    return ""


def finish_reason(body: Any) -> str:
    return str(_first_choice(body).get("finish_reason") or "")


def extract_json_object(text: Any) -> dict | None:
    """Return the single JSON object embedded in free text; None if absent, ambiguous or invalid."""
    if not isinstance(text, str) or not text:
        return None
    try:
        return parse_json_object(text)
    except InvalidModelOutputError:
        return None


def verify_completion(result: Any) -> None:
    """Do not label partial provider output as a completed answer."""
    if result is None:
        raise InvalidModelOutputError("missing final response", details={"status": "incomplete"})
    text = getattr(result, "response_processed", getattr(result, "text", None))
    if not isinstance(text, str) or not text.strip():
        raise InvalidModelOutputError("model returned an empty response")
    normalized = getattr(result, "normalized_response", None)
    if isinstance(normalized, Mapping):
        status = normalized.get("status")
        meta = normalized.get("metadata")
        reason = normalized.get("finish_reason") or (meta.get("finish_reason") if isinstance(meta, Mapping) else "")
    else:
        status = getattr(normalized, "status", "")
        reason = getattr(normalized, "finish_reason", "")
    failed = {"failed", "error", "cancelled", "canceled"}
    partial = {"incomplete", "partial", "truncated", "length", "max_tokens", "max_output_tokens", "content_filter"}
    indicators = {str(value).strip().lower() for value in (status, reason, getattr(result, "finish_reason", ""))}
    if indicators & (partial | failed):
        state = "failed" if indicators & failed else "incomplete"
        raise InvalidModelOutputError(f"provider response was {state}", details={"status": state})
