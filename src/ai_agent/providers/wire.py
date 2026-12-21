"""Provider wire formats for callers that keep their own budget and transport gates."""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

from ai_agent.models.provider_catalog import PROVIDERS
from ai_agent.verification.response import extract_chat_text

__all__ = ["DEFAULT_ENDPOINTS", "build_request", "call_gemini", "call_openai_compatible",
           "complete_single", "endpoint_for", "extract_text"]


def endpoint_for(provider: str, base_url: str, model: str = "") -> str:
    base = base_url.rstrip("/")
    if provider == "gemini":
        return f"{base}/models/{quote(model, safe='')}:generateContent"
    if provider == "anthropic":
        root = base if base.endswith("/v1") else f"{base}/v1"
        return f"{root}/messages"
    return f"{base}/chat/completions"


DEFAULT_ENDPOINTS = {
    name: (spec.default_base_url if name == "gemini"
           else endpoint_for(name, spec.default_base_url))
    for name, spec in PROVIDERS.items() if spec.default_base_url
}


def call_openai_compatible(complete_text: Any, api_key: str, prompt: str,
                           workspace: Any, output_schema: dict[str, Any]) -> str:
    """Run a chat-completions triage request through the central AI Agent lifecycle."""
    return complete_text(api_key, prompt, 700, workspace, output_schema=output_schema)


def call_gemini(complete_text: Any, api_key: str, prompt: str,
                workspace: Any, output_schema: dict[str, Any]) -> str:
    """Run a Gemini triage request; the central lifecycle selects Gemini wire format."""
    return complete_text(api_key, prompt, 700, workspace, output_schema=output_schema)


def complete_single(provider: str, complete_text: Any, api_key: str, prompt: str,
                    workspace: Any, output_schema: dict[str, Any]) -> str:
    """Dispatch one triage completion using provider-specific central wire handling."""
    caller = call_gemini if provider == "gemini" else call_openai_compatible
    return caller(complete_text, api_key, prompt, workspace, output_schema)


def build_request(provider: str, *, api_key: str, model: str, prompt: str, max_tokens: int,
                  temperature: float | None = None, response_format: bool = False,
                  ) -> tuple[dict[str, str], dict[str, Any]]:
    headers = {"Content-Type": "application/json"}
    messages = [{"role": "user", "content": prompt}]
    if provider == "anthropic":
        if api_key:
            headers["x-api-key"] = api_key
        headers["anthropic-version"] = "2023-06-01"
        return headers, {"model": model, "max_tokens": max_tokens, "messages": messages}
    if provider == "gemini":
        if api_key:
            headers["x-goog-api-key"] = api_key
        generation: dict[str, Any] = {"maxOutputTokens": max_tokens, "responseMimeType": "application/json"}
        if temperature is not None:
            generation["temperature"] = temperature
        return headers, {"generationConfig": generation, "contents": [{"parts": [{"text": prompt}]}]}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload: dict[str, Any] = {"model": model, "max_tokens": max_tokens, "messages": messages}
    if temperature is not None:
        payload["temperature"] = temperature
    if response_format:
        payload["response_format"] = {"type": "json_object"}
    return headers, payload


def extract_text(provider: str, data: dict[str, Any]) -> str:
    if provider == "gemini":
        return data["candidates"][0]["content"]["parts"][0].get("text") or ""
    if provider == "anthropic":
        return "".join(str(block.get("text") or "") for block in data.get("content") or []
                       if isinstance(block, dict) and block.get("type") == "text")
    return extract_chat_text(data)
