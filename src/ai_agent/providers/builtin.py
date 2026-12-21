"""Built-in providers: openai_compat, anthropic, litellm."""
from __future__ import annotations

import asyncio
import ipaddress
import math
from types import SimpleNamespace
from typing import Any, Mapping
from urllib.parse import quote, urlsplit

import requests

from ai_agent.config.loader import resolve_secret
from ai_agent.contracts.providers import ProviderRequest, ProviderResult, ProviderSpec
from ai_agent.core.errors import AITimeoutError, ConfigurationError, ProviderError
from ai_agent.models.provider_catalog import PROVIDERS as PROVIDER_CATALOG
from ai_agent.providers import transport, wire
from ai_agent.providers.bounded import read_json_bounded
from ai_agent.providers.policy import is_retryable_status

MAX_RESPONSE_BYTES = 8 * 1024 * 1024

__all__ = ["BUILTIN_FACTORIES", "OpenAICompatProvider", "AnthropicProvider", "GeminiProvider", "LiteLLMProvider"]


def _loopback(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _HttpProvider:
    default_base = ""

    def __init__(self, spec: ProviderSpec, env: Mapping[str, str]) -> None:
        self.name = spec.name
        self.base = (spec.base_url or self.default_base).rstrip("/")
        if spec.local and not _loopback(self.base):
            raise ConfigurationError(f"local provider {spec.name!r} must use a loopback address")
        if not spec.local and not self.base.startswith("https://"):
            raise ConfigurationError(f"external provider {spec.name!r} must use https")
        self._key = resolve_secret(spec, env) or ""

    def _wire(self, request: ProviderRequest) -> tuple[str, dict[str, str], dict[str, Any]]:
        raise NotImplementedError

    def _parse(self, out: dict[str, Any], model: str) -> ProviderResult:
        raise NotImplementedError

    def generate_sync(self, request: ProviderRequest) -> ProviderResult:
        """The single execution path; synchronous callers use it directly."""
        path, headers, body = self._wire(request)
        resp = None
        try:
            resp = transport.http_post(f"{self.base}{path}", headers=headers, json=body,
                                       timeout=request.timeout_sec, allow_redirects=False, stream=True)
            status = resp.status_code
            if status != 200:
                raise ProviderError(f"http {status}", retryable=is_retryable_status(status))
            try:
                out = read_json_bounded(resp, MAX_RESPONSE_BYTES, "provider response")
            except ValueError as exc:
                raise ProviderError("invalid json from provider") from exc
            return self._parse(out, request.model)
        except requests.Timeout as exc:
            raise AITimeoutError("provider request timed out") from exc
        except requests.RequestException as exc:
            raise ProviderError(f"transport: {type(exc).__name__}", retryable=True) from exc
        finally:
            close = getattr(resp, "close", None)
            if callable(close):
                close()

    async def generate(self, request: ProviderRequest) -> ProviderResult:
        return await asyncio.to_thread(self.generate_sync, request)

    async def health(self) -> bool:
        return bool(self.base)

    async def aclose(self) -> None:
        return None


class OpenAICompatProvider(_HttpProvider):
    default_base = PROVIDER_CATALOG["openai"].default_base_url

    def _wire(self, request: ProviderRequest) -> tuple[str, dict[str, str], dict[str, Any]]:
        body: dict[str, Any] = {"model": request.model, "messages": [dict(m) for m in request.messages],
                                "max_tokens": request.max_tokens, "temperature": request.temperature}
        if request.json_schema is not None:
            body["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self._key}"} if self._key else {}
        return "/chat/completions", headers, body

    def _parse(self, out: dict[str, Any], model: str) -> ProviderResult:
        try:
            text = out["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("malformed completion") from exc
        usage = out.get("usage") or {}
        return ProviderResult(text, int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0),
                              model=model)


class AnthropicProvider(_HttpProvider):
    default_base = PROVIDER_CATALOG["anthropic"].default_base_url

    def _wire(self, request: ProviderRequest) -> tuple[str, dict[str, str], dict[str, Any]]:
        system = "\n\n".join(str(m.get("content", "")) for m in request.messages if m.get("role") == "system")
        body: dict[str, Any] = {"model": request.model, "max_tokens": request.max_tokens,
                                "temperature": min(request.temperature, 1.0),
                                "messages": [dict(m) for m in request.messages if m.get("role") != "system"]}
        if system:
            body["system"] = system
        return "/messages", {"x-api-key": self._key, "anthropic-version": "2023-06-01"}, body

    def _parse(self, out: dict[str, Any], model: str) -> ProviderResult:
        try:
            text = "".join(b.get("text", "") for b in out["content"] if b.get("type") == "text")
        except (KeyError, TypeError, AttributeError) as exc:
            raise ProviderError("malformed completion") from exc
        usage = out.get("usage") or {}
        return ProviderResult(text, int(usage.get("input_tokens") or 0), int(usage.get("output_tokens") or 0),
                              model=model)


class GeminiProvider(_HttpProvider):
    default_base = PROVIDER_CATALOG["gemini"].default_base_url

    def _wire(self, request: ProviderRequest) -> tuple[str, dict[str, str], dict[str, Any]]:
        prompt = "\n\n".join(str(m.get("content", "")) for m in request.messages)
        headers, body = wire.build_request("gemini", api_key=self._key, model=request.model, prompt=prompt,
                                           max_tokens=request.max_tokens, temperature=request.temperature)
        return f"/models/{quote(request.model, safe='')}:generateContent", headers, body

    def _parse(self, out: dict[str, Any], model: str) -> ProviderResult:
        try:
            text = wire.extract_text("gemini", out)
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("malformed completion") from exc
        usage = out.get("usageMetadata") or {}
        return ProviderResult(text, int(usage.get("promptTokenCount") or 0),
                              int(usage.get("candidatesTokenCount") or 0), model=model)


class LiteLLMProvider:
    def __init__(self, spec: ProviderSpec, env: Mapping[str, str]) -> None:
        self.name = spec.name
        self.base = spec.base_url
        self._key = resolve_secret(spec, env)
        self._prefix = str(spec.options.get("litellm_prefix", ""))
        self._json_mode = bool(spec.options.get("json_mode", False))

    async def _complete(self, kwargs: dict[str, Any], *, require_json: bool) -> Any:
        if not require_json:
            return await transport.acompletion(**kwargs)
        try:
            return await transport.acompletion(response_format={"type": "json_object"}, **kwargs)
        except Exception as exc:  # noqa: BLE001 - some compatible providers reject this optional parameter
            message = str(exc).lower()
            if "response_format" not in message and "json_object" not in message:
                raise
            return await transport.acompletion(**kwargs)

    async def generate(self, request: ProviderRequest) -> ProviderResult:
        kwargs: dict[str, Any] = {"model": f"{self._prefix}{request.model}", "messages": [dict(m) for m in request.messages],
                                  "max_tokens": request.max_tokens, "temperature": request.temperature,
                                  "timeout": request.timeout_sec}
        if self._key:
            kwargs["api_key"] = self._key
        if self.base:
            kwargs["api_base"] = self.base
        try:
            response = await self._complete(
                kwargs,
                require_json=self._json_mode or request.json_schema is not None,
            )
            text = response.choices[0].message.content or ""
        except ImportError as exc:
            raise ProviderError("litellm is not installed") from exc
        except Exception as exc:  # noqa: BLE001 - litellm raises provider-specific types
            status = getattr(exc, "status_code", None)
            raise ProviderError(f"litellm: {type(exc).__name__}",
                                retryable=is_retryable_status(status)) from exc
        usage = getattr(response, "usage", None)
        if isinstance(usage, dict):
            usage = SimpleNamespace(**usage)
        cost = None
        try:
            hidden = getattr(response, "_hidden_params", None)
            value = hidden.get("response_cost") if isinstance(hidden, dict) else None
            if value is None:
                value = transport.completion_cost(response)
            if isinstance(value, (int, float)) and math.isfinite(value) and value >= 0:
                cost = float(value)
        except Exception:  # noqa: BLE001 - pricing may be unknown
            cost = None
        return ProviderResult(text, int(getattr(usage, "prompt_tokens", 0) or 0),
                              int(getattr(usage, "completion_tokens", 0) or 0), cost, request.model)

    async def health(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


BUILTIN_FACTORIES = {"openai_compat": OpenAICompatProvider, "anthropic": AnthropicProvider, "gemini": GeminiProvider, "litellm": LiteLLMProvider}
