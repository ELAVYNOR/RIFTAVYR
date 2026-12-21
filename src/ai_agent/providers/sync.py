"""Interchangeable model providers: offline deterministic, local OpenAI-compatible, external Anthropic / OpenAI-compatible."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from ai_agent.contracts.model_io import ModelRequest
from ai_agent.contracts.providers import ProviderRequest, ProviderResult, ProviderSpec
from ai_agent.core.errors import AIAgentError, InvalidModelOutputError, ProviderUnavailableError
from ai_agent.core.errors import ProviderError as CentralProviderError
from ai_agent.providers import builtin, transport

LOG = logging.getLogger(__name__)


class ProviderError(RuntimeError):
    def __init__(
        self,
        message: str,
        retryable: bool = True,
        *,
        request_started: bool = False,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.request_started = request_started


class Provider(ABC):
    def __init__(self, name: str, cfg: dict[str, Any]) -> None:
        self.name = name
        self.cfg = cfg
        self.model = cfg["model"]
        self.version = str(cfg.get("version", ""))
        self.quality = int(cfg.get("quality", 1))
        self.context_tokens = int(cfg.get("context_tokens", 8000))
        self.local = bool(cfg.get("local", False))
        self.cost_unavailable = False

    def cost(self, tokens_in: int, tokens_out: int) -> float:
        return round(tokens_in / 1000 * float(self.cfg.get("cost_per_1k_in", 0)) + tokens_out / 1000 * float(self.cfg.get("cost_per_1k_out", 0)), 6)

    def available(self) -> bool:
        return True

    @abstractmethod
    def complete(self, req: ModelRequest, timeout: float) -> dict[str, Any]:
        """Return {text, tokens_in, tokens_out}."""


def _canonical(provider: Provider, factory: Any, api_key_env: str, local: bool, req: ModelRequest,
               timeout: float, json_schema: Any) -> ProviderResult:
    """Run a sync completion on the canonical provider implementation."""
    spec = ProviderSpec(name=provider.name, kind="sync", base_url=provider.cfg["base_url"],
                        api_key_env=api_key_env, local=local)
    request = ProviderRequest(
        model=provider.model, messages=({"role": "system", "content": req.system}, {"role": "user", "content": req.prompt}),
        max_tokens=req.max_tokens, temperature=req.temperature, timeout_sec=timeout, json_schema=json_schema)
    try:
        return factory(spec, os.environ).generate_sync(request)
    except AIAgentError as exc:
        malformed = str(exc) == "malformed completion"
        raise ProviderError(str(exc), exc.retryable, request_started=not malformed) from exc


def _is_loopback(url: str) -> bool:
    host = urllib.parse.urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class OpenAICompatProvider(Provider):
    def __init__(self, name: str, cfg: dict[str, Any]) -> None:
        super().__init__(name, cfg)
        self.base = cfg["base_url"].rstrip("/")
        if self.local and not _is_loopback(self.base):
            raise ValueError(f"local provider {name} must use a loopback address")
        if not self.local and not self.base.startswith("https://"):
            raise ValueError(f"external provider {name} must use https")

    def _key(self) -> str:
        env = self.cfg.get("api_key_env", "")
        return os.environ.get(env, "") if env else ""

    def available(self) -> bool:
        if not self.local:
            return bool(self._key())
        now = time.monotonic()
        cached = getattr(self, "_health", None)
        if cached and now - cached[0] < float(self.cfg.get("health_ttl_seconds", 30)):
            return cached[1]
        ok = self._probe()
        self._health = (now, ok)
        return ok

    def _probe(self) -> bool:
        try:
            request = urllib.request.Request(f"{self.base}/models", method="GET")
            with transport.urlopen(request, timeout=float(self.cfg.get("health_timeout_seconds", 2))) as resp:
                listing = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            return False
        if not isinstance(listing, dict) or not isinstance(listing.get("data", []), list):
            return False
        ids = {str(item.get("id", "")) for item in listing.get("data", []) if isinstance(item, dict)}
        return not ids or self.model in ids

    def complete(self, req: ModelRequest, timeout: float) -> dict[str, Any]:
        out = _canonical(self, builtin.OpenAICompatProvider, self.cfg.get("api_key_env", ""), self.local,
                         req, timeout, req.schema or None)
        return {"text": out.text, "tokens_in": out.input_tokens or len(req.prompt) // 4,
                "tokens_out": out.output_tokens or len(out.text) // 4}


class AnthropicProvider(Provider):
    def __init__(self, name: str, cfg: dict[str, Any]) -> None:
        super().__init__(name, cfg)
        self.base = cfg["base_url"].rstrip("/")
        if not self.base.startswith("https://"):
            raise ValueError("anthropic provider must use https")

    def available(self) -> bool:
        return bool(os.environ.get(self.cfg.get("api_key_env", "ANTHROPIC_API_KEY"), ""))

    def complete(self, req: ModelRequest, timeout: float) -> dict[str, Any]:
        env = self.cfg.get("api_key_env", "ANTHROPIC_API_KEY")
        if not os.environ.get(env, ""):
            raise ProviderError("missing api key", False)
        out = _canonical(self, builtin.AnthropicProvider, env, False, req, timeout, None)
        return {"text": out.text, "tokens_in": out.input_tokens, "tokens_out": out.output_tokens}


KINDS = {
    "openai_compat": OpenAICompatProvider,
    "anthropic": AnthropicProvider,
}


def build_provider(name: str, cfg: dict[str, Any]) -> Provider:
    kind = cfg.get("kind")
    if kind not in KINDS:
        raise ValueError(f"unknown provider kind {kind!r}")
    return KINDS[kind](name, cfg)


class SyncPolicy:
    """Project hooks for SyncProviderAdapter. Defaults are neutral."""

    def request(self, request_id: str) -> ModelRequest | None:
        return None

    def guard(self, provider: Provider) -> Any:
        import contextlib

        return contextlib.nullcontext()

    def validate(self, request: ModelRequest, text: str) -> None:
        return None

    def finish(self, provider: Provider, request: ModelRequest, outcome: dict[str, Any]) -> None:
        return None


class SyncProviderAdapter:
    """Presents a synchronous Provider through the canonical ModelProvider contract."""

    def __init__(self, provider: Provider, policy: SyncPolicy | None = None, *, prepare: Any = None) -> None:
        self.provider, self.name = provider, provider.name
        self._policy = policy or SyncPolicy()
        self._prepare = prepare
        self.delegates_to_qito = bool(getattr(provider, "delegates_to_qito", False))

    async def generate(self, request: ProviderRequest) -> ProviderResult:
        return await asyncio.to_thread(self.generate_sync, request)

    def _cost(self, raw: dict[str, Any], tin: int, tout: int) -> float | None:
        import math

        value = raw.get("cost_usd")
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0:
            return float(value)
        p = self.provider
        rated = any(float(p.cfg.get(k, 0) or 0) > 0 for k in ("cost_per_1k_in", "cost_per_1k_out"))
        if p.local or (rated and tin > 0 and tout > 0):
            return p.cost(tin, tout)
        return None

    def generate_sync(self, request: ProviderRequest) -> ProviderResult:
        p = self.provider
        if not p.available():
            raise ProviderUnavailableError(f"provider {p.name} is unavailable")
        original = self._policy.request(request.request_id)
        if original is None:
            raise CentralProviderError("no request context for synchronous provider", retryable=False)
        system = next((str(m.get("content", "")) for m in request.messages if m.get("role") == "system"), "")
        user = next((str(m.get("content", "")) for m in reversed(request.messages) if m.get("role") == "user"), "")
        if self._prepare is not None:
            user = self._prepare(user, request.max_tokens, p.context_tokens)
        sized = ModelRequest(task=original.task, system=system, prompt=user, schema=original.schema,
                             prompt_version=original.prompt_version, context_ids=original.context_ids,
                             max_tokens=request.max_tokens, temperature=original.temperature,
                             complexity=original.complexity)
        outcome: dict[str, Any] = {"ok": False, "text": "", "tokens_in": 0, "tokens_out": 0, "cost": None,
                                   "error": "", "schema_errors": [], "latency_ms": 0.0, "request_started": False}
        with self._policy.guard(p):
            started = time.perf_counter()
            try:
                raw = p.complete(sized, request.timeout_sec)
            except ProviderError as exc:
                outcome.update(error=str(exc), request_started=exc.request_started,
                               latency_ms=(time.perf_counter() - started) * 1000)
                failure: Exception = CentralProviderError(
                    str(exc), retryable=exc.retryable, details={"request_started": exc.request_started})
                try:
                    self._policy.finish(p, original, outcome)
                except AIAgentError as gate:
                    raise gate from exc
                raise failure from exc
            except (ValueError, KeyError) as exc:
                outcome.update(error=f"unparseable output: {exc}", latency_ms=(time.perf_counter() - started) * 1000)
                self._policy.finish(p, original, outcome)
                raise InvalidModelOutputError("unparseable output") from exc
            tin, tout = int(raw["tokens_in"]), int(raw["tokens_out"])
            cost = self._cost(raw, tin, tout)
            outcome.update(text=raw["text"], tokens_in=tin, tokens_out=tout, cost=cost,
                           latency_ms=(time.perf_counter() - started) * 1000)
            invalid: InvalidModelOutputError | None = None
            try:
                self._policy.validate(original, raw["text"])
                outcome["ok"] = True
            except InvalidModelOutputError as exc:
                invalid = exc
                outcome.update(error="schema validation failed", schema_errors=list(exc.details.get("errors", []))[:5])
            except (ValueError, KeyError) as exc:
                invalid = InvalidModelOutputError("unparseable output")
                outcome.update(error=f"unparseable output: {exc}")
            self._policy.finish(p, original, outcome)
            if invalid is not None:
                raise invalid
        return ProviderResult(raw["text"], tin, tout, cost, p.model)

    async def health(self) -> bool:
        return bool(self.provider.available())

    async def aclose(self) -> None:
        return None
