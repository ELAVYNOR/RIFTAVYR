"""Text completion via the central QITO gateway."""
from __future__ import annotations

import asyncio
import hashlib
import threading
from dataclasses import dataclass, field
from typing import Any, Mapping

from ai_agent.config.schema import AIAgentConfig, BudgetConfig, QitoConfig, RoutingConfig, RuntimeConfig
from ai_agent.contracts.common import AIRequest, ProjectIdentity, TaskType
from ai_agent.contracts.context import QitoGateway
from ai_agent.contracts.project import ProjectRegistration
from ai_agent.contracts.providers import ModelSpec, ProviderSpec
from ai_agent.core.errors import AIAgentError, AITimeoutError
from ai_agent.integrations.sync_bridge import default_bridge
from ai_agent.main import AIAgentApp

__all__ = ["ConnectionSpec", "TextCompletion", "complete_text", "complete_text_sync", "close_pool", "base_url_from_endpoint"]

_KINDS = {"anthropic": "anthropic", "gemini": "gemini"}


@dataclass(frozen=True, slots=True)
class ConnectionSpec:
    provider: str
    model: str
    base_url: str
    api_key: str = field(default="", repr=False)
    local: bool = False

    @property
    def kind(self) -> str:
        return _KINDS.get(self.provider, "openai_compat")


@dataclass(frozen=True, slots=True)
class TextCompletion:
    text: str
    input_tokens: int
    output_tokens: int
    cost_usd: float | None
    provider: str
    model: str
    request_id: str
    context_status: str
    attempts: int


def base_url_from_endpoint(endpoint: str) -> str:
    """Strip the provider-specific path suffix so the canonical provider can rebuild it."""
    url = endpoint.rstrip("/")
    for marker in ("/chat/completions", "/messages", "/models/"):
        index = url.find(marker)
        if index > 0:
            return url[:index]
    return url


_POOL: dict[tuple[Any, ...], tuple[AIAgentApp, Any]] = {}
_POOL_LOCK: asyncio.Lock | None = None
_POOL_GUARD = threading.Lock()


def _lock() -> asyncio.Lock:
    global _POOL_LOCK
    with _POOL_GUARD:
        if _POOL_LOCK is None:
            _POOL_LOCK = asyncio.Lock()
        return _POOL_LOCK


async def _app(conn: ConnectionSpec, gateway: QitoGateway | None, max_tokens: int, timeout: float) -> AIAgentApp:
    key = (conn.kind, conn.provider, conn.base_url, conn.model, conn.local,
           hashlib.sha256(conn.api_key.encode()).hexdigest(), id(gateway) if gateway is not None else 0)
    async with _lock():
        hit = _POOL.get(key)
        if hit is not None and hit[0].ready:
            return hit[0]
        name = "completion"
        spec = ProviderSpec(name=name, kind=conn.kind, base_url=conn.base_url,
                            local=conn.local, required=True)
        config = AIAgentConfig(
            providers=(spec,),
            models=(ModelSpec(model_id=conn.model, provider=name, context_window=1_000_000, max_output_tokens=128_000),),
            routing=RoutingConfig(default=(name,)),
            budget=BudgetConfig(enforce=False, block_unpriced=False),
            runtime=RuntimeConfig(default_timeout_sec=timeout, max_timeout_sec=3600.0, shutdown_grace_sec=0.0),
            qito=QitoConfig())
        app = await AIAgentApp(config, qito=gateway, env={}).start()
        from ai_agent.api import _register_pending

        _register_pending(app)
        _POOL[key] = (app, gateway)
        return app


async def complete_text(
    conn: ConnectionSpec, *, project: str, prompt: str, system: str = "", max_tokens: int, timeout_sec: float,
    temperature: float = 0.0, task_type: TaskType = TaskType.TRIAGE, stage: str = "", qito_task_type: str = "",
    gateway: QitoGateway | None = None, optimize_context: bool = True, metadata: Mapping[str, Any] | None = None,
    project_registration: ProjectRegistration | None = None,
    output_schema: Mapping[str, Any] | None = None,
) -> TextCompletion:
    app = await _app(conn, gateway, max_tokens, timeout_sec)
    if project_registration is not None:
        app.register_project(project_registration, replace=True)
    meta = {**dict(metadata or {}), "stage": stage}
    if qito_task_type:
        meta["qito_task_type"] = qito_task_type
    try:
        effective_task = TaskType.STRUCTURED if output_schema is not None else task_type
        response = await app.execute(AIRequest(
            project=ProjectIdentity(project), task_type=effective_task, system=system, prompt=prompt,
            output_schema=output_schema,
            max_output_tokens=max_tokens, temperature=temperature, timeout_sec=timeout_sec,
            optimize_context=optimize_context, metadata=meta))
    except AITimeoutError as exc:
        raise TimeoutError(str(exc)) from exc
    except AIAgentError as exc:
        if exc.__cause__ is not None:
            raise exc.__cause__ from exc
        raise
    usage, run = response.usage, response.execution
    return TextCompletion(response.text, usage.input_tokens, usage.output_tokens,
                          usage.cost_usd if usage.cost_known else None, run.provider, run.model,
                          response.request_id, run.context_status, run.attempts)


def complete_text_sync(conn: ConnectionSpec, **kwargs: Any) -> TextCompletion:
    """Blocking entry point for synchronous callers; safe from any thread or from inside a running loop."""
    timeout = float(kwargs.get("timeout_sec", 60.0))
    return default_bridge().run(complete_text(conn, **kwargs), timeout + 30.0)


def close_pool() -> None:
    items = list(_POOL.values())
    _POOL.clear()

    async def stop() -> None:
        first: BaseException | None = None
        for app, _ in items:
            try:
                await app.stop()
            except Exception as exc:  # noqa: BLE001 - keep stopping the remaining applications
                first = first or exc
        if first is not None:
            raise first

    if items:
        default_bridge().run(stop())
