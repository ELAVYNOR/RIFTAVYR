"""Central QITO controller: the single public entry point. Delegates; implements no algorithms."""
from __future__ import annotations

import asyncio
import dataclasses
import os
import threading
import time
import uuid
from contextlib import ExitStack
from typing import Any

from . import gateway as _gw
from . import receipt as rc
from .adapters import application_scope, get_adapter, limits_override, register_adapter
from .adapters.base import ApplicationAdapter
from .adapters.hooks import current_app
from .config import QitoSettings
from .context.budgeting import build_budget
from .contracts import QitoMode, QitoRequest, QitoResult, TaskType
from .credentials import CredentialResolver
from .engine import QitoEngine, get_engine, reset_engine, use_engine
from .executor import (
    ExecutionRequest,
    ExecutionResult,
    ExecutionRoute,
    GovernedStream,
    QitoExecutionError,
    QitoExecutor,
)
from .gateway import QitoGatewayError, capture
from .policies import QitoConfig, policy_for
from .provider_adapter import ProviderAdapter
from .runtime_config import AIExecutionSettings, load_ai_execution_settings
from .transport import TransportRegistry


def _tokens(messages: list[Any], *, model: str = "default", provider: str = "",
            instructions: str = "", tools_text: str = "") -> int:
    return ProviderAdapter(model, provider).count_request_tokens(
        messages, instructions=instructions, tools_text=tools_text)


def _classify_default(task: Any) -> TaskType:
    """Application-agnostic task resolution: unknown task names degrade to GENERAL, never crash."""
    if isinstance(task, TaskType):
        return task
    try:
        return TaskType(str(task or "").strip().lower())
    except ValueError:
        return TaskType.GENERAL


class QITO:
    """One controller, one engine (config, vault, telemetry) per application."""

    def __init__(self, config: QitoConfig | None = None, *, settings: QitoSettings | None = None,
                 ai_settings: AIExecutionSettings | None = None, settings_path: str | os.PathLike[str] | None = None,
                 adapters: tuple[ApplicationAdapter, ...] = ()) -> None:
        self.settings = settings or (QitoSettings(default=config) if config else QitoSettings())
        # QITO owns the selected model transport. This object contains configuration
        # only; credential resolution and transport construction are separate phases.
        self.ai_settings = (ai_settings or load_ai_execution_settings(settings_path)).validate()
        self._credentials = CredentialResolver(self.ai_settings)
        self._engines: dict[str, QitoEngine] = {}
        self._lock = threading.Lock()
        self._transports = TransportRegistry()
        self._transport_lock = threading.RLock()
        self._shutdown_lock = asyncio.Lock()
        self._lifecycle_state = "OPEN"
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._configured_transport_ready = False
        self._browser_transport = None
        self._executor = QitoExecutor(self, self._transports)
        if os.environ.get("RIFTAVYR_QITO_RECEIPT_REQUIRE_SHARED") == "1":
            rc.require_shared_key()
        for a in adapters:
            register_adapter(a)

    def scoped(self) -> QITO:
        """Share engines and policy while keeping this host's transport registry private."""
        clone = QITO(settings=self.settings, ai_settings=self.ai_settings)
        clone._engines, clone._lock = self._engines, self._lock
        return clone

    # -- registry -------------------------------------------------------------------------
    def register_adapter(self, adapter: ApplicationAdapter, *, default: bool = False) -> None:
        register_adapter(adapter, default=default)

    def engine_for(self, application: str) -> QitoEngine:
        """Return this controller's engine for exactly one application."""
        application = (application or "").strip()
        if not application:
            raise ValueError("application is required")
        with self._lock:
            if application not in self._engines:
                self._engines[application] = QitoEngine(self.settings.for_app(application))
            return self._engines[application]

    def telemetry(self, application: str) -> dict[str, Any]:
        return self.engine_for(application).telemetry.to_record()

    # -- model gateway (the only path to a provider) -------------------------------------------
    def register_transport(self, name: str, transport: Any, *, local: bool = False,
                           models: Any = (), replace: bool = False) -> None:
        """Register an extension transport only when AI execution is not centrally configured.

        Once ``ai.enabled`` is true, the only model transport is constructed internally
        from ``config/settings.yaml``. External registration/replacement would let a
        caller override QITO's provider, credentials, or API/browser selection.
        """
        if self._lifecycle_state != "OPEN":
            raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
        if self.ai_settings.enabled:
            raise QitoExecutionError(
                "route_denied",
                "external transport registration is disabled while QITO AI execution is enabled",
            )
        self._transports.register(name, transport, local=local, models=models, replace=replace)

    def transport_names(self) -> list[str]:
        return self._transports.names()

    def _ensure_configured_transport(self) -> None:
        """Install exactly one transport selected by config/settings.yaml, once."""
        if self._lifecycle_state != "OPEN":
            raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
        with self._transport_lock:
            if self._configured_transport_ready:
                return
            if self.ai_settings.transport == "api":
                from .configured_transport import OpenAICompatibleTransport

                provider = self.ai_settings.api.provider.strip().lower()
                transport = OpenAICompatibleTransport(self.ai_settings, self._credentials)
                models = (self.ai_settings.api.model.strip(),)
            elif self.ai_settings.transport == "browser":
                from .browser_transport import BrowserGatewayTransport

                provider = self.ai_settings.browser.provider.strip().lower()
                transport = BrowserGatewayTransport(self.ai_settings)
                self._browser_transport = transport
                models = ()
            else:
                raise QitoExecutionError(
                    "configuration_error",
                    f"unsupported QITO transport {self.ai_settings.transport!r}",
                )
            # This is deliberately an internal registry write. Public registration is
            # denied for enabled AI configurations, so a caller cannot replace it.
            self._transports.register(provider, transport, local=False, models=models, replace=False)
            self._configured_transport_ready = True

    def _authoritative_request(self, req: ExecutionRequest) -> ExecutionRequest:
        """Discard caller-selected routes; QITO settings own provider/model selection."""
        if self.ai_settings.transport == "api":
            provider = self.ai_settings.api.provider.strip().lower()
            model = self.ai_settings.api.model.strip()
        else:
            provider = self.ai_settings.browser.provider.strip().lower()
            model = "chatgpt-web"
        from .intake import strip_agent_fields

        qrequest = dataclasses.replace(req.request, provider=provider, model=model,
                                       metadata=strip_agent_fields(req.request.metadata))
        route = ExecutionRoute(provider, model)
        if self.ai_settings.transport == "api":
            api = self.ai_settings.api
            route = ExecutionRoute(provider, model, api.input_cost_per_1k,
                                   api.output_cost_per_1k, api.cached_input_cost_per_1k)
        return dataclasses.replace(req, request=qrequest, options=strip_agent_fields(req.options),
                                   routes=(route,))

    def reload_ai_settings(self, path: str | os.PathLike[str] | None = None) -> AIExecutionSettings:
        """Reload QITO's sole AI transport configuration source."""
        with self._transport_lock:
            if self._browser_transport is not None:
                raise QitoExecutionError(
                    "configuration_error",
                    "close the QITO controller before reloading AI transport settings",
                )
            self.ai_settings = load_ai_execution_settings(path)
            self._credentials = CredentialResolver(self.ai_settings)
            self._configured_transport_ready = False
            return self.ai_settings


    def _validate_ai_execution(self, req: ExecutionRequest) -> None:
        if not self.ai_settings.enabled:
            raise QitoExecutionError("configuration_error", "AI execution is disabled in config/settings.yaml")
        if self.ai_settings.transport == "api":
            if not self.ai_settings.api.provider.strip() or not self.ai_settings.api.model.strip():
                raise QitoExecutionError(
                    "configuration_error",
                    "ai.api.provider and ai.api.model must be configured in config/settings.yaml",
                )
        elif self.ai_settings.transport == "browser":
            if self.ai_settings.browser.provider != "chatgpt" or not self.ai_settings.browser.profile.strip():
                raise QitoExecutionError(
                    "configuration_error",
                    "ai.browser.provider must be chatgpt and ai.browser.profile must be configured",
                )
        else:
            raise QitoExecutionError("configuration_error", "unsupported QITO AI transport")

    async def execute(self, req: ExecutionRequest) -> ExecutionResult:
        if self._lifecycle_state != "OPEN":
            raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
        self._validate_ai_execution(req)
        self._ensure_configured_transport()
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        try:
            if self._lifecycle_state != "OPEN":
                raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
            return await self._executor.execute(self._authoritative_request(req))
        finally:
            if task is not None:
                self._active_tasks.discard(task)

    def execute_sync(self, req: ExecutionRequest) -> ExecutionResult:
        if self._lifecycle_state != "OPEN":
            raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
        self._validate_ai_execution(req)
        self._ensure_configured_transport()
        from .sync_loop import SYNC_LOOP

        return SYNC_LOOP.run(self.execute(req))

    def stream(self, req: ExecutionRequest) -> GovernedStream:
        if self._lifecycle_state != "OPEN":
            raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
        self._validate_ai_execution(req)
        self._ensure_configured_transport()
        return GovernedStream(self._track_stream(self._executor._stream(self._authoritative_request(req))))

    async def _track_stream(self, stream: GovernedStream):
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        try:
            if self._lifecycle_state != "OPEN":
                raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
            async for item in stream:
                yield item
        finally:
            if task is not None:
                self._active_tasks.discard(task)

    def _validate_native_call(self, meta: Any) -> None:
        if self._lifecycle_state != "OPEN":
            raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
        if self.ai_settings.enabled and meta.application.strip().casefold() == "agent_engine":
            raise QitoExecutionError(
                "route_denied",
                "legacy Agent Engine native model execution is disabled",
            )

    async def execute_native(self, meta: Any, call: Any, usage_of: Any) -> Any:
        """Run an allowed native non-Agent-Engine operation through QITO governance."""
        self._validate_native_call(meta)
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        try:
            return await self._executor.execute_native(meta, call, usage_of)
        finally:
            if task is not None:
                self._active_tasks.discard(task)

    def stream_native(self, meta: Any, open_stream: Any, usage_of_event: Any):
        """Return an allowed native non-Agent-Engine stream governed by QITO."""
        self._validate_native_call(meta)
        return self._track_native_stream(self._executor.stream_native(meta, open_stream, usage_of_event))

    async def _track_native_stream(self, stream):
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        try:
            if self._lifecycle_state != "OPEN":
                raise QitoExecutionError("controller_closed", "QITO controller is closing or closed")
            async for item in stream:
                yield item
        finally:
            if task is not None:
                self._active_tasks.discard(task)

    async def aclose(self) -> None:
        """Close this controller's transports; request completion never closes them."""
        async with self._shutdown_lock:
            if self._lifecycle_state == "CLOSED":
                return
            if self._lifecycle_state == "CLOSING":
                return
            self._lifecycle_state = "CLOSING"
            current = asyncio.current_task()
            active = tuple(task for task in self._active_tasks if task is not current and not task.done())
            for task in active:
                task.cancel()
            if active:
                await asyncio.gather(*active, return_exceptions=True)
            failures = await self._transports.aclose()
            self._browser_transport = None
            self._configured_transport_ready = False
            self._lifecycle_state = "CLOSED"
            if failures:
                error = RuntimeError(
                    f"QITO shutdown completed with {len(failures)} transport cleanup failure(s)"
                )
                raise error from failures[0]

    # -- 1. validation ----------------------------------------------------------------------
    def validate(self, req: QitoRequest) -> None:
        req.validate()
        if not self.settings.has_policy(req.optimization_policy):
            raise ValueError(f"unknown optimization_policy {req.optimization_policy!r}")

    # -- main pipeline ----------------------------------------------------------------------
    def optimize(self, req: QitoRequest) -> QitoResult:
        t0 = time.perf_counter()
        self.validate(req)
        request_id = req.request_id or uuid.uuid4().hex
        lifecycle_id = uuid.uuid4().hex
        app = req.application.strip()
        adapter = get_adapter(app)                                        # 2. task identification
        task = adapter.classify_task(req.task_type) if adapter else _classify_default(req.task_type)
        engine = self.engine_for(app)
        cfg = self.settings.for_app(app, req.optimization_policy)         # 4. policy selection
        mode = cfg.mode if cfg.mode is not engine.config.mode else None

        prior = rc.verify_token(req.receipt, application=app, messages=req.messages) if req.receipt else None
        if prior is not None:
            rc.STORE.add(prior)                                           # receipt from another process

        with application_scope(app), use_engine(engine), \
                limits_override(req.context_window, req.output_budget), \
                rc.request_scope(request_id), capture() as events:
            provider_adapter = ProviderAdapter(req.model, req.provider)
            budget = build_budget(provider_adapter, task)
            window = budget.context_window_tokens
            msgs = _gw.optimize_messages(                                 # 5-9 via existing pipeline
                list(req.messages), model=req.model, provider=req.provider, task_type=task,
                stage=str(req.metadata.get("stage") or app), workspace=req.metadata.get("workspace"),
                mode=mode, instructions=str(req.metadata.get("instructions") or ""),
                tools_text=str(req.metadata.get("tools_text") or ""),
                retrieval_available=bool(req.metadata.get("retrieval_available")))

        out = next((e["out"] for e in events if e["event"] == "optimized"), None)
        skipped = next((e["receipt"] for e in events if e["event"] == "skipped"), None)
        msgs = [{k: v for k, v in m.items() if k != "_qito_optimized"} if isinstance(m, dict) else m
                for m in msgs]  # the private marker never reaches a transport
        fp_in, fp_out = rc.fingerprint(req.messages), rc.fingerprint(msgs)
        if skipped is not None:
            status, receipt_obj = "already_optimized", skipped
        else:
            status = "optimized" if (out is not None and fp_in != fp_out) else "unchanged"
            receipt_obj = rc.STORE.find_output(fp_out, application=app) if status == "optimized" else None
            receipt_obj = receipt_obj or rc.OptimizationReceipt(
                request_id, app, rc.__version__, status, rc.policy_id(cfg), fp_in, fp_out)
        instructions = str(req.metadata.get("instructions") or "")
        tools_text = str(req.metadata.get("tools_text") or "")
        original = out.original_tokens if out else _tokens(
            req.messages, model=req.model, provider=req.provider,
            instructions=instructions, tools_text=tools_text)
        optimized = out.input_tokens if out else _tokens(
            msgs, model=req.model, provider=req.provider,
            instructions=instructions, tools_text=tools_text)
        saved = max(0, original - optimized)
        cost_target = out.cost_target_tokens if out else engine.config.cost_target_tokens
        cost_exceeded = bool(cost_target and optimized > cost_target)
        input_limit = out.input_limit if out else budget.input_limit_tokens
        output_reserve = out.output_reserve if out else budget.reserved_output_tokens
        needs_compaction = (out.needs_compaction if out else
                            optimized > int(input_limit * policy_for(cfg.mode).trigger_ratio))
        notes = list(out.notes) if out else (["already optimized; compression skipped"] if skipped else [])
        if out is None:
            if optimized > budget.input_limit_tokens:
                notes.append(f"[token-budget] input estimate {optimized} exceeds input limit {budget.input_limit_tokens}")
            if cost_exceeded:
                notes.append(f"[token-budget] input estimate {optimized} exceeds advisory cost target {cost_target}")
        return QitoResult(                                                # 10. result construction
            request_id=request_id, lifecycle_id=lifecycle_id, application=app, status=status,
            messages=msgs, original_tokens=original, optimized_tokens=optimized, saved_tokens=saved,
            compression_ratio=(optimized / original if original else 1.0),
            compression_metrics=dict(out.stats) if out else {},
            evidence_refs=dict(out.evidence_refs) if out else {},
            integrity_ok=out.integrity_ok if out else True,
            duration_ms=round((time.perf_counter() - t0) * 1000, 3),
            receipt=receipt_obj, receipt_token=receipt_obj.to_token(), context_window=window,
            notes=notes, token_count_source=out.token_count_source if out else "local_request_estimate",
            input_limit=input_limit,
            output_reserve=output_reserve, needs_compaction=needs_compaction,
            cost_target_tokens=cost_target, cost_target_exceeded=cost_exceeded)

    # -- legacy-compatible operations ---------------------------------------------------------
    def _scope(self, application: str | None) -> ExitStack:
        app = (application or current_app() or "").strip()
        stack = ExitStack()
        try:
            stack.enter_context(application_scope(app or None))
            if app:
                stack.enter_context(use_engine(self.engine_for(app)))
        except Exception:
            stack.close()
            raise
        return stack

    def optimize_messages(self, messages: list[dict[str, Any]], *, application: str | None = None,
                          **kw: Any) -> list[dict[str, Any]]:
        with self._scope(application):
            return _gw.optimize_messages(messages, **kw)

    def optimize_prompt(self, prompt: str, *, application: str | None = None,
                        **kw: Any) -> tuple[str, dict[str, Any]]:
        with self._scope(application):
            return _gw.optimize_prompt(prompt, **kw)

    def verify_receipt(self, token: str, *, application: str,
                       messages: list[Any] | None = None) -> bool:
        """Check receipt signature, application binding, and optional output content."""
        return rc.verify_token(token, application=application, messages=messages) is not None

    def get_engine(self, application: str | None = None) -> QitoEngine:
        app = (application or current_app() or "").strip()
        return self.engine_for(app) if app else get_engine()

    def reset_engine(self, application: str | None = None) -> None:
        with self._lock:
            if application is None:
                self._engines.clear()
                reset_engine()
            else:
                self._engines.pop(application, None)


_SHARED: QITO | None = None
_SHARED_LOCK = threading.Lock()


def shared_controller() -> QITO:
    """Return the process-wide QITO control plane."""
    global _SHARED
    with _SHARED_LOCK:
        if _SHARED is None:
            _SHARED = QITO()
        return _SHARED


__all__ = [
    "shared_controller", "QITO", "QitoRequest", "QitoResult", "QitoGatewayError", "QitoMode",
    "ExecutionRequest", "ExecutionResult", "GovernedStream",
]
