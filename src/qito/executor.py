"""QITO execution gateway: validate -> optimize -> dispatch -> process response -> reconcile usage."""
from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import hashlib
import json
import logging
import math
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, AsyncIterator, Mapping

from . import governance as gov
from .contracts import QitoRequest, QitoResult
from .intake import analyze_intake, final_prompt
from .task_package import TaskAttachment, build_task_package, deserialize_json, serialize_json, write_traced
from .task_package.output import validate_structured_output
from .task_package.storage import write_browser_json
from .transport import (
    RegisteredTransport,
    RouteDenied,
    TransportChunk,
    TransportError,
    TransportRegistry,
    TransportReply,
    TransportRequest,
)
from .usage import ProviderUsage, normalized_usage, price_usage

if TYPE_CHECKING:
    from .api import QITO

logger = logging.getLogger(__name__)


def _parse_structured(text: str) -> tuple[Any, str]:
    body = text.strip()
    if body.startswith("```"):
        body = body.split("\n", 1)[1] if "\n" in body else ""
        body = body.rsplit("```", 1)[0]
    def reject_constant(value: str) -> None:
        raise ValueError(f"invalid JSON constant: {value}")

    try:
        return json.loads(body, parse_constant=reject_constant), ""
    except json.JSONDecodeError as exc:
        return None, f"reply is not valid JSON: {exc.msg}"
    except ValueError as exc:
        return None, str(exc)


def stable_conversation_id(req: ExecutionRequest, metadata: Mapping[str, Any], request_id: str) -> str:
    value = str(
        getattr(req.request, "conversation_id", "") or metadata.get("conversation_id")
        or metadata.get("task_id") or metadata.get("workflow_id") or req.correlation_id or request_id
    ).strip()
    return value or request_id


class QitoExecutionError(RuntimeError):
    """Fail-closed gateway error. ``code``: invalid_request | usage_ledger_unavailable |
    route_denied | optimization_failed | transport_failed."""

    def __init__(self, code: str, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = dict(details or {})


@dataclass(frozen=True, slots=True)
class ExecutionRoute:
    provider: str
    model: str
    input_cost_per_1k: float | None = None
    output_cost_per_1k: float | None = None
    cached_input_cost_per_1k: float | None = None


@dataclass(slots=True)
class ExecutionRequest:
    request: QitoRequest                      # application, messages, model, provider, task_type, request_id, receipt
    project: str
    run_id: str = ""
    scan_id: str | None = None
    project_root: str | Path | None = None
    db_path: str | Path | None = None
    correlation_id: str = ""
    routes: tuple[ExecutionRoute, ...] = ()   # proposed primary + fallbacks; QITO makes the final decision
    max_tokens: int | None = None
    temperature: float | None = None
    timeout_sec: float | None = None
    json_schema: Mapping[str, Any] | None = None
    tools: tuple[Mapping[str, Any], ...] = ()
    options: Mapping[str, Any] = field(default_factory=dict)
    attachments: tuple[TaskAttachment, ...] = ()
    stream: bool = False
    max_retries: int = 0
    backoff_sec: float = 0.0


@dataclass(frozen=True, slots=True)
class ExecutionAttempt:
    provider: str
    model: str
    attempt: int
    ok: bool
    error: str = ""
    retryable: bool = False


@dataclass(slots=True)
class ExecutionResult:
    request_id: str
    correlation_id: str
    application: str
    project: str
    run_id: str
    optimization: QitoResult
    provider: str
    model: str
    local: bool
    response_original: str
    response_processed: str
    response_integrity: dict[str, Any]
    input_tokens: int | None
    output_tokens: int | None
    cost_usd: float | None
    cost_known: bool
    usage_known: bool
    usage_reconciled: bool
    reconcile_error: str
    receipt_token: str
    receipt_verified: bool
    prior_receipt_verified: bool
    finish_reason: str
    attempts: tuple[ExecutionAttempt, ...]
    fallback_used: bool
    latency_ms: float
    conversation_id: str = ""
    normalized_response: Any = None
    artifacts: Mapping[str, str] = field(default_factory=dict)
    tool_calls: tuple = ()
    structured: Any = None
    usage_details: Mapping[str, Any] = field(default_factory=dict)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


class GovernedStream:
    """Stream returned by QITO; chunks pass through QITO, ``result`` is set once the stream completes."""

    def __init__(self, agen: AsyncIterator[Any]) -> None:
        self._agen = agen
        self._iterator: AsyncIterator[Any] | None = None
        self.result: ExecutionResult | None = None

    def __aiter__(self) -> AsyncIterator[TransportChunk]:
        if self._iterator is None:
            self._iterator = self._iterate()
        return self._iterator

    async def aclose(self) -> None:
        """Close the downstream iterator and propagate early consumer closure."""
        iterator = self._iterator
        closer = getattr(iterator or self._agen, "aclose", None)
        if callable(closer):
            await closer()

    async def _iterate(self) -> AsyncIterator[TransportChunk]:
        try:
            async for item in self._agen:
                if isinstance(item, ExecutionResult):
                    self.result = item
                else:
                    yield item
        finally:
            closer = getattr(self._agen, "aclose", None)
            if callable(closer):
                await closer()


class QitoExecutor:
    def __init__(self, qito: QITO, registry: TransportRegistry) -> None:
        self._qito = qito
        self._registry = registry

    # -- validation / authorization ------------------------------------------------------------
    def _validate(self, req: ExecutionRequest) -> tuple[ExecutionRoute, ...]:
        try:
            if not isinstance(req, ExecutionRequest):
                raise ValueError("request must be an ExecutionRequest")
            if not isinstance(req.request, QitoRequest):
                raise ValueError("request.request must be a QitoRequest")
            req.request.validate()
            if not self._qito.settings.has_policy(req.request.optimization_policy):
                raise ValueError(f"unknown optimization_policy {req.request.optimization_policy!r}")
            if not isinstance(req.project, str) or not req.project.strip():
                raise ValueError("project is required")
            if req.run_id is not None and not isinstance(req.run_id, str):
                raise ValueError("run_id must be a string")
            if req.correlation_id is not None and not isinstance(req.correlation_id, str):
                raise ValueError("correlation_id must be a string")
            if req.routes is not None and not isinstance(req.routes, (tuple, list)):
                raise ValueError("routes must be a sequence")
            if isinstance(req.max_retries, bool) or not isinstance(req.max_retries, int) or req.max_retries < 0:
                raise ValueError("max_retries must be a non-negative integer")
            if req.timeout_sec is not None and (
                isinstance(req.timeout_sec, bool)
                or not isinstance(req.timeout_sec, (int, float))
                or not math.isfinite(req.timeout_sec)
                or req.timeout_sec <= 0
            ):
                raise ValueError("timeout_sec must be finite and greater than zero")
            if (
                isinstance(req.backoff_sec, bool)
                or not isinstance(req.backoff_sec, (int, float))
                or not math.isfinite(req.backoff_sec)
                or req.backoff_sec < 0
            ):
                raise ValueError("backoff_sec must be finite and non-negative")
            if req.max_tokens is not None and (
                isinstance(req.max_tokens, bool) or not isinstance(req.max_tokens, int) or req.max_tokens <= 0
            ):
                raise ValueError("max_tokens must be a positive integer")
            if req.temperature is not None and (
                isinstance(req.temperature, bool)
                or not isinstance(req.temperature, (int, float))
                or not math.isfinite(req.temperature)
                or req.temperature < 0
            ):
                raise ValueError("temperature must be finite and non-negative")
            if not isinstance(req.options, Mapping):
                raise ValueError("options must be a mapping")
            if req.json_schema is not None and not isinstance(req.json_schema, Mapping):
                raise ValueError("json_schema must be a mapping")
            if not isinstance(req.tools, (tuple, list)) or any(not isinstance(tool, Mapping) for tool in req.tools):
                raise ValueError("tools must be a sequence of mappings")
            if not isinstance(req.attachments, (tuple, list)) or any(
                not isinstance(item, TaskAttachment) for item in req.attachments
            ):
                raise ValueError("attachments must be a sequence of QITO TaskAttachment references")
        except ValueError as exc:
            raise QitoExecutionError("invalid_request", str(exc)) from exc
        routes = req.routes or (ExecutionRoute(req.request.provider, req.request.model),)
        for r in routes:
            if (
                not isinstance(r, ExecutionRoute)
                or not isinstance(r.provider, str)
                or not r.provider.strip()
                or not isinstance(r.model, str)
                or not r.model.strip()
            ):
                raise QitoExecutionError("invalid_request", "every route needs a provider and a model")
            for name in ("input_cost_per_1k", "output_cost_per_1k", "cached_input_cost_per_1k"):
                price = getattr(r, name)
                if price is not None and (
                    isinstance(price, bool)
                    or not isinstance(price, (int, float))
                    or not math.isfinite(price)
                    or price < 0
                ):
                    raise QitoExecutionError("invalid_request", f"{name} must be finite and non-negative")
        return routes

    def _approve(self, routes: tuple[ExecutionRoute, ...]) -> list[tuple[ExecutionRoute, RegisteredTransport]]:
        approved, denied = [], []
        for r in routes:
            try:
                approved.append((r, self._registry.approve(r.provider, r.model)))
            except RouteDenied as exc:
                denied.append(str(exc))
        if not approved:
            raise QitoExecutionError("route_denied", "; ".join(denied) or "no route", details={"denied": denied})
        return approved

    # -- shared lifecycle -------------------------------------------------------------------------
    async def _prepare(self, req: ExecutionRequest):
        request_id = req.request.request_id or uuid.uuid4().hex
        qreq = dataclasses.replace(req.request, request_id=request_id)
        try:
            opt = await asyncio.to_thread(self._qito.optimize, qreq)
        except Exception as exc:  # noqa: BLE001 - nothing may be dispatched without processed input
            raise QitoExecutionError("optimization_failed", f"{type(exc).__name__}: {exc}") from exc
        if not opt.messages and req.request.messages:
            raise QitoExecutionError("optimization_failed", "QITO returned no messages")
        if not opt.integrity_ok:
            raise QitoExecutionError("optimization_failed", "QITO integrity check failed")
        prior = bool(req.request.receipt) and self._qito.verify_receipt(
            req.request.receipt or "", application=qreq.application, messages=list(req.request.messages))
        return request_id, qreq, opt, prior

    @staticmethod
    def _scan_dir(req: ExecutionRequest) -> Path:
        try:
            ctx = gov._context(getattr(req, "project_root", None), getattr(req, "scan_id", None),
                               getattr(req, "db_path", None))
        except gov.AIUsageError:
            return Path(tempfile.mkdtemp(prefix="qito-task-"))
        return ctx.root / "output" / ctx.scan_id

    def _treq(self, req: ExecutionRequest, route: ExecutionRoute, opt: QitoResult, request_id: str,
              artifact_cache: dict | None = None) -> TransportRequest:
        # Reuse packages only during the same execution's retries.
        artifact_cache = {} if artifact_cache is None else artifact_cache
        # Build the transport-neutral package only after optimization and route approval.
        # The selected transport/provider/model are authoritative QITO values.
        metadata = dict(req.request.metadata)
        conversation_id = stable_conversation_id(req, metadata, request_id)
        user_messages = [m for m in opt.messages if isinstance(m, Mapping) and m.get("role") == "user"]
        instruction = str(user_messages[-1].get("content", "")) if user_messages else str(opt.messages[-1].get("content", ""))
        package_metadata = {
            key: str(metadata[key]) for key in (
                "stage", "workspace", "instructions", "scan_id", "qito_task_type"
            ) if key in metadata and metadata[key] is not None
        }
        package_metadata.update({
            "application": req.request.application,
            "task_type": str(req.request.task_type),
            "project": req.project,
        })
        key = (request_id, route.provider, route.model)
        if key not in artifact_cache:
            try:
                transport = self._qito.ai_settings.transport
                intake = analyze_intake(
                    messages=opt.messages, task_type=req.request.task_type, metadata=metadata,
                    options=req.options, json_schema=req.json_schema, tools=req.tools)
                scan_dir = self._scan_dir(req)
                task_dir = scan_dir / "qito" / "tasks"
                if transport == "browser":
                    # The attachment IS the final validated package. Internal
                    # workspace paths and trace-file references are not sent.
                    browser_meta = {k: v for k, v in package_metadata.items()
                                    if k in {"application", "task_type", "project", "stage"}}
                    package = build_task_package(
                        request_id=request_id, conversation_id=conversation_id,
                        instruction=intake["instruction"] or instruction,
                        messages=tuple(final_prompt(opt.messages, intake)),
                        transport=transport, provider=route.provider, model=route.model,
                        attachments=tuple(req.attachments),
                        metadata={**browser_meta, "expected_output": intake["expected_output"],
                                  "constraints": intake["constraints"]})
                    json_path = write_browser_json(package, task_dir)
                    serialized_package = json_path.read_bytes()
                    if deserialize_json(serialized_package) != package:
                        raise ValueError("persisted browser task package does not match final task")
                    artifacts = {"json": str(json_path)}
                else:
                    analysis = build_task_package(
                        request_id=request_id, conversation_id=conversation_id,
                        instruction=intake["instruction"] or instruction,
                        messages=tuple(opt.messages), transport=transport,
                        provider=route.provider, model=route.model,
                        attachments=tuple(req.attachments),
                        metadata={**package_metadata, "intake": intake})
                    json_path, txt_path = write_traced(analysis, task_dir)
                    stored = deserialize_json(json_path.read_bytes())
                    package = build_task_package(
                        request_id=request_id, conversation_id=conversation_id, instruction=instruction,
                        messages=tuple(final_prompt(stored.messages, stored.metadata["intake"])),
                        transport=transport, provider=route.provider, model=route.model,
                        attachments=tuple(req.attachments),
                        metadata={**package_metadata, "artifact_json": str(json_path), "artifact_txt": str(txt_path)})
                    serialized_package = serialize_json(package)
                    artifacts = {"json": str(json_path), "txt": str(txt_path)}
            except (OSError, TypeError, ValueError) as exc:
                raise QitoExecutionError(
                    "invalid_request", f"QITO task-package validation failed: {exc}"
                ) from exc
            artifact_cache[key] = (package, serialized_package, artifacts)
        package, serialized_package, artifacts = artifact_cache[key]
        return TransportRequest(
            provider=route.provider, model=route.model, messages=tuple(package.messages), max_tokens=req.max_tokens,
            temperature=req.temperature, timeout_sec=req.timeout_sec,
            json_schema=req.json_schema if self._qito.ai_settings.transport == "api" else None,
            tools=(), options=dict(req.options), request_id=request_id,
            correlation_id=req.correlation_id or request_id, task_package=package,
            serialized_package=serialized_package,
            task_json_path=artifacts["json"] if package.execution.transport == "browser" else None)

    async def _record(self, req: ExecutionRequest, *, event_id: str, cost: float | None, tin: int | None,
                      tout: int | None, route: ExecutionRoute, status: str,
                      response_sha256: str = "", cached: int | None = None,
                      cost_source: str = "provider_reported", attempt: int | None = None) -> str:
        """Return an empty string when the ledger accepted the event, otherwise the failure."""
        try:
            inserted = await asyncio.to_thread(
                gov.record_usage, cost or 0.0, input_tokens=tin, output_tokens=tout, cost_known=cost is not None,
                provider=route.provider, model=route.model, task_type=str(req.request.task_type), status=status,
                response_sha256=response_sha256,
                root=req.project_root, scan_id=req.scan_id, db_path=req.db_path, request_id=event_id,
                cached_input_tokens=cached, cost_source=cost_source, attempt_number=attempt,
                token_source="provider_reported" if tin is not None or tout is not None else "unknown")
            if inserted:
                try:
                    telemetry = self._qito.engine_for(req.request.application).telemetry
                    telemetry.record_execution_usage(route.provider, tin=tin, tout=tout, cached=cached,
                                                     cost=cost, cost_source=cost_source, attempt=attempt)
                except Exception:
                    logger.exception("QITO usage telemetry update failed")
            return ""
        except Exception as exc:  # noqa: BLE001 - preserved in the result, never reported as reconciled
            return f"{type(exc).__name__}: {exc}"

    async def _finish(self, req, request_id, opt, prior, route, entry, attempts, text, tin, tout, cost,
                      model, finish, started, delegated: bool = False, provider_metadata=None,
                      cached: int | None = None, artifact_cache: dict | None = None) -> ExecutionResult:
        usage = normalized_usage(tin, tout, cached, cost)
        tin, tout, cached = usage.input_tokens, usage.output_tokens, usage.cached_input_tokens
        cost, cost_source = price_usage(usage, route.input_cost_per_1k, route.output_cost_per_1k,
                                        route.cached_input_cost_per_1k)
        if delegated and cost_source == "provider_reported":
            cost_source = "adapter_supplied"
        attempt = attempts[-1].attempt if attempts else None
        usage_details = {
            "original_input_estimate": opt.original_tokens,
            "optimized_input_estimate": opt.optimized_tokens,
            "estimated_tokens_saved": opt.saved_tokens,
            "token_count_source": opt.token_count_source,
            "provider_input_tokens": tin,
            "provider_output_tokens": tout,
            "provider_token_source": ("adapter_supplied" if delegated else "provider_reported")
                                     if tin is not None or tout is not None else "unknown",
            "cached_input_tokens": cached,
            "uncached_input_tokens": usage.uncached_input_tokens,
            "cost_usd": cost,
            "cost_source": cost_source,
            "attempt_number": attempt,
        }
        processed = text  # QITO currently preserves model output; retain both stages explicitly.
        original_digest = _sha(text)
        processed_digest = _sha(processed)
        content_consistent = original_digest == _sha(text) and processed_digest == _sha(processed)
        verified = self._qito.verify_receipt(opt.receipt_token, application=req.request.application,
                                             messages=opt.messages) if opt.receipt_token else False
        from .task_package.output import normalize_output
        from .tool_calls import parse_tool_calls
        final_package = (artifact_cache or {}).get((request_id, route.provider, route.model))
        artifacts = final_package[2] if final_package else {}
        if final_package:
            from .provider_adapter import ProviderAdapter
            usage_details["dispatched_input_estimate"] = ProviderAdapter(
                route.model, route.provider).count_request_tokens(final_package[0].messages)
            usage_details["dispatched_input_estimate_scope"] = "messages_only"
        conversation_id = stable_conversation_id(req, req.request.metadata, request_id)
        checking_schema = False
        try:
            if not isinstance(text, str) or not text.strip():
                raise ValueError("completed response text must be a non-empty string")
            visible, parsed_calls = parse_tool_calls(text)
            calls = tuple(parsed_calls)
            structured = None
            expected = req.options.get("expected_output", req.request.metadata.get("expected_output"))
            schema = expected.get("schema") if isinstance(expected, Mapping) else None
            schema = schema or req.json_schema
            wants_json = bool(schema) or (isinstance(expected, Mapping) and expected.get("format") == "json")
            parsed_json = wants_json and not (calls and not visible.strip())
            if parsed_json:
                structured, structured_error = _parse_structured(visible)
                if structured_error:
                    raise ValueError(structured_error)
                if schema:
                    checking_schema = True
                    validate_structured_output(structured, schema)
                    checking_schema = False
            normalized = normalize_output(
                text=text, request_id=request_id, conversation_id=conversation_id,
                correlation_id=req.correlation_id or request_id, provider=route.provider,
                model=model or route.model, transport=self._qito.ai_settings.transport,
                input_tokens=tin, output_tokens=tout, cost_usd=cost, finish_reason=finish,
                provider_metadata={**(provider_metadata if isinstance(provider_metadata, Mapping) else {}),
                                   "qito_artifacts": artifacts,
                                   "qito_usage": usage_details,
                                   **({"tool_calls": [dict(c) for c in calls]} if calls else {})},
                format="json" if parsed_json else "text",
            )
        except (TypeError, ValueError) as exc:
            if not delegated:
                await self._record(req, event_id=request_id, cost=cost, tin=tin, tout=tout,
                                   route=route, status="invalid_response", response_sha256=processed_digest,
                                   cached=cached, cost_source=cost_source, attempt=attempt)
            details = {"schema_errors": [str(exc)]} if checking_schema else {}
            raise QitoExecutionError(
                "transport_failed", f"provider response validation failed: {exc}", details=details
            ) from exc
        error = "" if delegated else await self._record(
            req, event_id=request_id, cost=cost, tin=tin, tout=tout, route=route, status="ok",
            response_sha256=processed_digest, cached=cached, cost_source=cost_source, attempt=attempt)
        return ExecutionResult(
            request_id=request_id, correlation_id=req.correlation_id or request_id,
            application=req.request.application, project=req.project, run_id=req.run_id, optimization=opt,
            provider=route.provider, model=model or route.model, local=entry.local, response_original=text,
            response_processed=processed,
            response_integrity={
                "original_sha256": original_digest,
                "processed_sha256": processed_digest,
                "transformed": processed != text,
                "verified": content_consistent,
                "verification_scope": "retained-content hash consistency; does not authenticate provider origin",
            },
            input_tokens=tin, output_tokens=tout, cost_usd=cost, cost_known=cost is not None,
            usage_known=tin is not None and tout is not None, usage_reconciled=not error, reconcile_error=error,
            receipt_token=opt.receipt_token, receipt_verified=bool(verified), prior_receipt_verified=prior,
            finish_reason=finish, attempts=tuple(attempts),
            fallback_used=len({(a.provider, a.model) for a in attempts}) > 1,
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            conversation_id=conversation_id, normalized_response=normalized, artifacts=dict(artifacts),
            tool_calls=calls, structured=structured, usage_details=usage_details)

    async def _fail_attempt(self, req, request_id, route, attempts, n, exc, delegated: bool = False,
                            usage: ProviderUsage | None = None) -> bool:
        retryable = bool(getattr(exc, "retryable", False)) or isinstance(exc, asyncio.TimeoutError)
        attempts.append(ExecutionAttempt(route.provider, route.model, n, False, f"{type(exc).__name__}", retryable))
        if not delegated:  # a delegated call is recorded once, by the inner QITO execution
            usage = usage or ProviderUsage()
            await self._record(req, event_id=f"{request_id}#a{n}", cost=usage.cost_usd,
                               tin=usage.input_tokens, tout=usage.output_tokens, route=route,
                               status="failed", attempt=n, cached=usage.cached_input_tokens)
        return retryable

    @staticmethod
    def _maybe_billed(entry: RegisteredTransport, exc: Exception) -> bool:
        details = getattr(exc, "details", None)
        return not entry.local and (not isinstance(details, dict) or details.get("request_started", True) is not False)

    # -- non-streaming ----------------------------------------------------------------------------
    async def execute(self, req: ExecutionRequest) -> ExecutionResult:
        started = time.perf_counter()
        routes = self._validate(req)
        try:
            async with gov.async_usage_request(root=req.project_root, scan_id=req.scan_id,
                                               db_path=req.db_path):
                request_id, _, opt, prior = await self._prepare(req)
                approved = self._approve(routes)
                attempts: list[ExecutionAttempt] = []
                artifact_cache: dict = {}
                last = "no route produced a result"
                n = 0
                for route, entry in approved:
                    for retry in range(req.max_retries + 1):
                        n += 1
                        treq = self._treq(req, route, opt, request_id, artifact_cache)
                        try:
                            coro = entry.transport.generate(treq)
                            reply = await (asyncio.wait_for(coro, req.timeout_sec) if req.timeout_sec else coro)
                            if not isinstance(reply, TransportReply) or not isinstance(reply.text, str):
                                raise TransportError("transport returned an invalid response")
                        except QitoExecutionError:
                            raise
                        except Exception as exc:  # noqa: BLE001
                            last = f"{route.provider}/{route.model}: {type(exc).__name__}: {exc}"
                            if not await self._fail_attempt(
                                    req, request_id, route, attempts, n, exc,
                                    bool(getattr(entry.transport, "delegates_to_qito", False))):
                                break
                            if retry < req.max_retries:
                                await asyncio.sleep(req.backoff_sec * (2 ** retry))
                            continue
                        attempts.append(ExecutionAttempt(route.provider, route.model, n, True))
                        return await self._finish(req, request_id, opt, prior, route, entry, attempts,
                                                  reply.text, reply.input_tokens, reply.output_tokens,
                                                  reply.cost_usd, reply.model, reply.finish_reason, started,
                                                  reply.delegated, reply.raw, cached=reply.cached_input_tokens,
                                                  artifact_cache=artifact_cache)
                raise QitoExecutionError("transport_failed", last, details={"attempts": [dataclasses.asdict(a) for a in attempts]})
        except QitoExecutionError:
            raise
        except gov.AIUsageError as exc:
            raise QitoExecutionError("usage_ledger_unavailable", str(exc)) from exc

    def execute_sync(self, req: ExecutionRequest) -> ExecutionResult:
        from .sync_loop import SYNC_LOOP

        return SYNC_LOOP.run(self.execute(req))

    def stream(self, req: ExecutionRequest) -> GovernedStream:
        return GovernedStream(self._stream(req))

    async def execute_native(self, meta: NativeCall, call: Any, usage_of: Any) -> Any:
        """Execute an SDK-native model call through this same QITO control plane.

        Native SDK models cannot always be represented as a TransportRequest, but
        they still enter QITO's executor, request-scoped usage ledger and failure
        accounting. This is an adapter path, not a second provider gateway.
        """
        if not isinstance(meta, NativeCall) or not callable(call) or not callable(usage_of):
            raise QitoExecutionError("invalid_request", "native execution requires NativeCall and callbacks")
        async with gov.async_usage_request(**_scope(meta)):
            try:
                result = await call()
            except BaseException:
                self._record_native_incomplete(meta, "failed")
                raise
            try:
                usage = usage_of(result)
                if not isinstance(usage, NativeUsage):
                    raise TypeError("native usage adapter must return NativeUsage")
                if not usage.response_sha256:
                    usage = dataclasses.replace(usage, response_sha256=_native_digest(result))
                _settle_native(meta, usage)
            except Exception as exc:
                self._record_native_incomplete(meta, "usage_error")
                raise QitoExecutionError("invalid_usage", f"native usage reconciliation failed: {type(exc).__name__}") from exc
            return result

    async def stream_native(self, meta: NativeCall, open_stream: Any,
                            usage_of_event: Any) -> AsyncIterator[Any]:
        """Stream an SDK-native response through QITO's executor and usage ledger."""
        if not isinstance(meta, NativeCall) or not callable(open_stream) or not callable(usage_of_event):
            raise QitoExecutionError("invalid_request", "native streaming requires NativeCall and callbacks")
        async with gov.async_usage_request(**_scope(meta)):
            final_usage: NativeUsage | None = None
            response_digest = hashlib.sha256()
            try:
                async for event in open_stream():
                    response_digest.update(_native_payload(event).encode("utf-8", "replace"))
                    usage = usage_of_event(event)
                    if usage is not None:
                        if not isinstance(usage, NativeUsage):
                            raise QitoExecutionError("invalid_usage", "native usage adapter must return NativeUsage")
                        if final_usage is not None:
                            usage = dataclasses.replace(
                                usage,
                                input_tokens=usage.input_tokens if usage.input_tokens is not None else final_usage.input_tokens,
                                output_tokens=usage.output_tokens if usage.output_tokens is not None else final_usage.output_tokens,
                                cached_input_tokens=(usage.cached_input_tokens if usage.cached_input_tokens is not None
                                                     else final_usage.cached_input_tokens),
                                cost_usd=usage.cost_usd if usage.cost_usd is not None else final_usage.cost_usd,
                                cost_source=usage.cost_source if usage.cost_usd is not None else final_usage.cost_source,
                                token_source=(final_usage.token_source if usage.input_tokens is None
                                              and usage.output_tokens is None else
                                              usage.token_source if final_usage.input_tokens is None
                                              and final_usage.output_tokens is None else
                                              usage.token_source if usage.token_source == final_usage.token_source
                                              else "adapter_supplied"),
                                response_sha256=usage.response_sha256 or final_usage.response_sha256)
                        final_usage = usage
                    yield event
            except BaseException:
                if final_usage is None:
                    self._record_native_incomplete(meta, "incomplete")
                else:
                    try:
                        partial = dataclasses.replace(final_usage, response_sha256=response_digest.hexdigest())
                        _settle_native(meta, partial, status="incomplete")
                    except Exception:
                        logger.exception("failed to reconcile partial QITO native usage")
                raise
            else:
                if final_usage is None:
                    self._record_native_incomplete(meta, "incomplete")
                else:
                    if not final_usage.response_sha256:
                        final_usage = dataclasses.replace(final_usage, response_sha256=response_digest.hexdigest())
                    _settle_native(meta, final_usage)

    @staticmethod
    def _record_native_incomplete(meta: NativeCall, status: str) -> None:
        try:
            gov.record_usage(0.0, cost_known=False, provider=meta.provider, model=meta.model,
                             task_type=meta.task_type, status=status,
                             request_id=meta.request_id, **_scope(meta))
        except Exception:
            logger.exception("failed to record incomplete QITO native execution")

    async def _stream(self, req: ExecutionRequest) -> AsyncIterator[Any]:
        started = time.perf_counter()
        routes = self._validate(req)
        try:
            async with gov.async_usage_request(root=req.project_root, scan_id=req.scan_id,
                                               db_path=req.db_path):
                request_id, _, opt, prior = await self._prepare(req)
                approved = [(r, e) for r, e in self._approve(routes)
                            if callable(getattr(e.transport, "stream", None))]
                if not approved:
                    raise QitoExecutionError("route_denied", "no approved transport supports streaming")
                attempts: list[ExecutionAttempt] = []
                artifact_cache: dict = {}
                last = "no route produced a stream"
                n = 0
                for route, entry in approved:
                    for retry in range(req.max_retries + 1):
                        n += 1
                        parts: list[str] = []
                        tin = tout = cached = None
                        cost = None
                        usage = ProviderUsage()
                        finish = ""
                        model = ""
                        provider_metadata = None
                        try:
                            async for chunk in entry.transport.stream(self._treq(req, route, opt, request_id,
                                                                                 artifact_cache)):
                                if not isinstance(chunk, TransportChunk):
                                    raise TransportError("transport returned an invalid chunk")
                                parts.append(chunk.text)
                                usage = usage.merge(normalized_usage(
                                    chunk.input_tokens, chunk.output_tokens, chunk.cached_input_tokens, chunk.cost_usd))
                                tin, tout, cached, cost = (usage.input_tokens, usage.output_tokens,
                                                           usage.cached_input_tokens, usage.cost_usd)
                                finish = chunk.finish_reason or finish
                                model = chunk.model or model
                                provider_metadata = chunk.raw if chunk.raw is not None else provider_metadata
                                yield chunk
                        except QitoExecutionError:
                            raise
                        except asyncio.CancelledError:
                            # Preserve partial provider usage when cancellation interrupts
                            # an already-started stream.
                            await self._record(
                                req, event_id=f"{request_id}#cancel{n}", cost=cost,
                                tin=tin, tout=tout, route=route, status="cancelled", cached=cached, attempt=n,
                            )
                            raise
                        except GeneratorExit:
                            # The downstream consumer closed the async generator before
                            # provider completion. This is not a successful response.
                            await self._record(
                                req, event_id=f"{request_id}#closed{n}", cost=cost,
                                tin=tin, tout=tout, route=route, status="consumer_closed", cached=cached, attempt=n,
                            )
                            raise
                        except Exception as exc:  # noqa: BLE001
                            last = f"{route.provider}/{route.model}: {type(exc).__name__}: {exc}"
                            if parts:
                                attempts.append(ExecutionAttempt(
                                    route.provider, route.model, n, False,
                                    type(exc).__name__, bool(getattr(exc, "retryable", False)),
                                ))
                                await self._record(
                                    req, event_id=f"{request_id}#partial{n}", cost=cost,
                                    tin=tin, tout=tout, route=route, status="partial_failed", cached=cached, attempt=n,
                                )
                                raise QitoExecutionError("transport_failed", last) from exc
                            retryable = await self._fail_attempt(req, request_id, route, attempts, n, exc,
                                                                 usage=usage)
                            if not retryable:
                                break
                            if retry < req.max_retries:
                                await asyncio.sleep(req.backoff_sec * (2 ** retry))
                            continue
                        completed_text = "".join(parts)
                        if not completed_text.strip():
                            await self._record(
                                req,
                                event_id=request_id,
                                cost=cost,
                                tin=tin,
                                tout=tout,
                                route=route,
                                status="invalid_response", cached=cached, attempt=n,
                            )
                            raise QitoExecutionError(
                                "transport_failed",
                                "provider completed the stream without response text",
                            )
                        attempts.append(ExecutionAttempt(route.provider, route.model, n, True))
                        yield await self._finish(req, request_id, opt, prior, route, entry, attempts,
                                                 completed_text, tin, tout, cost, model, finish, started,
                                                 provider_metadata=provider_metadata, cached=cached,
                                                 artifact_cache=artifact_cache)
                        return
                raise QitoExecutionError("transport_failed", last)
        except QitoExecutionError:
            raise
        except gov.AIUsageError as exc:
            raise QitoExecutionError("usage_ledger_unavailable", str(exc)) from exc


# -- native transports (SDK model objects that cannot be expressed as TransportRequest) -----------------
@dataclass(frozen=True, slots=True)
class NativeCall:
    application: str
    provider: str = ""
    model: str = ""
    task_type: str = "general"
    request_id: str | None = None
    local: bool = False
    project_root: str | Path | None = None
    scan_id: str | None = None
    db_path: str | Path | None = None


@dataclass(frozen=True, slots=True)
class NativeUsage:
    input_tokens: int | None
    output_tokens: int | None
    cost_usd: float | None
    response_sha256: str = ""
    cached_input_tokens: int | None = None
    cost_source: str = "adapter_supplied"
    token_source: str = "adapter_supplied"  # noqa: S105


def _native_payload(value: Any) -> str:
    if hasattr(value, "model_dump") and callable(value.model_dump):
        value = value.model_dump()
    elif hasattr(value, "to_dict") and callable(value.to_dict):
        value = value.to_dict()
    elif hasattr(value, "dict") and callable(value.dict):
        value = value.dict()
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return str(value)


def _native_digest(value: Any) -> str:
    return _sha(_native_payload(value))


def _scope(meta: NativeCall) -> dict[str, Any]:
    return {"root": meta.project_root, "scan_id": meta.scan_id, "db_path": meta.db_path}


def _settle_native(meta: NativeCall, usage: NativeUsage, status: str = "ok") -> None:
    """Reconcile one native model response into the authoritative QITO ledger."""
    if gov.current_request_is_priced(**_scope(meta), request_id=meta.request_id):
        return
    gov.record_usage(usage.cost_usd or 0.0, input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
                     cost_known=usage.cost_usd is not None, provider=meta.provider, model=meta.model,
                     task_type=meta.task_type, status=status, response_sha256=usage.response_sha256,
                     request_id=meta.request_id, cached_input_tokens=usage.cached_input_tokens,
                     cost_source=usage.cost_source, token_source=usage.token_source, **_scope(meta))


async def dispatch_native(meta: NativeCall, call: Any, usage_of: Any) -> Any:
    """Compatibility API; execution is delegated to the process-wide QITO executor."""
    from .api import shared_controller

    return await shared_controller().execute_native(meta, call, usage_of)


async def dispatch_native_stream(meta: NativeCall, open_stream: Any, usage_of_event: Any) -> AsyncIterator[Any]:
    """Compatibility API; native streaming is delegated to the QITO executor."""
    from .api import shared_controller

    async for event in shared_controller().stream_native(meta, open_stream, usage_of_event):
        yield event


def dispatch_native_sync(meta: NativeCall, call: Any, usage_of: Any) -> Any:
    """Blocking compatibility API preserving caller context."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(dispatch_native(meta, call, usage_of))
    context = contextvars.copy_context()
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(context.run, asyncio.run, dispatch_native(meta, call, usage_of)).result()
