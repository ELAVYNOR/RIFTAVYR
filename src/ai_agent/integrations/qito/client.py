"""The single AI Agent-owned QITO integration point. QITO is imported lazily and stays independent."""
from __future__ import annotations

import asyncio
import importlib.util
import threading
from typing import Any, Mapping

from ai_agent.contracts.common import TaskType
from ai_agent.contracts.context import ContextBundle, ContextRequest, ModelExecution, ModelOutcome
from ai_agent.core.errors import (AIAgentError, ConfigurationError, ContextError,
                                  InvalidRequestError, ProviderError, ProviderUnavailableError,
                                  QitoUnavailableError)

__all__ = ["QitoContextClient", "SealedProvider", "QitoManagedProvider", "QitoBypassError", "qito_importable", "qito_budget_api"]

_SECURITY_TASKS = {
    TaskType.TRIAGE: "triage", TaskType.FINAL_REVIEW: "verification", TaskType.THREAT_REASONING: "recon",
    TaskType.REMEDIATION: "report", TaskType.SUMMARIZE: "report",
}
_EVOLUTION = "riftavyr_evolution"


def qito_importable() -> bool:
    try:
        return importlib.util.find_spec("qito") is not None
    except (ImportError, ValueError):
        return False


def qito_budget_api() -> tuple[Any, Any]:
    """Load QITO's token budget types only through the integration boundary."""
    try:
        from qito import ContextBudget, estimate_tokens
    except ImportError as exc:
        raise QitoUnavailableError("qito package is not importable") from exc
    return ContextBudget, estimate_tokens


class QitoBypassError(AIAgentError):
    code = "qito_bypass_denied"


class SealedProvider:
    """What AI Agent keeps after providers are handed to QITO: identity and lifecycle, never generation."""

    def __init__(self, inner: Any) -> None:
        self.name = inner.name
        self._health, self._aclose = inner.health, inner.aclose

    async def generate(self, request: Any) -> Any:
        raise QitoBypassError("model providers are reachable only through QITO")

    async def health(self) -> bool:
        return bool(await self._health())

    async def aclose(self) -> None:
        await self._aclose()


class QitoManagedProvider:
    """Metadata-only provider handle; model execution is exclusively QITO-owned."""

    def __init__(self, name: str) -> None:
        self.name = name

    async def generate(self, request: Any) -> Any:
        raise QitoBypassError("provider execution is owned by QITO; direct generation is disabled")

    async def health(self) -> bool:
        return True

    async def aclose(self) -> None:
        """Provider handles own no model transport resources."""
        return None


def _map_error(exc: Any) -> AIAgentError:
    details = dict(getattr(exc, "details", None) or {})
    mapped: dict[str, type[AIAgentError]] = {
        "invalid_request": InvalidRequestError, "usage_ledger_unavailable": QitoUnavailableError,
        "controller_closed": QitoUnavailableError, "configuration_error": ConfigurationError,
        "route_denied": ProviderUnavailableError,
        "optimization_failed": ContextError, "transport_failed": ProviderError,
    }
    cls = mapped.get(getattr(exc, "code", ""), ProviderError)
    return cls(str(exc), details=details)


class QitoContextClient:
    def __init__(self, controller: Any | None = None) -> None:
        self._controller = controller
        self._owns_controller = controller is None
        self._lock = threading.Lock()
        self._close_lock = asyncio.Lock()
        self._closed = False

    def _qito(self) -> Any:
        if self._closed:
            raise QitoUnavailableError("QITO client is closed")
        with self._lock:
            if self._controller is None:
                try:
                    from qito import shared_controller
                except ImportError as exc:
                    raise QitoUnavailableError("qito package is not importable") from exc
                self._controller = shared_controller().scoped()
            return self._controller

    def register_adapter(self, adapter: Any) -> None:
        try:
            from qito import register_adapter
        except ImportError as exc:
            raise QitoUnavailableError("qito package is not importable") from exc
        register_adapter(adapter)


    async def execute(self, request: ModelExecution) -> ModelOutcome:
        controller = self._qito()
        try:
            from qito import ExecutionRequest, QitoExecutionError, QitoRequest
        except ImportError as exc:
            raise QitoUnavailableError("qito package is not importable") from exc
        try:
            metadata = dict(request.metadata)
            scan_id = (
                str(metadata.get("scan_id") or "").strip()
                or getattr(request.project, "run_id", "")
                or None
            )
            project_root = metadata.get("project_root")
            db_path = metadata.get("db_path")
            # Provider/model selection is deliberately absent at this boundary.
            # QITO reads config/settings.yaml and applies its authoritative route.
            qreq = QitoRequest(
                application=request.project.project, messages=[dict(m) for m in request.messages],
                model="qito-configured", task_type=self.task_name(request), provider="qito",
                request_id=request.request_id,
                conversation_id=request.conversation_id or str(metadata.get("conversation_id") or ""),
                context_window=request.context_window,
                output_budget=request.output_budget, metadata=metadata, receipt=request.receipt)
            result = await controller.execute(ExecutionRequest(
                request=qreq, project=request.project.project, run_id=getattr(request.project, "run_id", "") or "",
                scan_id=str(scan_id) if scan_id else None,
                project_root=str(project_root) if project_root is not None else None,
                db_path=str(db_path) if db_path is not None else None,
                correlation_id=request.correlation_id, routes=(),
                max_tokens=request.max_tokens, temperature=request.temperature, timeout_sec=request.timeout_sec,
                json_schema=request.json_schema, max_retries=request.max_retries, backoff_sec=request.backoff_sec))
        except QitoExecutionError as exc:
            raise _map_error(exc) from exc
        text = getattr(result, "response_processed", None)
        if not isinstance(text, str):
            raise ProviderError("QITO returned no response text", details={"request_id": request.request_id})
        opt = getattr(result, "optimization", None)
        integrity = getattr(result, "response_integrity", None)
        attempts = getattr(result, "attempts", None)
        cost = getattr(result, "cost_usd", None)
        details = getattr(result, "usage_details", None)
        return ModelOutcome(
            text=text, provider=str(getattr(result, "provider", "") or ""), model=str(getattr(result, "model", "") or ""),
            input_tokens=getattr(result, "input_tokens", None), output_tokens=getattr(result, "output_tokens", None),
            cost_usd=cost, cost_known=bool(getattr(result, "cost_known", False)) and cost is not None,
            attempts=max(1, len(attempts)) if isinstance(attempts, (list, tuple)) else 1,
            context_status=str(getattr(opt, "status", "unknown")) if opt is not None else "unknown",
            receipt_token=str(getattr(result, "receipt_token", "") or ""),
            original_tokens=int(getattr(opt, "original_tokens", 0) or 0),
            optimized_tokens=int(getattr(opt, "optimized_tokens", 0) or 0),
            evidence_refs=dict(getattr(opt, "evidence_refs", None) or {}), notes=tuple(getattr(opt, "notes", None) or ()),
            integrity_ok=bool(getattr(opt, "integrity_ok", False)) if opt is not None else False,
            usage_reconciled=bool(getattr(result, "usage_reconciled", False)),
            response_sha256=str(integrity.get("processed_sha256", "")) if isinstance(integrity, dict) else "",
            conversation_id=str(getattr(result, "conversation_id", "") or ""),
            correlation_id=str(getattr(result, "correlation_id", "") or ""),
            normalized_response=getattr(result, "normalized_response", None),
            finish_reason=str(getattr(result, "finish_reason", "") or ""),
            usage_details={key: details[key] for key in ("cached_input_tokens", "provider_token_source", "cost_source")
                           if isinstance(details, Mapping) and key in details})

    @staticmethod
    def task_name(request: Any) -> str:
        requested = request.metadata.get("qito_task_type")
        if isinstance(requested, str) and requested.strip():
            return requested.strip()
        if request.project.project == _EVOLUTION:
            return request.task_type.value
        return _SECURITY_TASKS.get(request.task_type, "general")

    async def optimize(self, request: ContextRequest) -> ContextBundle:
        controller = self._qito()
        try:
            from qito import QitoRequest
            qreq = QitoRequest(
                application=request.project.project, messages=[dict(m) for m in request.messages], model=request.model,
                task_type=self.task_name(request), provider=request.provider, request_id=request.request_id,
                context_window=request.context_window, output_budget=request.output_budget,
                metadata=dict(request.metadata))
            result = await asyncio.to_thread(controller.optimize, qreq)
        except QitoUnavailableError:
            raise
        except ImportError as exc:
            raise QitoUnavailableError("qito package is not importable") from exc
        except Exception as exc:  # noqa: BLE001 - QITO failures are normalized to the stable context contract
            raise ContextError(f"QITO optimization failed: {type(exc).__name__}") from exc
        return ContextBundle(
            messages=tuple(result.messages), status=str(result.status), original_tokens=int(result.original_tokens),
            optimized_tokens=int(result.optimized_tokens), evidence_refs=dict(result.evidence_refs),
            receipt_token=str(result.receipt_token), integrity_ok=bool(result.integrity_ok), notes=tuple(result.notes))

    async def aclose(self) -> None:
        """Close the scoped QITO controller owned by this integration client."""
        async with self._close_lock:
            if self._closed:
                return
            self._closed = True
            controller = self._controller
            if self._owns_controller and controller is not None:
                closer = getattr(controller, "aclose", None)
                if callable(closer):
                    await closer()
