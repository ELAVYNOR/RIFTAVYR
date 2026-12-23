"""Security Analyzer-owned QITO facade. Single public-controller access point."""
from __future__ import annotations

import dataclasses
import threading
from typing import Any

from qito import (  # noqa: F401
    QITO,
    REF_PREFIX,
    ContextBudget,
    ProviderAdapter,
    QitoGatewayError,
    QitoRequest,
    QitoResult,
    TaskType,
    estimate_tokens,
    is_overflow,
    normalize_provider,
    redact_secrets,
    shared_controller,
    verify_receipt,
)

APP = "security_analyzer"
_client: QITO | None = None
_lock = threading.Lock()


def client() -> QITO:
    global _client
    with _lock:
        if _client is None:
            from security_analyzer.qito_integration import register

            register()
            _client = shared_controller()
        return _client


def engine():
    return client().engine_for(APP)


def optimize(req: QitoRequest) -> QitoResult:
    """Run the full controller pipeline under Security Analyzer's app identity."""
    return client().optimize(dataclasses.replace(req, application=APP))


def optimize_messages(messages: list[dict[str, Any]], **kw: Any) -> list[dict[str, Any]]:
    return client().optimize_messages(messages, application=APP, **kw)


def optimize_prompt(prompt: str, **kw: Any) -> tuple[str, dict[str, Any]]:
    return client().optimize_prompt(prompt, application=APP, **kw)


def verify_app_receipt(token: str, messages: list[Any] | None = None) -> bool:
    return verify_receipt(token, application=APP, messages=messages) is not None


def retrieve_evidence(ref: str, *, workspace: Any) -> str | None:
    return engine().retrieve_evidence(ref, workspace=workspace)


def telemetry() -> Any:
    return engine().telemetry
