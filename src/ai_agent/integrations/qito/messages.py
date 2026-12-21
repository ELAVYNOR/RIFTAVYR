"""Central QITO lifecycle for engine-level message and prompt optimization.

Every engine call site reaches QITO through this module only: one application identity
(the bound project), one pre-optimized guard, and one invocation ledger so "exactly once"
can be proven at runtime.
"""
from __future__ import annotations

import threading
from collections import Counter
from typing import Any

from ai_agent.engine import host

__all__ = ["optimize_messages", "optimize_prompt", "invocation_counts", "reset_invocations"]

_lock = threading.Lock()
_calls: Counter[tuple[str, str]] = Counter()


def _controller() -> Any:
    controller = host.qito_controller()
    if controller is not None:
        return controller
    from ai_agent.integrations.qito.client import QitoContextClient

    return QitoContextClient()._qito()


def _record(application: str, stage: str) -> None:
    with _lock:
        _calls[(application, stage)] += 1


def invocation_counts() -> dict[tuple[str, str], int]:
    with _lock:
        return dict(_calls)


def reset_invocations() -> None:
    with _lock:
        _calls.clear()


def optimize_messages(messages: list[dict[str, Any]], **kw: Any) -> list[dict[str, Any]]:
    application = host.project_name()
    _record(application, str(kw.get("stage", "")))
    return _controller().optimize_messages(messages, application=application or None, **kw)


def optimize_prompt(prompt: str, **kw: Any) -> tuple[str, dict[str, Any]]:
    application = host.project_name()
    _record(application, str(kw.get("stage", "")))
    return _controller().optimize_prompt(prompt, application=application or None, **kw)
