"""Security Analyzer -> QITO adapter registration (lazy imports; failures degrade to QITO defaults)."""
from __future__ import annotations

import threading
from typing import Any

_REGISTER_LOCK = threading.Lock()


def _limits(model: str) -> dict[str, Any] | None:
    from ai_agent.engine.agent_engine.llm import context_budget as cb
    return dict(cb.model_limits(model))


def _profile(model: str) -> dict[str, Any] | None:
    from security_analyzer.core.model_capabilities import known_profile
    p = known_profile(model)
    return None if p is None else {"context_window": p.context_window, "output_limit": p.output_limit}


async def _compact(*a: Any, **kw: Any) -> bool:
    from ai_agent.engine.agent_engine.llm.compaction import maybe_compact
    return await maybe_compact(*a, **kw)


def _overflow(exc: BaseException) -> bool:
    from ai_agent.engine.agent_engine.llm.compaction import is_context_overflow
    return bool(is_context_overflow(exc))


def _live() -> Any:
    from security_analyzer.ui.ai_live import BUS
    return BUS if BUS.active else None


def _price(model: str, input_tokens: int) -> float | None:
    from ai_agent.engine.agent_engine.report.pricing import estimate_usage_cost
    return estimate_usage_cost(model, input_tokens=input_tokens)


def register() -> None:
    """Idempotently register the adapter under Security Analyzer's identity only."""
    with _REGISTER_LOCK:
        from qito import ApplicationAdapter, get_adapter, register_adapter

        if get_adapter("security_analyzer") is not None:
            return
        register_adapter(ApplicationAdapter(
            name="security_analyzer", limits=_limits, profile=_profile, compactor=_compact,
            overflow_detector=_overflow, live_bus=_live, price=_price))
