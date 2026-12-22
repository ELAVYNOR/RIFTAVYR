"""Security Analyzer adapter over the central delegation scheduler (supplies the security category->worker map)."""
from __future__ import annotations

from typing import Any, Callable

from ai_agent.orchestration.delegation import DelegationError
from ai_agent.orchestration.delegation import DelegationScheduler as _CentralScheduler
from security_analyzer.exploitation.contracts import CATEGORY_WORKER

__all__ = ["DelegationError", "DelegationScheduler"]


class DelegationScheduler(_CentralScheduler):
    def __init__(self, *, budget: int = 100, scan_id: str = "",
                 on_change: Callable[[dict[str, Any]], None] | None = None) -> None:
        super().__init__(budget=budget, scan_id=scan_id, on_change=on_change, category_worker=CATEGORY_WORKER)
