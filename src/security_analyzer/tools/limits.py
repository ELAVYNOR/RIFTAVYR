"""Per-scan, per-agent and per-tool execution budgets."""

from __future__ import annotations

import threading
from collections import Counter

from security_analyzer.core.stage_contracts import COMPLETION_DRIVEN_STAGE_IDS
from security_analyzer.tools.base import ToolBudgetExceeded


class ToolBudget:
    def __init__(
        self,
        *,
        max_calls_per_scan: int | None = None,
        max_calls_per_agent: int | None = None,
        max_calls_per_tool: int | None = None,
    ) -> None:
        for name, value in (
            ("max_calls_per_scan", max_calls_per_scan),
            ("max_calls_per_agent", max_calls_per_agent),
            ("max_calls_per_tool", max_calls_per_tool),
        ):
            if value is not None and (type(value) is not int or value < 1):
                raise ValueError(f"{name} must be a positive integer or None")
        self.max_calls_per_scan = max_calls_per_scan
        self.max_calls_per_agent = max_calls_per_agent
        self.max_calls_per_tool = max_calls_per_tool
        self._scan_calls: Counter[str] = Counter()
        self._agent_calls: Counter[tuple[str, str]] = Counter()
        self._tool_calls: Counter[tuple[str, str]] = Counter()
        self._lock = threading.Lock()

    def reserve(self, scan_id: str, agent_id: str, tool_name: str, *, stage_id: str | None = None) -> None:
        # Stages 01–21 account for their full eligible inventories. Cumulative
        # invocation quotas are not coverage controls and must not truncate them.
        # The gateway still enforces scope, authorization, egress, per-operation
        # timeouts, cancellation, concurrency and resource backpressure.
        if stage_id in COMPLETION_DRIVEN_STAGE_IDS:
            return
        with self._lock:
            if self.max_calls_per_scan is not None and self._scan_calls[scan_id] >= self.max_calls_per_scan:
                raise ToolBudgetExceeded("Per-scan tool call budget exhausted")
            if self.max_calls_per_agent is not None and self._agent_calls[(scan_id, agent_id)] >= self.max_calls_per_agent:
                raise ToolBudgetExceeded("Per-agent tool call budget exhausted")
            if self.max_calls_per_tool is not None and self._tool_calls[(scan_id, tool_name)] >= self.max_calls_per_tool:
                raise ToolBudgetExceeded("Per-tool call budget exhausted")
            self._scan_calls[scan_id] += 1
            self._agent_calls[(scan_id, agent_id)] += 1
            self._tool_calls[(scan_id, tool_name)] += 1

    def snapshot(self, scan_id: str) -> dict[str, int | None]:
        with self._lock:
            return {
                "scan_calls": self._scan_calls[scan_id],
                "max_calls_per_scan": self.max_calls_per_scan,
            }
