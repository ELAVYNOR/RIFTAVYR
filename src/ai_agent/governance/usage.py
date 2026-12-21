"""AI usage reporting. Budget authorization belongs to QITO."""
from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from typing import Any

from ai_agent.contracts.common import AIRequest, Budget, TaskType, Usage

__all__ = ["UsageRecord", "UsageService"]


@dataclass(frozen=True, slots=True)
class UsageRecord:
    request_id: str
    project: str
    run_id: str
    task_type: TaskType
    provider: str
    model: str
    usage: Usage
    budget_key: str


class UsageService:
    def __init__(self, default_budget: Budget | None = None, *, enforce: bool = False, block_unpriced: bool = False,
                 history: int = 50000) -> None:
        self._default = default_budget
        # Compatibility only: usage and limits are handled by QITO.
        del enforce, block_unpriced
        self._records: deque[UsageRecord] = deque(maxlen=max(1, history))
        self._totals: dict[str, Usage] = {}
        self._attempts: deque[tuple[str, str, str, TaskType, bool, bool]] = deque(maxlen=max(1, history))
        self._lock = threading.Lock()

    @staticmethod
    def budget_key(request: AIRequest, budget: Budget | None) -> str:
        if budget and budget.budget_id:
            return f"{request.project.project}:{budget.budget_id}"
        return f"{request.project.project}:{request.metadata.get('parent_request_id') or request.request_id}"

    def effective_budget(self, request: AIRequest) -> Budget | None:
        return request.budget or self._default

    def check(self, request: AIRequest) -> None:
        """Compatibility no-op: QITO alone authorizes usage."""

    def record(self, request: AIRequest, provider: str, model: str, usage: Usage, *, local: bool = False) -> None:  # noqa: ARG002
        budget = self.effective_budget(request)
        key = self.budget_key(request, budget)
        with self._lock:
            self._records.append(UsageRecord(request.request_id, request.project.project, request.project.run_id,
                                             request.task_type, provider, model, usage, key))
            self._totals[key] = self._totals.get(key, Usage()) + usage

    def record_attempt(self, request: AIRequest, *, ok: bool, retried: bool) -> None:
        with self._lock:
            self._attempts.append((request.request_id, request.project.project, request.project.run_id,
                                   request.task_type, ok, retried))

    def summary(self, *, project: str | None = None, run_id: str | None = None, request_id: str | None = None,
                task_type: TaskType | None = None) -> dict[str, Any]:
        with self._lock:
            rows = list(self._records)
            attempts = [a for a in self._attempts
                        if (not project or a[1] == project) and (not run_id or a[2] == run_id)
                        and (not request_id or a[0] == request_id) and (not task_type or a[3] == task_type)]
        total, by_model = Usage(), {}
        count = 0
        for r in rows:
            if (project and r.project != project) or (run_id and r.run_id != run_id) \
                    or (request_id and r.request_id != request_id) or (task_type and r.task_type != task_type):
                continue
            count += 1
            total = total + r.usage
            by_model[f"{r.provider}/{r.model}"] = by_model.get(f"{r.provider}/{r.model}", Usage()) + r.usage
        succeeded = sum(1 for a in attempts if a[4])
        return {"attempts": {"attempted": len(attempts), "successful": succeeded,
                             "failed": len(attempts) - succeeded, "retried": sum(1 for a in attempts if a[5])},
                "calls": count, "input_tokens": total.input_tokens, "output_tokens": total.output_tokens,
                "cost_usd": round(total.cost_usd, 8), "cost_complete": total.cost_known,
                "by_model": {k: {"input_tokens": v.input_tokens, "output_tokens": v.output_tokens, "cost_usd": round(v.cost_usd, 8), "cost_complete": v.cost_known}
                             for k, v in by_model.items()}}
