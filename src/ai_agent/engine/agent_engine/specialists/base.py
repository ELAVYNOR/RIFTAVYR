from __future__ import annotations

import time
from typing import Any, Callable

from ai_agent.engine import host as _engine_host
from ai_agent.engine.agent_engine.specialists.contracts import (
    ClassificationError,
    OutputSchemaError,
    SpecialistSpec,
    validate_output,
)

AgentCancelled = _engine_host.load("runtime.durability.agent_execution", "AgentCancelled")
AgentTimeoutError = _engine_host.load("runtime.durability.agent_execution", "AgentTimeoutError")


class ToolView:
    """The only handle a specialist gets to tools: capability allow-list, call budget, deadline, cancellation, scope."""

    def __init__(self, spec: SpecialistSpec, executors: dict[str, Callable[..., Any]], scope_engine: Any,
                 cancel: Any, deadline: float, on_beat: Callable[[], None] | None = None) -> None:
        self.spec, self.executors, self.scope_engine = spec, executors, scope_engine
        self.cancel, self.deadline = cancel, deadline  # cancel: threading.Event or CancelScope (both expose is_set)
        self.on_beat = on_beat
        self.calls: list[dict[str, Any]] = []

    def beat(self) -> None:
        if self.on_beat is not None:
            self.on_beat()

    def call(self, capability: str, **args: Any) -> Any:
        rec = {"capability": capability, "started": time.time(), "outcome": "denied"}
        self.calls.append(rec)
        self.beat()
        if self.cancel.is_set():
            rec["outcome"] = "cancelled"
            raise AgentCancelled("cancelled")
        if time.monotonic() > self.deadline:
            rec["outcome"] = "timeout"
            raise AgentTimeoutError("specialist time budget exhausted")
        if capability not in self.spec.allowed_tools:
            raise PermissionError(f"{self.spec.agent_id} may not use {capability}")
        if len(self.calls) > self.spec.max_tool_calls:
            rec["outcome"] = "budget_exceeded"
            raise PermissionError("tool-call budget exhausted")
        url = args.get("url") or args.get("target")
        if url:
            self.scope_engine.enforce_url(str(url), check_dns=True)  # scope applies to every specialist call
        executor = self.executors.get(capability)
        if executor is None:
            rec["outcome"] = "unavailable"
            raise LookupError(f"no executor registered for {capability}")
        try:
            result = executor(**args)
            if self.cancel.is_set():
                rec["outcome"] = "cancelled"
                raise AgentCancelled("cancelled")
            rec["outcome"] = "ok"
            self.beat()
            return result
        except Exception:
            rec["outcome"] = "error"
            raise
        finally:
            rec["finished"] = time.time()


class BaseSpecialist:
    spec: SpecialistSpec

    def accepts(self, category: str) -> bool:
        return category in self.spec.categories

    def build_input(self, task: dict[str, Any]) -> dict[str, Any]:
        """Least-privilege view: only fields and evidence scopes this specialist is entitled to."""
        if not self.accepts(task["category"]):
            raise ClassificationError(f"{self.spec.agent_id} cannot handle {task['category']}")
        view = {k: task.get(k) for k in ("task_id", "finding_id", "category", "endpoint", "parameter", "method",
                                         "identity_id", "severity")}
        ctx = task.get("context") or {}
        view["context"] = {scope: ctx[scope] for scope in self.spec.evidence_scopes if scope in ctx}
        mode = task.get("assessment_mode", "active")
        if mode not in {"active", "inactive"}:
            raise PermissionError("Specialist task has an invalid assessment mode")
        view["assessment_mode"] = mode
        if mode == "active":
            mode_instruction = (
                "Assessment mode is active: keep requests read-only; do not perform state-changing tests."
            )
        else:
            mode_instruction = (
                "Assessment mode is inactive: configured active tests may be considered, but any "
                "state-changing action must pass the existing human approval controls. Destructive "
                "actions, scope expansion and permission escalation remain prohibited."
            )
        view["instructions"] = f"{self.spec.instructions} {mode_instruction}"
        view["limits"] = {"max_seconds": self.spec.max_seconds, "max_tool_calls": self.spec.max_tool_calls,
                          "max_tokens": self.spec.max_tokens}
        return view

    def execute(self, task: dict[str, Any], runner: Callable[[dict[str, Any], ToolView, SpecialistSpec], dict[str, Any]],
                tools: ToolView) -> dict[str, Any]:
        out = runner(self.build_input(task), tools, self.spec)
        errs = validate_output(out, self.spec, task)
        if errs:
            raise OutputSchemaError("; ".join(errs))
        return out
