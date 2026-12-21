# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""SDK run hooks used by RIFTAVYR Agent orchestration."""

from __future__ import annotations

from ai_agent.engine import host as _engine_host

import logging
import math
import os
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agents.lifecycle import RunHooks

from ai_agent.engine.agent_engine.core.agents import BudgetPolicy, coordinator_from_context
get_global_report_state = _engine_host.load("agent_engine.report.state", "get_global_report_state")
record_tool_call = _engine_host.load("agent_engine.report.state", "record_tool_call")

if TYPE_CHECKING:
    from agents import RunContextWrapper
    from agents.agent import Agent
    from agents.items import ModelResponse, TResponseInputItem
    from agents.tool import Tool


logger = logging.getLogger("ai_agent.engine.agent_engine.core.hooks")


LLM_TURN_KEY = "llm_turn"
# ``run_riftavyr_agent_scan(subagent_turn_limits=...)``, and the limit it gives one sub-agent.
SUBAGENT_TURN_LIMITS_KEY = "subagent_turn_limits"
TURN_LIMIT_KEY = "turn_limit"
# A sub-agent's finish tool when it is not agent_finish, set on the context it is spawned with.
FINISH_TOOL_KEY = "finish_tool"
_TURN_LIMIT_WARN_BEFORE = 10
_TURN_LIMIT_REPEAT = 5

# ``BudgetPolicy`` decides what happens when the accumulated LLM cost reaches
# ``max_budget_usd``.
#
# ``stop``: the agents are warned as the limit approaches, sub-agents are cut at
# a reserve so the root can write its report, and the scan ends at the limit.
#
# ``pause``: the agents are never told a limit exists. Every agent parks right
# before its next LLM call once the limit is reached (or an operator pauses the
# scan), keeping its session, context and sandbox alive, and continues with that
# same call when the operator raises the limit or resumes.
__all__ = [
    "FINISH_TOOL_KEY",
    "LLM_TURN_KEY",
    "SUBAGENT_TURN_LIMITS_KEY",
    "TURN_LIMIT_KEY",
    "BudgetExceededError",
    "BudgetPausedError",
    "BudgetPolicy",
    "ReportUsageHooks",
    "SubagentBudgetReservedError",
    "recomputed_budget_flags",
]

_STAGE_LABELS: tuple[str, ...] = ("NOTICE", "URGENT", "CRITICAL")
_TURN_WARN_BANDS: tuple[float, ...] = (0.70, 0.85, 0.95)
_ROOT_BUDGET_WARN_BANDS: tuple[float, ...] = (0.70, 0.85, 0.95)
_SUBAGENT_BUDGET_WARN_BANDS: tuple[float, ...] = (0.75, 0.80, 0.85)
_SUBAGENT_BUDGET_RESERVE = 0.90


class BudgetExceededError(RuntimeError):
    """Raised when the accumulated LLM cost reaches the configured budget."""


class SubagentBudgetReservedError(RuntimeError):
    """Raised to stop a single sub-agent once the reserve threshold is crossed."""


class BudgetPausedError(RuntimeError):
    """Raised to park one agent until the scan budget is raised or the pause lifted.

    ``resume_epoch`` is the coordinator's ``resume_epoch`` at the moment the agent
    decided to park; the agent waits for a resume newer than that.
    """

    def __init__(
        self, message: str, *, resume_epoch: int = 0, operator_pause: bool = False
    ) -> None:
        super().__init__(message)
        self.resume_epoch = resume_epoch
        self.operator_pause = operator_pause


def _validate_budget(max_budget_usd: float | None) -> None:
    if max_budget_usd is not None and (not math.isfinite(max_budget_usd) or max_budget_usd <= 0):
        raise ValueError("max_budget_usd must be a finite number greater than 0")


def recomputed_budget_flags(
    cost: float,
    max_budget_usd: float | None,
    *,
    interactive: bool,
    budget_policy: BudgetPolicy = "stop",
) -> tuple[bool, bool]:
    """Return the (budget_stopped, reserve_stopped) flags a resumed scan should carry."""
    if max_budget_usd is None:
        return False, False
    if interactive or budget_policy == "pause":
        return False, False
    budget_stopped = cost >= max_budget_usd
    reserve_stopped = cost >= max_budget_usd * _SUBAGENT_BUDGET_RESERVE
    return budget_stopped, reserve_stopped


def _crossed_stage(fraction: float, bands: tuple[float, ...]) -> int | None:
    crossed: int | None = None
    for index, band in enumerate(bands):
        if fraction >= band:
            crossed = index
    return crossed


_ROOT_DIRECTIVES: tuple[str, ...] = (
    (
        "As the root agent, begin planning your wind-down of the whole scan: avoid "
        "starting large new lines of investigation, and keep your required objectives on "
        "track so you can call {finish_tool} comfortably before the limit."
    ),
    (
        "As the root agent, prioritize wrapping up the whole scan now: stop opening new "
        "lines of investigation, close out only what is essential, and move toward calling "
        "{finish_tool} to compile and deliver the final report."
    ),
    (
        "As the root agent, STOP all other work on the whole scan and finish immediately: "
        "secure your findings and call {finish_tool} now — anything left unfinished when the "
        "limit is hit is discarded."
    ),
)
_SUBAGENT_DIRECTIVES: tuple[str, ...] = (
    (
        "As a sub-agent, begin planning your wind-down: avoid starting large new subtasks, "
        "and if you are close to a confirmed, validated vulnerability, drive it to a result "
        "you can report."
    ),
    (
        "As a sub-agent, prioritize wrapping up your task now: report any confirmed, "
        "validated vulnerability, finish work that is nearly done rather than starting "
        "anything new, and prepare to call {finish_tool}."
    ),
    (
        "As a sub-agent, STOP all other work and finish immediately: report any confirmed "
        "vulnerability right now and call {finish_tool} to hand your results back to your "
        "parent before you are cut off."
    ),
)


def subagent_finish_tool(context: dict[str, Any]) -> str:
    return str(context.get(FINISH_TOOL_KEY) or "agent_finish")


def finish_tool_name(context: dict[str, Any]) -> str:
    """The tool that ends this agent's run."""
    if context.get("parent_id") is not None:
        return subagent_finish_tool(context)
    coordinator = coordinator_from_context(context)
    return coordinator.root_finish_tool if coordinator is not None else "finish_scan"


def _wrapup_directive(context: RunContextWrapper[dict[str, Any]], stage: int) -> str:
    is_root = context.context.get("parent_id") is None
    directives = _ROOT_DIRECTIVES if is_root else _SUBAGENT_DIRECTIVES
    return directives[stage].format(finish_tool=finish_tool_name(context.context))


def _urgency(stage: int) -> str:
    return _STAGE_LABELS[stage]


class ReportUsageHooks(RunHooks[dict[str, Any]]):
    """Persist SDK-native usage and enforce turn limits; cost limits are not supported."""

    def __init__(
        self,
        *,
        model: str,
        max_budget_usd: float | None = None,
        max_turns: int | None = None,
        interactive: bool = False,
        budget_policy: BudgetPolicy = "stop",
        record_tool_timings: bool = False,
    ) -> None:
        if max_budget_usd is not None or budget_policy != "stop":
            raise ValueError("usage ceilings are not supported: QITO measures usage and never enforces a limit")
        if max_turns is not None and max_turns <= 0:
            raise ValueError("max_turns must be a positive integer")
        self._model = model
        self._max_budget_usd = max_budget_usd
        self._budget_increment = max_budget_usd
        self._max_turns = max_turns
        self._interactive = interactive
        self._budget_policy: BudgetPolicy = budget_policy
        self._record_tool_timings = record_tool_timings
        self._tool_starts: dict[str, tuple[datetime, float]] = {}

    @property
    def max_budget_usd(self) -> float | None:
        return self._max_budget_usd

    @property
    def budget_policy(self) -> BudgetPolicy:
        return self._budget_policy

    def set_max_budget_usd(self, max_budget_usd: float | None) -> None:
        if max_budget_usd is not None:
            raise ValueError("usage ceilings are not supported")
        self._max_budget_usd = None

    def extend_budget(self) -> None:
        return

    async def on_llm_start(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        system_prompt: str | None,  # noqa: ARG002
        input_items: list[TResponseInputItem],
    ) -> None:
        self._pause_if_operator_paused(context)
        report_state = get_global_report_state()
        context.context[LLM_TURN_KEY] = int(context.context.get(LLM_TURN_KEY, 0)) + 1
        try:
            self._maybe_warn_turns(context, input_items)
            self._maybe_warn_soft_turn_limit(context, input_items)
        except Exception:
            logger.exception("budget/turn warning injection failed")

    def _pause_if_operator_paused(self, context: RunContextWrapper[dict[str, Any]]) -> None:
        coordinator = coordinator_from_context(context.context)
        if coordinator is not None and coordinator.operator_paused:
            raise BudgetPausedError(
                "scan paused; waiting for the operator to resume",
                resume_epoch=coordinator.resume_epoch,
                operator_pause=True,
            )

    def _maybe_warn_turns(
        self,
        context: RunContextWrapper[dict[str, Any]],
        input_items: list[TResponseInputItem],
    ) -> None:
        if not self._max_turns:
            return
        usage = getattr(context, "usage", None)
        requests = getattr(usage, "requests", None)
        if not isinstance(requests, int):
            return
        turns_used = requests + 1
        stage = _crossed_stage(turns_used / self._max_turns, _TURN_WARN_BANDS)
        if stage is None:
            return
        remaining = max(self._max_turns - turns_used, 0)
        pct = round(100 * turns_used / self._max_turns)
        content = (
            f"[{_urgency(stage)}] Turn budget: {turns_used}/{self._max_turns} used ({pct}%). "
            f"About {remaining} turn(s) remain before this agent is force-stopped and any "
            f"in-progress work is discarded. {_wrapup_directive(context, stage)}"
        )
        input_items.append({"role": "user", "content": content})

    def _maybe_warn_soft_turn_limit(
        self,
        context: RunContextWrapper[dict[str, Any]],
        input_items: list[TResponseInputItem],
    ) -> None:
        """A soft limit, never a stop: warn 10 turns before it, then every few turns past it."""
        limit = context.context.get(TURN_LIMIT_KEY)
        requests = getattr(getattr(context, "usage", None), "requests", None)
        if not isinstance(limit, int) or not isinstance(requests, int):
            return
        turns_used = requests + 1
        finish_tool = subagent_finish_tool(context.context)
        if turns_used == limit - _TURN_LIMIT_WARN_BEFORE:
            content = (
                f"[NOTICE] You have used {turns_used} of your {limit}-turn limit. Start "
                "wrapping up: take only the steps you still need to answer your task, then "
                f"call {finish_tool}. You may go past the limit only while you are still "
                "making real progress."
            )
        elif turns_used >= limit and (turns_used - limit) % _TURN_LIMIT_REPEAT == 0:
            content = (
                f"[NOTICE] You have used {turns_used} turns, past your {limit}-turn limit. "
                f"Call {finish_tool} now with what you have, listing anything unresolved in "
                "open_items, unless your next steps are clearly making progress on your task."
            )
        else:
            return
        logger.info(
            "Turn-limit notice for agent %s: turn %d, limit %d",
            context.context.get("agent_id"),
            turns_used,
            limit,
        )
        input_items.append({"role": "user", "content": content})

    async def on_tool_start(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        tool: Tool,  # noqa: ARG002
    ) -> None:
        call_id = getattr(context, "tool_call_id", None)
        if self._record_tool_timings and isinstance(call_id, str):
            self._tool_starts[call_id] = (datetime.now(UTC), time.monotonic())

    async def on_tool_end(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        tool: Tool,
        result: object,  # noqa: ARG002
    ) -> None:
        call_id = getattr(context, "tool_call_id", None)
        start = self._tool_starts.pop(call_id, None) if isinstance(call_id, str) else None
        if start is None:
            return
        started_at, started = start
        ctx = context.context if isinstance(context.context, dict) else {}
        agent_id = ctx.get("agent_id")
        record_tool_call(
            started_at=started_at,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            tool=tool.name,
            duration_ms=round((time.monotonic() - started) * 1000),
        )

    async def on_llm_end(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],
        response: ModelResponse,
    ) -> None:
        report_state = get_global_report_state()
        if report_state is None:
            return

        ctx = context.context if isinstance(context.context, dict) else {}
        agent_name = getattr(agent, "name", None)
        if not isinstance(agent_name, str):
            agent_name = None
        agent_id = ctx.get("agent_id")
        if not isinstance(agent_id, str) or not agent_id:
            agent_id = agent_name or "unknown"

        try:
            report_state.record_sdk_usage(
                agent_id=agent_id,
                agent_name=agent_name,
                model=self._model,
                usage=response.usage,
            )
        except Exception:
            logger.exception("failed to record SDK usage for agent %s", agent_id)
