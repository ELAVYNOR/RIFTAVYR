# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Per-agent action checks and human approvals, independent of any interface.

The check guards against an agent that is careless, not one that is working
against it: the command text, the files it names and the test-object registry
all come from the agent. It is one layer next to scope enforcement and the
sandbox, not a boundary that contains a hostile agent.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, fields
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast

from agents.model_settings import ModelSettings
from agents.models.interface import ModelTracing
from agents.tool import FunctionTool, invoke_function_tool
from openai.types.responses import ResponseOutputMessage

from ai_agent.engine import host as _engine_host

load_settings = _engine_host.load("agent_engine.config", "load_settings")
from ai_agent.engine.agent_engine.config.models import RiftavyrAgentProvider, configure_sdk_model_defaults  # noqa: E402

command_files = _engine_host.load("agent_engine.core.action_approval_files", "command_files")
action_requires_approval = _engine_host.load("agent_engine.core.command_policy", "action_requires_approval")
policy_gate = _engine_host.load("agent_engine.core.command_policy", "policy_gate")
from ai_agent.engine.agent_engine.core.inputs import make_model_settings  # noqa: E402

matching_test_objects = _engine_host.load("agent_engine.tools.test_objects.tools", "matching_test_objects")
ActionPolicy = _engine_host.load("governance.action_policy", "ActionPolicy")

if TYPE_CHECKING:
    from collections.abc import Awaitable

    from ai_agent.engine.agent_engine.config.settings import ActionApprovalSettings

logger = logging.getLogger("ai_agent.engine.agent_engine.core.action_approvals")
ApprovalEventSink = Callable[[dict[str, Any]], None]
ACTION_APPROVAL_TOOLS = frozenset({
    "exec_command", "write_stdin", "repeat_request", "call_mcp",
    "apply_patch", "submit_poc_sequence", "scanner_run_tool",
})
_POLICY = ActionPolicy.from_file()


CATEGORIES = frozenset({"deletes_data", "changes_target", "disrupts_service", "safe"})

from ai_agent.prompts.texts import ACTION_APPROVAL_SYSTEM as LLM_SYSTEM_PROMPT  # noqa: E402


def build_execution_facts(
    scope_context: dict[str, Any], local_sources: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "shell_and_file_edits": "separate_sandbox",
        "target_checkout_paths": [
            target["workspace_path"]
            for target in scope_context.get("authorized_targets", [])
            if target.get("type") in {"repository", "local_code"} and target.get("workspace_path")
        ],
        "mounted_workspace_paths": [
            f"/workspace/{source['workspace_subdir']}"
            for source in local_sources
            if source.get("source_path") and source.get("workspace_subdir")
        ],
    }


from ai_agent.prompts.texts import ACTION_APPROVAL_PREFILTER as PREFILTER_INSTRUCTIONS  # noqa: E402


class LlmJudge:
    """SDK-native approval judge using the same provider routing as deduplication."""

    def __init__(
        self, settings: ActionApprovalSettings, *, default_model: str | None = None
    ) -> None:
        self.settings = settings
        self.default_model = default_model

    async def evaluate(self, state: dict[str, Any]) -> tuple[bool, str, str | None]:
        settings = load_settings()
        approval_model = (self.settings.model or "").strip()
        model_name = approval_model or (self.default_model or settings.llm.model or "").strip()
        if not model_name:
            raise ValueError("Action approvals require an LLM model")
        configure_sdk_model_defaults(settings)
        api_key = (self.settings.api_key or "").strip()
        api_base = (self.settings.api_base or "").strip()
        dedicated = bool(approval_model or api_key or api_base)
        provider = (
            RiftavyrAgentProvider(api_key=api_key or None, base_url=api_base or None)
            if api_key or api_base
            else RiftavyrAgentProvider()
        )

        async def ask(prompt_text: str, payload: dict[str, Any], effort: Any) -> str:
            model_settings = make_model_settings(
                effort,
                model_name=model_name,
                force_required_tool_choice=False,
                request_timeout=settings.llm.timeout,
                extra_headers={} if dedicated else settings.llm.extra_headers,
                extra_body={} if dedicated else settings.llm.extra_body,
                has_tools=False,
            )
            if effort == "none" and model_name.startswith("openrouter/"):
                # OpenRouter models that reason by default ignore an omitted setting;
                # only its own body field turns reasoning off.
                model_settings = model_settings.resolve(
                    ModelSettings(
                        extra_body={
                            **cast("dict[str, Any]", model_settings.extra_body or {}),
                            "reasoning": {"enabled": False},
                        }
                    )
                )
            response = await provider.get_model(model_name).get_response(
                system_instructions=prompt_text,
                input=json.dumps(payload, ensure_ascii=False),
                model_settings=model_settings,
                tools=[],
                output_schema=None,
                handoffs=[],
                tracing=ModelTracing.DISABLED,
                previous_response_id=None,
                conversation_id=None,
                prompt=None,
            )
            return "".join(
                chunk.text
                for item in response.output
                if isinstance(item, ResponseOutputMessage)
                for chunk in item.content
                if chunk.type == "output_text"
            )

        first_pass = {k: v for k, v in state.items() if k != "registered_test_objects"}
        try:
            word = (
                (await ask(PREFILTER_INSTRUCTIONS, first_pass, "none")).strip().strip('".`').lower()
            )
        except Exception:  # noqa: BLE001 - a failed first pass falls through to the full check
            word = "check"
        if word == "safe":
            return False, "safe", "First pass found no risk."
        content = await ask(LLM_SYSTEM_PROMPT, state, "medium")
        raw_result: object = json.loads(content)
        if not isinstance(raw_result, dict):
            raise TypeError("Invalid approval JSON object")
        result = cast("dict[str, Any]", raw_result)
        if set(result) != {"risky", "category", "reason"}:
            raise ValueError("Invalid approval JSON object")
        risky, category, reason = result["risky"], result["category"], result["reason"]
        if not isinstance(risky, bool):
            raise TypeError("Invalid risky decision")
        if not isinstance(category, str) or category not in CATEGORIES:
            raise ValueError("Invalid risk category")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("Invalid approval reason")
        return risky, category, reason.strip()


@dataclass
class _Approval:
    event: dict[str, Any]
    future: asyncio.Future[str]


def _context(ctx: Any) -> dict[str, Any]:
    inner = getattr(ctx, "context", ctx)
    return cast("dict[str, Any]", inner) if isinstance(inner, dict) else {}


# Characters that reorder or hide text on screen, so what a person reads is what runs.
_INVISIBLE_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def _summary(tool: str, args: dict[str, Any]) -> str:
    return _INVISIBLE_RE.sub(lambda m: f"\\u{ord(m[0]):04x}", _action_text(tool, args))


def _action_text(tool: str, args: dict[str, Any]) -> str:
    if tool == "apply_patch":
        return str(args.get("input", ""))
    if tool == "exec_command":
        return str(args.get("cmd", ""))
    if tool == "write_stdin":
        return str(args.get("chars", ""))
    # A person approves what the summary says, so it carries the call's own input.
    if tool == "call_mcp":
        arguments = json.dumps(args.get("arguments") or {}, ensure_ascii=False, default=str)
        return f"{args.get('connection', '')}.{args.get('tool', '')} {arguments}"
    request = f"{args.get('method', '')} {args.get('url', '')}"
    if forwarded := args.get("captured_credentials_sent_to_another_host"):
        request += (
            f"\nSends the {', '.join(forwarded['headers'])} captured from "
            f"{forwarded['captured_from']} to {forwarded['sent_to']}"
        )
    if not args.get("body"):
        return request
    cut = "\n[body cut here: the rest is sent but not shown]" if args.get("body_truncated") else ""
    return f"{request}\n\n{args['body']}{cut}"


class ActionApprovalGuard:
    """One scan's judge and pending approvals. Sink callbacks run synchronously."""

    def __init__(
        self,
        settings: ActionApprovalSettings,
        *,
        event_sink: ApprovalEventSink | None = None,
        default_model: str | None = None,
    ) -> None:
        self.settings = settings
        self.judge = LlmJudge(settings, default_model=default_model)
        self.event_sink = event_sink
        self._pending: dict[str, _Approval] = {}
        self._checks: dict[asyncio.Task[str | None], str] = {}
        self._stopped_agents: set[str] = set()
        self._closed = False

    def _emit(self, event: dict[str, Any], event_type: str, **fields: Any) -> None:
        if self.event_sink is not None:
            try:
                self.event_sink(copy.deepcopy({**event, "type": event_type, **fields}))
            except Exception:
                logger.exception("Action approval event sink failed")

    def pending(self) -> list[dict[str, Any]]:
        """Return snapshots of unresolved approval requests."""
        return [copy.deepcopy(item.event) for item in list(self._pending.values())]

    def resolve(self, approval_id: str, approved: bool, decided_by: str | None = None) -> bool:
        """Settle an exact pending ID once; unknown or expired IDs return False."""
        item = self._pending.get(approval_id)
        if item is None:
            return False
        # A refusal counts for as long as the request is pending, and an action that was not
        # shown whole is never approved. Only an approval can arrive too late.
        if not approved:
            return self._settle(approval_id, "denied", decided_by)
        if item.event.get("truncated"):
            return False
        if datetime.now(UTC) >= datetime.fromisoformat(item.event["expires_at"]):
            self._settle(approval_id, "timed_out", None)
            return False
        return self._settle(approval_id, "approved", decided_by)

    def _settle(self, approval_id: str, decision: str, decided_by: str | None) -> bool:
        item = self._pending.pop(approval_id, None)
        if item is None or item.future.done():
            return False
        item.future.set_result(decision)
        self._emit(item.event, "resolved", decision=decision, decided_by=decided_by)
        allowed = self._allowed(decision, item.event)
        self._emit(
            item.event,
            "checked",
            decision="allowed" if allowed else "blocked",
            decided_by=decided_by,
        )
        return True

    def _allowed(self, decision: str, event: dict[str, Any]) -> bool:
        """A timeout runs an action only when the scan says so and all of it was checked."""
        return decision == "approved" or (
            decision == "timed_out"
            and self.settings.on_timeout == "allow"
            and not event.get("truncated")
        )

    def resume_agent(self, agent_id: str) -> None:
        self._stopped_agents.discard(agent_id)

    def block_pending(self, agent_id: str | None = None) -> None:
        """Stop one agent's checks, or permanently close this scan's guard."""
        if agent_id is None:
            self._closed = True
        else:
            self._stopped_agents.add(agent_id)
        for approval_id, item in list(self._pending.items()):
            if agent_id is None or item.event["agent_id"] == agent_id:
                self._settle(approval_id, "blocked", None)
        for task, acting_agent in list(self._checks.items()):
            if agent_id is None or acting_agent == agent_id:
                task.cancel()

    async def check(self, ctx: Any, tool_name: str, args: dict[str, Any]) -> str | None:
        """Return None to execute, or a short tool result explaining why not."""
        if tool_name not in ACTION_APPROVAL_TOOLS:
            return None
        context = _context(ctx)
        mode = context.get("assessment_mode", "active")
        if mode not in {"active", "inactive"}:
            return self._blocked("assessment.mode is invalid; refusing the action")
        must_approve = action_requires_approval(tool_name, args, _POLICY)
        blocked = policy_gate(
            tool_name, args, _POLICY, allow_state_changing=(mode == "inactive")
        )
        if blocked is not None:
            return blocked
        if must_approve and not self.settings.enabled:
            return self._blocked(
                "permissions.yaml or action risk requires human approval; "
                "enable RIFTAVYR_AGENT_ACTION_APPROVALS"
            )
        if not self.settings.enabled:
            return None
        agent_id = str(context.get("agent_id", ""))
        if self._closed or agent_id in self._stopped_agents:
            return self._blocked("the agent or scan stopped")
        task = asyncio.create_task(
            self._check(context, tool_name, copy.deepcopy(args), force_approval=must_approve)
        )
        self._checks[task] = agent_id
        try:
            return await task
        except asyncio.CancelledError:
            if self._closed or agent_id in self._stopped_agents:
                return self._blocked("the agent or scan stopped")
            raise
        finally:
            self._checks.pop(task, None)

    async def _evaluate(self, state: dict[str, Any]) -> tuple[bool, str, str | None]:
        delay = 1.0
        while True:
            try:
                return await self.judge.evaluate(state)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Action approval judge failed (%s); retrying in %.1fs",
                    type(exc).__name__,
                    delay,
                )
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30)

    async def _check(
        self, context: dict[str, Any], tool: str, args: dict[str, Any], *,
        force_approval: bool = False,
    ) -> str | None:
        agent_id = str(context.get("agent_id", ""))
        coordinator = context.get("coordinator")
        metadata = getattr(coordinator, "metadata", {}).get(agent_id, {})
        state = {
            "tool": tool,
            "arguments": args,
            "agent_task": metadata.get("task") or context.get("task", ""),
            "authorized_targets": context.get("scan_targets", []),
        }
        if facts := context.get("approval_execution_facts"):
            state["execution_facts"] = facts
        if tool == "exec_command":
            files = await command_files(context.get("sandbox_session"), args)
            if files:
                state["files"] = files
        if owned := matching_test_objects(json.dumps([args, state.get("files")], default=str)):
            state["registered_test_objects"] = owned
        # An action too long to hand over whole was not checked, so it is never cleared.
        cut = bool(args.get("body_truncated"))
        risky, category, explanation = (
            (True, "changes_target", "The request body is too long to check in full.")
            if cut
            else (True, "changes_target", "permissions.yaml requires human approval.")
            if force_approval
            else await self._evaluate(state)
        )
        event = {
            "type": "checked",
            "approval_id": None,
            "agent_id": agent_id,
            "agent_name": getattr(coordinator, "names", {}).get(agent_id, agent_id),
            "tool": tool,
            "summary": _summary(tool, args),
            "arguments": args,
            "truncated": cut,
            "risky": risky,
            "category": category,
            "reason": explanation,
            "mode": self.settings.mode,
            "expires_at": None,
            "decision": "allowed",
            "decided_by": None,
            "created_at": datetime.now(UTC).isoformat(),
        }
        if not risky:
            self._emit(event, "checked")
            return None
        reason = explanation or category.replace("_", " ")
        if self.settings.mode == "auto":
            event["approval_id"] = str(uuid.uuid4())
            self._emit(event, "checked", decision="blocked", decided_by="riftavyr_agent")
            self._emit(event, "blocked", decision="blocked", decided_by="riftavyr_agent")
            return self._blocked(reason)
        return await self._ask(event, reason)

    async def _ask(self, event: dict[str, Any], reason: str) -> str | None:
        approval_id = str(uuid.uuid4())
        event.update(
            type="requested",
            approval_id=approval_id,
            decision="pending",
            expires_at=(
                datetime.now(UTC) + timedelta(seconds=self.settings.timeout_seconds)
            ).isoformat(),
        )
        future: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        self._pending[approval_id] = _Approval(event, future)
        self._emit(event, "requested")
        try:
            try:
                async with asyncio.timeout(self.settings.timeout_seconds):
                    decision = await asyncio.shield(future)
            except TimeoutError:
                self._settle(approval_id, "timed_out", None)
                decision = future.result()
            if self._allowed(decision, event):
                return None
            if decision == "denied":
                return self._blocked(f"denied by a person; {reason}")
            if decision == "timed_out":
                minutes = self.settings.timeout_seconds / 60
                return self._blocked(f"no answer within {minutes:g} minutes; {reason}")
            return self._blocked("the agent or scan stopped")
        finally:
            self._settle(approval_id, "blocked", None)

    @staticmethod
    def _blocked(reason: str) -> str:
        return (
            f"Blocked by action approvals ({reason}): this action did not run. "
            "Do not retry it; choose an action allowed by the assessment mode and approval policy."
        )


async def check_action(ctx: Any, tool_name: str, args: dict[str, Any]) -> str | None:
    """Tool-side entry point; contexts without a scan guard remain unchanged."""
    guard: ActionApprovalGuard | None = getattr(
        _context(ctx).get("coordinator"), "action_approvals", None
    )
    if guard is None:
        return None
    return await guard.check(ctx, tool_name, args)


def separate_tool_timeout(tool: FunctionTool) -> Callable[[Any, str], Awaitable[Any]]:
    """Keep the SDK execution deadline inside, rather than around, approval waits."""
    original = FunctionTool(
        **{field.name: getattr(tool, field.name) for field in fields(FunctionTool) if field.init}
    )
    tool.timeout_seconds = None

    async def invoke(ctx: Any, raw_input: str) -> Any:
        if original.timeout_seconds is None:
            return await original.on_invoke_tool(ctx, raw_input)
        return await invoke_function_tool(function_tool=original, context=ctx, arguments=raw_input)

    return invoke


def guard_function_tool(tool: FunctionTool) -> FunctionTool:
    """Check dispatch arguments before starting the SDK's tool execution clock."""
    invoke_tool = separate_tool_timeout(tool)

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            decoded = json.loads(raw_input)
            args = cast("dict[str, Any]", decoded) if isinstance(decoded, dict) else None
            if tool.name == "call_mcp" and args is not None:
                nested = args.get("arguments")
                if isinstance(nested, str):
                    args["arguments"] = json.loads(nested.strip() or "{}")
                elif nested is None:
                    args["arguments"] = {}
        except (ValueError, TypeError):
            args = None
        if args is not None:
            blocked = await check_action(ctx, tool.name, args)
            if blocked is not None:
                return blocked
        return await invoke_tool(ctx, raw_input)

    tool.on_invoke_tool = invoke
    return tool
