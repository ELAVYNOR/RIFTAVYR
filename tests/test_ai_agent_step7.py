"""AI Agent step 7: engine approvals, agent factory and hooks.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_56_engine_approvals_agent_factory_hooks.py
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


# ==========================================================================
# Source section 1/1: test_engine_approvals_agent_factory_hooks.py
# ==========================================================================
# ============================================================================
# merged from helpers.py
# ============================================================================
import types  # noqa: E402
from typing import Any  # noqa: E402

import security_analyzer.agent_engine.tools.notes.tools as notes_tools  # noqa: E402
import security_analyzer.agent_engine.tools.todo.tools as todo_tools  # noqa: E402
from agents import ModelSettings  # noqa: E402
from agents.mcp import MCPServer  # noqa: E402
from mcp.types import CallToolResult, TextContent  # noqa: E402
from mcp.types import Tool as MCPTool  # noqa: E402
from security_analyzer.agent_engine.config.settings import ActionApprovalSettings, RuntimeSettings  # noqa: E402
from security_analyzer.agent_engine.tools.mcp import client as mcp_client  # noqa: E402

from security_analyzer.agent_engine.core import runner  # noqa: E402
from security_analyzer.agent_engine.runtime import session_manager  # noqa: E402


# ============================================================================
# Merged from legacy tests/test_56_engine_approvals_agent_factory_hooks.py
# ============================================================================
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

    async def list_tools(self, run_context: Any = None, agent: Any = None) -> list[MCPTool]:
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


def _mcp_tool(name: str, *, description: str | None = None) -> MCPTool:
    return MCPTool(
        name=name,
        description=description if description is not None else f"remote tool {name}",
        inputSchema={"type": "object", "properties": {"path": {"type": "string"}}},
    )


def _patch_engine_scaffold(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    scope_context: dict[str, Any],
) -> dict[str, Any]:
    """Stub runner dependencies and stop at ``run_agent_loop``."""
    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: tmp_path)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: tmp_path)
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: lambda: None)
    monkeypatch.setattr(runner, "set_scan_id", lambda _scan_id: None)

    settings = types.SimpleNamespace(
        action_approvals=ActionApprovalSettings(),
        llm=types.SimpleNamespace(
            model="openai/gpt-4o",
            reasoning_effort="high",
            force_required_tool_choice=False,
            parallel_tool_calls=False,
            timeout=300,
            prompt_cache=True,
            extra_headers=None,
            extra_body=None,
        ),
        runtime=RuntimeSettings().model_copy(update={"max_context_images": 3}),
        telemetry=types.SimpleNamespace(run_record_timings=False),
    )
    monkeypatch.setattr(runner, "load_settings", lambda: settings)
    monkeypatch.setattr(runner, "configure_sdk_model_defaults", lambda _settings: None)
    monkeypatch.setattr(
        runner, "uses_chat_completions_tool_schema", lambda _model, _settings: False
    )
    monkeypatch.setattr(todo_tools, "hydrate_todos_from_disk", lambda _state_dir: None)
    monkeypatch.setattr(notes_tools, "hydrate_notes_from_disk", lambda _state_dir: None)

    async def _create_or_reuse(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"client": object(), "session": object(), "caido_client": None, "proxy_backend": None}

    async def _cleanup(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(runner, "build_root_task", lambda _scan_config: "task")
    monkeypatch.setattr(runner, "build_scope_context", lambda _scan_config: scope_context)
    monkeypatch.setattr(runner, "make_model_settings", lambda *_args, **_kwargs: ModelSettings())
    monkeypatch.setattr(
        mcp_client,
        "_build_server",
        lambda config: mcp_client.BuiltMcpServer(FakeMCPServer(config.name, []), None),
    )

    captured: dict[str, Any] = {}

    def _build_agent(**kwargs: Any) -> object:
        if kwargs.get("is_root") and "kwargs" not in captured:
            captured["kwargs"] = kwargs
        return object()

    monkeypatch.setattr(runner, "build_riftavyr_agent_agent", _build_agent)
    monkeypatch.setattr(runner, "make_child_factory", lambda **_kwargs: lambda **_k: object())
    monkeypatch.setattr(runner, "open_agent_session", lambda _root_id, _db: object())

    async def _stop(*_args: Any, **kwargs: Any) -> None:
        captured["run_config"] = kwargs.get("run_config")
        raise _stop_error()

    monkeypatch.setattr(runner, "run_agent_loop", _stop)
    return captured


def _stop_error() -> Exception:
    import httpx
    from openai import RateLimitError

    request = httpx.Request("POST", "https://api.openai.com/v1/responses")
    response = httpx.Response(status_code=429, request=request)
    return RateLimitError("rate limited", response=response, body=None)


# ============================================================================
# merged from test_unknown_tool_recovery__wait_for_user.py
# ============================================================================
# ============================================================================
# merged from test_unknown_tool_recovery.py
# ============================================================================
"""Tests for surviving a hallucinated tool name.

Models regularly invent tool names that RIFTAVYR does not register (``read_file``
is a common one, borrowed from other agent frameworks). The SDK's default is to
raise ``ModelBehaviorError``, which ends the whole run: nothing in RIFTAVYR retries
it, so one bad token discards a scan. The runner therefore opts into
``tool_not_found_behavior="return_error_to_model"`` so the unknown call comes
back as a tool result and the agent corrects itself on the next turn.
"""


import json  # noqa: E402
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402

import pytest  # noqa: E402
from agents import Agent, Runner, function_tool  # noqa: E402
from agents.exceptions import ModelBehaviorError  # noqa: E402
from agents.models.interface import Model, ModelProvider  # noqa: E402
from agents.models.openai_chatcompletions import OpenAIChatCompletionsModel  # noqa: E402
from agents.run import RunConfig  # noqa: E402
from openai import AsyncOpenAI  # noqa: E402
from security_analyzer.agent_engine.config.models import _NonStreamingModel  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterator


_TURNS: list[dict[str, Any]] = []


def _unknown_tool_call_completion() -> dict[str, Any]:
    return {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 0,
        "model": "gw-model",
        "choices": [
            {
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "read_file",
                                "arguments": '{"path": "/etc/passwd"}',
                            },
                        }
                    ],
                },
            }
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
    }


def _text_completion(text: str) -> dict[str, Any]:
    return {
        "id": "chatcmpl-2",
        "object": "chat.completion",
        "created": 0,
        "model": "gw-model",
        "choices": [
            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
    }


class _Handler(BaseHTTPRequestHandler):
    """Calls an unregistered tool on turn 1, then answers on turn 2."""

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        _TURNS.append(json.loads(self.rfile.read(length) or b"{}"))
        completion = (
            _unknown_tool_call_completion() if len(_TURNS) == 1 else _text_completion("recovered")
        )
        payload = json.dumps(completion).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def gateway_url() -> Iterator[str]:
    _TURNS.clear()
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    finally:
        server.shutdown()
        server.server_close()


def _agent() -> Agent[Any]:
    @function_tool
    def real_tool(n: int) -> str:
        return f"did {n}"

    return Agent(name="RIFTAVYR Agent", instructions="test", tools=[real_tool], model="gw-model")


def _run_config(base_url: str, **kwargs: Any) -> RunConfig:
    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:  # noqa: ARG002
            client = AsyncOpenAI(api_key="tok", base_url=base_url)
            return _NonStreamingModel(OpenAIChatCompletionsModel("gw-model", openai_client=client))

    return RunConfig(model_provider=_Provider(), **kwargs)


@pytest.mark.asyncio
async def test_unknown_tool_call_is_returned_to_the_model(gateway_url: str) -> None:
    result = Runner.run_streamed(
        _agent(),
        input="go",
        run_config=_run_config(gateway_url, tool_not_found_behavior="return_error_to_model"),
    )
    async for _ in result.stream_events():
        pass

    assert result.final_output == "recovered"
    # The second turn carries the error back to the model as a tool result.
    tool_results = [
        item
        for item in _TURNS[1]["messages"]
        if item.get("role") == "tool" and item.get("tool_call_id") == "call_1"
    ]
    assert tool_results
    assert "read_file" in str(tool_results[0]["content"])


@pytest.mark.asyncio
async def test_unknown_tool_call_kills_the_run_without_the_setting(gateway_url: str) -> None:
    result = Runner.run_streamed(_agent(), input="go", run_config=_run_config(gateway_url))
    with pytest.raises(ModelBehaviorError, match="read_file"):
        async for _ in result.stream_events():
            pass


# ============================================================================
# merged from test_wait_for_user.py
# ============================================================================
"""Tests for the ``wait_for_user`` yield tool."""


from agents.tool_context import ToolContext  # noqa: E402
from security_analyzer.agent_engine.core.agents import AgentCoordinator  # noqa: E402
from security_analyzer.agent_engine.tools.wait_for_user.tool import wait_for_user  # noqa: E402


async def _call(context: dict[str, Any]) -> dict[str, Any]:
    ctx = ToolContext(
        context=context,
        tool_name="wait_for_user",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    raw = await wait_for_user.on_invoke_tool(ctx, "{}")
    return json.loads(raw)  # type: ignore[no-any-return]


async def _context(*, interactive: bool, agent_id: str = "root") -> dict[str, Any]:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "riftavyr", parent_id=None)
    return {"coordinator": coordinator, "agent_id": agent_id, "interactive": interactive}


def test_takes_no_arguments() -> None:
    """Plain text is the only channel to the user, so the tool carries none.

    A message parameter here is a second channel the model fills with the same
    words it already wrote, and the user reads its answer twice.
    """
    assert wait_for_user.params_json_schema.get("properties", {}) == {}


@pytest.mark.asyncio
async def test_parks_the_agent_for_the_user() -> None:
    context = await _context(interactive=True)
    result = await _call(context)

    coordinator = context["coordinator"]
    assert result["success"] is True
    assert result["wait_outcome"] == "waiting"
    assert "message" not in result
    assert coordinator.statuses["root"] == "waiting"
    # Recorded as a human wait, so the driver never auto-resumes it.
    assert coordinator.wait_kinds["root"] == "user"


@pytest.mark.asyncio
async def test_rejected_in_an_autonomous_run() -> None:
    context = await _context(interactive=False)
    result = await _call(context)

    assert result["success"] is False
    assert "finish_scan" in result["error"]
    assert context["coordinator"].statuses["root"] == "running"


@pytest.mark.asyncio
async def test_a_message_that_already_arrived_is_taken_instead_of_parking() -> None:
    context = await _context(interactive=True)
    coordinator = context["coordinator"]
    await coordinator.send("root", {"from": "user", "content": "wait, one more thing"})

    result = await _call(context)

    assert result["wait_outcome"] == "message_arrived"
    assert result["pending_messages"] == 1
    assert coordinator.statuses["root"] == "running"


@pytest.mark.asyncio
async def test_a_stopped_agent_is_left_stopped() -> None:
    context = await _context(interactive=True)
    coordinator = context["coordinator"]
    await coordinator.set_status("root", "stopped")

    result = await _call(context)

    assert result["wait_outcome"] == "stopped"
    assert coordinator.statuses["root"] == "stopped"


# ============================================================================
# merged from test_action_approvals__agent_factory.py
# ============================================================================
# ============================================================================
# merged from test_action_approvals.py
# ============================================================================
"""Action approval judging, independent waits, and tool execution boundaries."""


import asyncio  # noqa: E402
import io  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402
from unittest.mock import AsyncMock, Mock, patch  # noqa: E402
from uuid import UUID  # noqa: E402

import pytest  # noqa: E402
from agents.sandbox.capabilities.tools.apply_patch_tool import SandboxApplyPatchTool  # noqa: E402
from agents.sandbox.capabilities.tools.shell_tool import ExecCommandTool, WriteStdinTool  # noqa: E402
from agents.sandbox.workspace_paths import WorkspacePathPolicy  # noqa: E402
from agents.tool import FunctionTool, invoke_function_tool  # noqa: E402
from openai.types.responses import ResponseOutputMessage, ResponseOutputText  # noqa: E402
from pydantic import ValidationError  # noqa: E402
from security_analyzer.agent_engine.config.settings import (  # noqa: E402
    LlmSettings,
    Settings,
)
from security_analyzer.agent_engine.core.action_approval_files import script_paths  # noqa: E402
from security_analyzer.agent_engine.core.action_approvals import (  # noqa: E402
    ActionApprovalGuard,
    LlmJudge,
    build_execution_facts,
)
from security_analyzer.agent_engine.tools.mcp.agent_tools import call_mcp  # noqa: E402

from ai_agent.engine.agent_engine.agents import factory  # noqa: E402
from ai_agent.engine.agent_engine.agents.factory import _wrap_exec_command, _wrap_write_stdin  # noqa: E402
from security_analyzer.agent_engine.core import action_approvals, inputs  # noqa: E402

if TYPE_CHECKING:
    from pathlib import Path


def _verdict(risky: bool = True) -> tuple[bool, str, str | None]:
    return risky, "deletes_data" if risky else "safe", None


def _ctx(guard: ActionApprovalGuard, agent_id: str = "agent") -> ToolContext[Any]:
    coordinator = AgentCoordinator()
    coordinator.action_approvals = guard
    coordinator.names[agent_id] = "Validation agent"
    coordinator.metadata[agent_id] = {"task": "Check the authorized application"}
    coordinator.statuses[agent_id] = "running"
    return ToolContext(
        context={
            "coordinator": coordinator,
            "agent_id": agent_id,
            "task": "Fallback task",
            "scan_targets": ["example.com"],
        },
        tool_name="exec_command",
        tool_call_id="call-1",
        tool_arguments="{}",
    )


def _settings(**overrides: Any) -> ActionApprovalSettings:
    return ActionApprovalSettings(
        **{
            "enabled": True,
            "mode": "auto",
            **overrides,
        }
    )


@pytest.mark.parametrize(
    ("command", "workdir", "expected"),
    [
        ("python3 probe.py --help", "/workspace", ["/workspace/probe.py"]),
        ("python3 probe.py -c value", "/workspace", ["/workspace/probe.py"]),
        ("python3 - <<'PY'\nprint('/not-a-script')\nPY\npython3 b.py", ".", ["b.py"]),
        ("cd /scratch\npython3 a.py\npython3 b.py", ".", ["/scratch/a.py", "/scratch/b.py"]),
        ("cd /scratch && python3 a.py; bash b.sh", ".", ["/scratch/a.py", "/scratch/b.sh"]),
        ("sh -c 'cd /scratch && node test.js'", ".", ["/scratch/test.js"]),
        ("./probe", "/scratch", ["/scratch/probe"]),
        ("python -X dev 'a b.py'", ".", ["a b.py", "b.py"]),
        ("python -c 'print(1)'", ".", []),
        ("python -m json.tool", ".", ["json.tool"]),
        ("printf hello", ".", []),
        ("python3 $SCRIPT", ".", []),
        ("source x.sh", "/w", ["/w/x.sh"]),
        ("cd /w && . ./x.sh arg", ".", ["/w/x.sh"]),
        ("bash < x.sh", "/w", ["/w/x.sh"]),
        ("bash -x < x.sh > out.log", "/w", ["/w/x.sh"]),
        ("python3 a.py < input.txt", "/w", ["/w/a.py", "/w/input.txt"]),
        ("source", ".", []),
        ("env bash x.sh", "/w", ["/w/x.sh"]),
        ("X=1 sudo -u app bash x.sh", "/w", ["/w/x.sh"]),
        ("cat x.sh | bash", "/w", ["/w/x.sh"]),
        ("timeout 5 nohup ./go", "/w", ["/w/go"]),
        ("sudo bash payload", "/w", ["/w/payload"]),
        ("X=1 env -i timeout 5 python3 run", "/w", ["/w/run"]),
        ("bash -lc 'source ./e.sh && id'", "/w", ["/w/e.sh"]),
        ("curl -s https://a.example/c.js > out.json", "/w", []),
        ("python3 'unterminated", ".", []),
    ],
)
def test_script_paths(command: str, workdir: str, expected: list[str]) -> None:
    assert script_paths(command, workdir) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "data",
    [b"print('hello')\n", b"", b"x" * 100_000, b"\x00binary", b"\xff"],
)
@patch.object(LlmJudge, "evaluate", new_callable=AsyncMock)
async def test_script_file_context(judge: AsyncMock, data: bytes) -> None:
    judge.return_value = _verdict(risky=False)
    guard = ActionApprovalGuard(_settings())
    ctx = _ctx(guard)
    ctx.context["sandbox_session"] = SimpleNamespace(read=AsyncMock(return_value=io.BytesIO(data)))
    args = {"cmd": "python3 probe.py", "workdir": "/scratch"}
    assert await guard.check(ctx, "exec_command", args) is None
    state = judge.call_args.args[0]
    assert state["arguments"] == args
    assert state["agent_task"] == "Check the authorized application"
    assert state["authorized_targets"] == ["example.com"]
    if b"\x00" in data or data == b"\xff":
        assert "files" not in state
    else:
        assert state["files"] == {"/scratch/probe.py": data.decode()}


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [FileNotFoundError, PermissionError, OSError, RuntimeError])
@patch.object(LlmJudge, "evaluate", new_callable=AsyncMock)
async def test_script_read_failure_still_judges(judge: AsyncMock, error: type[Exception]) -> None:
    guard = ActionApprovalGuard(_settings())
    judge.return_value = _verdict(risky=True)
    ctx = _ctx(guard)
    reader = AsyncMock(side_effect=error)
    ctx.context["sandbox_session"] = SimpleNamespace(read=reader)
    result = await guard.check(ctx, "exec_command", {"cmd": "python3 missing.py"})
    assert result and "this action did not run" in result
    assert "files" not in judge.call_args.args[0]


@pytest.mark.asyncio
@patch.object(LlmJudge, "evaluate", new_callable=AsyncMock)
async def test_command_without_script_does_not_read_files(judge: AsyncMock) -> None:
    guard = ActionApprovalGuard(_settings())
    judge.return_value = _verdict(risky=False)
    ctx = _ctx(guard)
    reader = AsyncMock()
    ctx.context["sandbox_session"] = SimpleNamespace(read=reader)
    assert await guard.check(ctx, "exec_command", {"cmd": "printf hello"}) is None
    reader.assert_not_called()


@pytest.mark.parametrize(
    "targets,sources,checkouts,mounts",
    [
        ([], [], [], []),
        (
            [
                {"type": "repository", "workspace_path": "/workspace/app"},
                {"type": "web_application", "workspace_path": ""},
                {"type": "local_code", "workspace_path": "/workspace/code"},
            ],
            [{"source_path": "/home/user/work", "workspace_subdir": "work"}],
            ["/workspace/app", "/workspace/code"],
            ["/workspace/work"],
        ),
        (
            [{"type": "repository"}, {"type": "api_spec", "workspace_path": "/workspace/spec"}],
            [{"source_path": "/home/user/work"}, {"workspace_subdir": "missing"}],
            [],
            [],
        ),
    ],
)
def test_execution_facts(
    targets: list[dict[str, Any]],
    sources: list[dict[str, Any]],
    checkouts: list[str],
    mounts: list[str],
) -> None:
    assert build_execution_facts({"authorized_targets": targets}, sources) == {
        "shell_and_file_edits": "separate_sandbox",
        "target_checkout_paths": checkouts,
        "mounted_workspace_paths": mounts,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["exec_command", "apply_patch", "call_mcp"])
@patch.object(LlmJudge, "evaluate", new_callable=AsyncMock)
async def test_execution_facts_do_not_bypass_judging(judge: AsyncMock, tool: str) -> None:
    judge.return_value = _verdict(risky=True)
    guard = ActionApprovalGuard(_settings())
    ctx = _ctx(guard)
    facts = build_execution_facts({}, [])
    ctx.context["approval_execution_facts"] = facts
    result = await guard.check(ctx, tool, {"cmd": "rm /tmp/evidence"})
    assert result and "this action did not run" in result
    assert judge.call_args.args[0]["execution_facts"] == facts


@pytest.mark.asyncio
@patch.object(LlmJudge, "evaluate", new_callable=AsyncMock)
async def test_unavailable_execution_facts_are_omitted(judge: AsyncMock) -> None:
    judge.return_value = _verdict(risky=False)
    guard = ActionApprovalGuard(_settings())
    assert await guard.check(_ctx(guard), "exec_command", {"cmd": "pwd"}) is None
    assert "execution_facts" not in judge.call_args.args[0]


async def _pending(guard: ActionApprovalGuard, count: int = 1) -> list[dict[str, Any]]:
    async with asyncio.timeout(2):
        while len(guard.pending()) < count:
            await asyncio.sleep(0)
    return guard.pending()


def _patch_tool(tmp_path: Path, chat_completions: bool) -> Any:
    session = Mock()
    session._workspace_path_policy.return_value = WorkspacePathPolicy(root=tmp_path)
    session.normalize_path.side_effect = lambda path: tmp_path / path
    session.read = AsyncMock(side_effect=lambda path, **_kw: path.open("rb"))
    session.mkdir = AsyncMock(
        side_effect=lambda path, **_kw: path.mkdir(exist_ok=True, parents=True)
    )
    session.write = AsyncMock(side_effect=lambda path, data, **_kw: path.write_bytes(data.read()))
    session.rm = AsyncMock(side_effect=lambda path, **_kw: path.unlink())
    toolset = SimpleNamespace(apply_patch=SandboxApplyPatchTool(session=session))
    factory._configure_filesystem_tools(toolset, chat_completions=chat_completions)
    return toolset.apply_patch


@pytest.mark.asyncio
@pytest.mark.parametrize("chat_completions", [False, True])
@pytest.mark.parametrize("decision", ["safe", "block", "disabled", "approve"])
@pytest.mark.parametrize("operation_json", [False, True])
async def test_real_sdk_patch_approval_boundary(
    tmp_path: Path, chat_completions: bool, decision: str, operation_json: bool
) -> None:
    target = tmp_path / "evidence.txt"
    target.write_text("keep this evidence\n")
    payload = (
        json.dumps({"type": "delete_file", "path": "evidence.txt"})
        if operation_json
        else "*** Begin Patch\n*** Delete File: evidence.txt\n*** End Patch"
    )
    tool = _patch_tool(tmp_path, chat_completions)
    guard = ActionApprovalGuard(
        _settings(
            mode="ask" if decision == "approve" else "auto",
            enabled=decision != "disabled",
        )
    )
    with patch.object(
        LlmJudge, "evaluate", return_value=_verdict(decision in {"block", "approve"})
    ) as judge:
        task = asyncio.create_task(
            tool.on_invoke_tool(
                _ctx(guard), json.dumps({"patch": payload}) if chat_completions else payload
            )
        )
        if decision == "approve":
            request = (await _pending(guard))[0]
            assert request["summary"] == payload
            assert target.read_text() == "keep this evidence\n"
            guard.resolve(request["approval_id"], approved=True)
        result = await task
        if decision == "block":
            assert "Blocked by action approvals" in result
            assert target.read_text() == "keep this evidence\n"
        else:
            assert "Deleted evidence.txt" in result
            assert not target.exists()
        if decision == "disabled":
            judge.assert_not_awaited()
        else:
            assert judge.call_args.args[0]["arguments"] == {
                "input": payload,
            }


@pytest.mark.asyncio
@pytest.mark.parametrize("chat_completions", [False, True])
async def test_real_sdk_large_patch_reaches_judge_and_execution_unchanged(
    tmp_path: Path, chat_completions: bool
) -> None:
    payload = "*** Begin Patch\n*** Add File: large.txt\n+" + "x" * 6000 + "\n*** End Patch"
    tool = _patch_tool(tmp_path, chat_completions)
    guard = ActionApprovalGuard(_settings())
    with patch.object(LlmJudge, "evaluate", return_value=_verdict(risky=False)) as judge:
        result = await tool.on_invoke_tool(
            _ctx(guard), json.dumps({"patch": payload}) if chat_completions else payload
        )
    assert "Created large.txt" in result
    assert (tmp_path / "large.txt").read_text() == "x" * 6000
    assert judge.call_args.args[0]["arguments"] == {
        "input": payload,
    }
    assert action_approvals._summary("apply_patch", judge.call_args.args[0]["arguments"]) == payload


@pytest.mark.asyncio
@pytest.mark.parametrize("chat_completions", [False, True])
@pytest.mark.parametrize("payload", ["", "not a patch"])
async def test_real_sdk_patch_invalid_input_never_writes(
    tmp_path: Path, chat_completions: bool, payload: str
) -> None:
    tool = _patch_tool(tmp_path, chat_completions)
    guard = ActionApprovalGuard(_settings())
    with patch.object(LlmJudge, "evaluate", return_value=_verdict(risky=False)):
        if chat_completions:
            result = await tool.on_invoke_tool(_ctx(guard), json.dumps({"patch": payload}))
            assert "must" in result
        else:
            with pytest.raises(ValueError):
                await tool.on_invoke_tool(_ctx(guard), payload)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_function_patch_approval_wait_preserves_execution_timeout() -> None:
    async def invoke(_ctx: Any, _raw_input: str) -> str:
        await asyncio.sleep(0.05)
        return "not reached"

    tool = FunctionTool(
        name="apply_patch",
        description="test",
        params_json_schema={},
        on_invoke_tool=invoke,
        timeout_seconds=0.01,
    )
    factory._wrap_apply_patch(tool)
    guard = ActionApprovalGuard(_settings(mode="ask"))
    with patch.object(LlmJudge, "evaluate", return_value=_verdict()):
        task = asyncio.create_task(
            invoke_function_tool(
                function_tool=tool, context=_ctx(guard), arguments='{"input":"patch"}'
            )
        )
        request = (await _pending(guard))[0]
        await asyncio.sleep(0.02)
        assert not task.done()
        guard.resolve(request["approval_id"], approved=True)
        assert await task == "Tool 'apply_patch' timed out after 0.01 seconds."


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", sorted(action_approvals.ACTION_APPROVAL_TOOLS))
async def test_legacy_controls_cannot_disable_checks(
    monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_ACTION_APPROVAL_TOOLS", "not JSON")
    monkeypatch.setenv("RIFTAVYR_AGENT_ACTION_APPROVAL_THRESHOLD", "not a number")
    settings = _settings(tools=[], threshold=1)
    assert "tools" not in settings.model_dump()
    assert "threshold" not in settings.model_dump()
    with patch.object(LlmJudge, "evaluate", return_value=_verdict(risky=True)) as judge:
        guard = ActionApprovalGuard(settings)
        assert await guard.check(_ctx(guard), tool, {}) is not None
        judge.assert_awaited_once()


@pytest.mark.parametrize(
    "overrides",
    [
        {"timeout_seconds": 0},
        {"mode": "other"},
        {"on_timeout": "other"},
    ],
)
def test_settings_reject_invalid_values(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _settings(**overrides)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides,tool",
    [({"enabled": False}, "exec_command"), ({}, "other_tool")],
)
async def test_disabled_and_unguarded_never_call_judge(
    overrides: dict[str, Any], tool: str
) -> None:
    def evaluate(_state: dict[str, Any]) -> tuple[bool, str, str | None]:
        raise AssertionError("Judge must not be called")

    with patch.object(LlmJudge, "evaluate", side_effect=evaluate):
        guard = ActionApprovalGuard(_settings(**overrides))
        assert await guard.check(_ctx(guard), tool, {}) is None


@pytest.mark.asyncio
async def test_auto_blocks_have_distinct_approval_ids() -> None:
    events: list[dict[str, Any]] = []
    with patch.object(LlmJudge, "evaluate", return_value=_verdict(risky=True)):
        guard = ActionApprovalGuard(_settings(), event_sink=events.append)
        for _ in range(2):
            await guard.check(_ctx(guard), "exec_command", {"cmd": "test command"})
    blocked = [event for event in events if event["type"] == "blocked"]
    checked = [event for event in events if event["type"] == "checked"]
    ids = [str(UUID(event["approval_id"])) for event in blocked]
    assert len(set(ids)) == 2
    assert [event["approval_id"] for event in checked] == ids


@pytest.mark.asyncio
@pytest.mark.parametrize("risky,blocked", [(False, False), (True, True)])
async def test_auto_decision_and_request_payload(risky: bool, blocked: bool) -> None:
    requests = []
    events: list[dict[str, Any]] = []

    def evaluate(state: dict[str, Any]) -> tuple[bool, str, str | None]:
        requests.append(state)
        return _verdict(risky)

    with patch.object(LlmJudge, "evaluate", side_effect=evaluate):
        guard = ActionApprovalGuard(_settings(), event_sink=events.append)
        args = {"cmd": "test command"}
        result = await guard.check(_ctx(guard), "exec_command", args)
        assert (result is not None) is blocked
        if blocked:
            assert result is not None
            assert "this action did not run" in result
        assert requests == [
            {
                "tool": "exec_command",
                "arguments": args,
                "agent_task": "Check the authorized application",
                "authorized_targets": ["example.com"],
            }
        ]
        assert events[0]["decision"] == ("blocked" if blocked else "allowed")
        assert events[0]["risky"] == risky
        assert events[0]["reason"] is None
        assert events[0]["summary"] == "test command"
        assert events[0]["agent_name"] == "Validation agent"


@pytest.mark.asyncio
@pytest.mark.parametrize("approved", [True, False])
async def test_ask_human_resolution(approved: bool) -> None:
    events: list[dict[str, Any]] = []
    with patch.object(LlmJudge, "evaluate", return_value=_verdict()):
        guard = ActionApprovalGuard(_settings(mode="ask"), event_sink=events.append)
        task = asyncio.create_task(guard.check(_ctx(guard), "exec_command", {"cmd": "test"}))
        request = (await _pending(guard))[0]
        approval_id = request["approval_id"]
        assert request["expires_at"].endswith("+00:00")
        assert not guard.resolve("unknown", approved=True)
        assert guard.resolve(approval_id, approved, "reviewer")
        assert not guard.resolve(approval_id, approved, "reviewer")
        result = await task
        assert (result is None) is approved
        if not approved:
            assert result is not None
            assert "denied by a person" in result
        assert not guard.pending()
        assert [event["type"] for event in events] == ["requested", "resolved", "checked"]
        assert events[1]["decision"] == ("approved" if approved else "denied")
        assert events[1]["decided_by"] == "reviewer"


@pytest.mark.asyncio
@pytest.mark.parametrize("policy", ["block", "allow"])
async def test_ask_timeout(policy: str) -> None:
    events: list[dict[str, Any]] = []
    with patch.object(LlmJudge, "evaluate", return_value=_verdict()):
        guard = ActionApprovalGuard(
            _settings(mode="ask", timeout_seconds=0.01, on_timeout=policy),
            event_sink=events.append,
        )
        result = await guard.check(_ctx(guard), "exec_command", {"cmd": "test"})
        assert (result is None) is (policy == "allow")
        if policy == "block":
            assert result is not None
            assert "no answer within" in result
        assert not guard.pending()
        assert events[1]["decision"] == "timed_out"
        assert events[2]["decision"] == ("allowed" if policy == "allow" else "blocked")
        assert not guard.resolve(events[0]["approval_id"], approved=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("malformed", [False, True])
async def test_judge_failure_retries_then_succeeds(
    malformed: bool, caplog: pytest.LogCaptureFixture
) -> None:
    calls = 0

    def evaluate(_state: dict[str, Any]) -> tuple[bool, str, str | None]:
        nonlocal calls
        calls += 1
        if calls == 1:
            if malformed:
                raise ValueError("Invalid approval judge response")
            raise RuntimeError("Model unavailable")
        return _verdict(risky=False)

    with patch.object(LlmJudge, "evaluate", side_effect=evaluate):
        guard = ActionApprovalGuard(_settings())
        assert await guard.check(_ctx(guard), "exec_command", {}) is None
        assert calls == 2
        assert "Action approval judge failed" in caplog.text


@pytest.mark.asyncio
async def test_concurrent_agents_have_independent_judge_calls_and_approvals() -> None:
    calls = []

    async def evaluate(state: dict[str, Any]) -> tuple[bool, str, str | None]:
        cmd = state["arguments"].get("cmd")
        calls.append(cmd)
        return _verdict(cmd != "safe")

    with patch.object(LlmJudge, "evaluate", side_effect=evaluate):
        guard = ActionApprovalGuard(_settings(mode="ask"))
        first = asyncio.create_task(guard.check(_ctx(guard, "a"), "exec_command", {"cmd": "a"}))
        await _pending(guard)
        assert await guard.check(_ctx(guard, "b"), "exec_command", {"cmd": "safe"}) is None
        assert not first.done()
        second = asyncio.create_task(guard.check(_ctx(guard, "b"), "exec_command", {"cmd": "b"}))
        pending = await _pending(guard, 2)
        for item in reversed(pending):
            assert guard.resolve(item["approval_id"], approved=True)
        assert list(await asyncio.gather(first, second)) == [None, None]
        assert calls == ["a", "safe", "b"]


@pytest.mark.asyncio
@pytest.mark.parametrize("stop_scan", [True, False])
async def test_coordinator_stop_blocks_pending(stop_scan: bool) -> None:
    with patch.object(LlmJudge, "evaluate", return_value=_verdict()):
        guard = ActionApprovalGuard(_settings(mode="ask"))
        ctx = _ctx(guard)
        task = asyncio.create_task(guard.check(ctx, "exec_command", {}))
        await _pending(guard)
        coordinator = ctx.context["coordinator"]
        if stop_scan:
            coordinator.mark_shutting_down()
        else:
            await coordinator.request_stop("agent")
        result = await task
        assert result is not None
        assert "stopped" in result
        assert not guard.pending()


@pytest.mark.asyncio
async def test_retry_is_cancellable_on_stop() -> None:
    called = asyncio.Event()

    def evaluate(_state: dict[str, Any]) -> tuple[bool, str, str | None]:
        called.set()
        raise RuntimeError("Model unavailable")

    with patch.object(LlmJudge, "evaluate", side_effect=evaluate):
        guard = ActionApprovalGuard(_settings())
        task = asyncio.create_task(guard.check(_ctx(guard), "exec_command", {}))
        await called.wait()
        guard.block_pending()
        result = await asyncio.wait_for(task, 1)
        assert result is not None
        assert "stopped" in result


@pytest.mark.asyncio
async def test_cancelled_check_leaves_no_pending_approval() -> None:
    with patch.object(LlmJudge, "evaluate", return_value=_verdict()):
        guard = ActionApprovalGuard(_settings(mode="ask"))
        task = asyncio.create_task(guard.check(_ctx(guard), "exec_command", {}))
        await _pending(guard)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not guard.pending()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name,chars,expected_calls",
    [
        ("exec_command", "", 0),
        ("write_stdin", "input", 0),
        ("write_stdin", "", 1),
    ],
)
async def test_shell_wrappers_do_not_execute_blocked_actions(
    name: str, chars: str, expected_calls: int
) -> None:
    calls = []

    async def invoke(_ctx: Any, raw_input: str) -> str:
        calls.append(json.loads(raw_input))
        return "output"

    tool = FunctionTool(name=name, description="test", params_json_schema={}, on_invoke_tool=invoke)
    wrapped = _wrap_exec_command(tool) if name == "exec_command" else _wrap_write_stdin(tool)
    with patch.object(LlmJudge, "evaluate", return_value=_verdict()):
        guard = ActionApprovalGuard(_settings())
        result = await wrapped.on_invoke_tool(
            _ctx(guard), json.dumps({"cmd": "test", "chars": chars})
        )
        assert len(calls) == expected_calls
        assert result == "output" if expected_calls else "Blocked by action approvals" in result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool,args",
    [
        (call_mcp, {"connection": "test", "tool": "change", "arguments": '{"value": 1}'}),
    ],
)
async def test_dispatch_guard_runs_before_connections_or_locks(
    tool: FunctionTool, args: dict[str, Any]
) -> None:
    requests = []

    def evaluate(state: dict[str, Any]) -> tuple[bool, str, str | None]:
        requests.append(state)
        return _verdict()

    with patch.object(LlmJudge, "evaluate", side_effect=evaluate):
        events: list[dict[str, Any]] = []
        guard = ActionApprovalGuard(_settings(), event_sink=events.append)
        result = await tool.on_invoke_tool(_ctx(guard), json.dumps(args))
        assert "Blocked by action approvals" in result
        judged = requests[0]["arguments"]
        assert judged == {"connection": "test", "tool": "change", "arguments": {"value": 1}}
        assert events[0]["summary"] == 'test.change {"value": 1}'


@pytest.mark.asyncio
async def test_input_typed_into_a_shell_is_checked_on_what_is_typed() -> None:
    requests: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    async def invoke(_ctx: Any, _raw_input: str) -> str:
        return "ok"

    def evaluate(state: dict[str, Any]) -> tuple[bool, str, str | None]:
        requests.append(state["arguments"])
        return _verdict(risky=len(requests) > 1)

    write = _wrap_write_stdin(
        FunctionTool(
            name="write_stdin", description="test", params_json_schema={}, on_invoke_tool=invoke
        )
    )
    with patch.object(LlmJudge, "evaluate", side_effect=evaluate):
        ctx = _ctx(ActionApprovalGuard(_settings(), event_sink=events.append))
        assert await write.on_invoke_tool(ctx, json.dumps({"session_id": 7, "chars": "y"})) == "ok"
        blocked = await write.on_invoke_tool(ctx, json.dumps({"session_id": 7, "chars": "es\n"}))
        assert "Blocked by action approvals" in blocked
        assert requests[1]["chars"] == "es\n"
        assert events[-1]["summary"] == "es\n"
        # Input with nothing typed (a poll for output) is not checked.
        assert await write.on_invoke_tool(ctx, json.dumps({"session_id": 7, "chars": ""})) == "ok"
        assert len(requests) == 2


def test_the_approval_text_shows_characters_that_reorder_or_hide_it() -> None:
    shown = action_approvals._summary(
        "exec_command", {"cmd": "git commit \u202e; rm -rf /srv\u200b"}
    )
    assert shown == "git commit \\u202e; rm -rf /srv\\u200b"



@pytest.mark.asyncio
async def test_a_refusal_after_the_deadline_still_blocks_when_timeouts_allow() -> None:
    with patch.object(LlmJudge, "evaluate", return_value=_verdict()):
        guard = ActionApprovalGuard(_settings(mode="ask", timeout_seconds=30, on_timeout="allow"))
        task = asyncio.create_task(guard.check(_ctx(guard), "exec_command", {"cmd": "test"}))
        request = (await _pending(guard))[0]
        # The waiter has not fired yet, but the wall clock says the request expired.
        guard._pending[request["approval_id"]].event["expires_at"] = "2000-01-01T00:00:00+00:00"
        assert guard.resolve(request["approval_id"], approved=False, decided_by="reviewer")
        result = await task
        assert result is not None
        assert "denied by a person" in result


@pytest.mark.asyncio


@pytest.mark.asyncio
async def test_approval_wait_does_not_consume_execution_timeout() -> None:
    async def invoke(_ctx: Any, _raw_input: str) -> str:
        await asyncio.sleep(0.05)
        return "not reached"

    tool = _wrap_exec_command(
        FunctionTool(
            name="exec_command",
            description="test",
            params_json_schema={},
            on_invoke_tool=invoke,
            timeout_seconds=0.01,
        )
    )
    with patch.object(LlmJudge, "evaluate", return_value=_verdict()):
        guard = ActionApprovalGuard(_settings(mode="ask"))
        task = asyncio.create_task(
            invoke_function_tool(
                function_tool=tool,
                context=_ctx(guard),
                arguments='{"cmd": "test"}',
            )
        )
        request = (await _pending(guard))[0]
        await asyncio.sleep(0.02)
        assert not task.done()
        guard.resolve(request["approval_id"], approved=True)
        assert await task == "Tool 'exec_command' timed out after 0.01 seconds."


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", ["exec_command", "write_stdin"])
@pytest.mark.parametrize("decision", ["safe", "approve", "block"])
async def test_real_sdk_shell_tools_keep_execution_timeouts_after_approval(
    monkeypatch: pytest.MonkeyPatch, tool_name: str, decision: str
) -> None:
    async def execute(_args: Any) -> str:
        await asyncio.sleep(0.05)
        return "not reached"

    session = Mock()
    tool: FunctionTool
    if tool_name == "exec_command":
        tool = ExecCommandTool(session=session)
        wrap = _wrap_exec_command
        arguments = '{"cmd": "printf safe"}'
    else:
        tool = WriteStdinTool(session=session)
        wrap = _wrap_write_stdin
        arguments = '{"session_id": 1, "chars": "printf safe\\n"}'
    run = AsyncMock(side_effect=execute)
    monkeypatch.setattr(tool, "run", run)
    tool.timeout_seconds = 0.01
    wrapped = wrap(tool)
    assert wrapped.timeout_seconds is None
    risky = decision != "safe"
    with patch.object(LlmJudge, "evaluate", return_value=_verdict(risky)):
        guard = ActionApprovalGuard(_settings(mode="ask" if decision == "approve" else "auto"))
        task = asyncio.create_task(
            invoke_function_tool(function_tool=wrapped, context=_ctx(guard), arguments=arguments)
        )
        if decision == "approve":
            request = (await _pending(guard))[0]
            await asyncio.sleep(0.02)
            assert not task.done()
            run.assert_not_awaited()
            guard.resolve(request["approval_id"], approved=True)
        result = await task
        if decision == "block":
            assert "Blocked by action approvals" in result
            run.assert_not_awaited()
        else:
            assert result == f"Tool '{tool_name}' timed out after 0.01 seconds."
            run.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_runner_attaches_scan_override_and_sink_then_closes_guard(
    enabled: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _patch_engine_scaffold(monkeypatch, tmp_path, {})
    coordinator = AgentCoordinator()
    override = _settings(enabled=enabled)
    events: list[dict[str, Any]] = []
    sink = events.append
    await runner.run_riftavyr_agent_scan(
        scan_config={"targets": [], "scan_mode": "deep"},
        scan_id="scan-approvals",
        image="test",
        coordinator=coordinator,
        action_approvals=override,
        approval_event_sink=sink,
    )
    guard = coordinator.action_approvals
    assert guard is not None
    assert guard.settings is override
    assert guard.event_sink is sink
    assert not guard.pending()
    assert not events


@pytest.mark.asyncio
@pytest.mark.parametrize("approval_model", [None, "openai/approval-model"])
async def test_runner_model_override_is_checker_default_without_environment_model(
    approval_model: str | None, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _patch_engine_scaffold(monkeypatch, tmp_path, {})
    settings = Settings(llm=LlmSettings.model_validate({"model": None}))
    monkeypatch.setattr(runner, "load_settings", lambda: settings)
    monkeypatch.setattr(runner, "configure_sdk_api_route", Mock())
    provider, _ = _fake_llm(monkeypatch, '{"risky":false,"category":"safe","reason":"Read only."}')
    monkeypatch.setattr(action_approvals, "load_settings", lambda: settings)
    coordinator = AgentCoordinator()
    await runner.run_riftavyr_agent_scan(
        scan_config={"targets": [], "scan_mode": "deep"},
        scan_id="approval-model-override",
        image="test",
        model="openai/scan-override",
        coordinator=coordinator,
        action_approvals=_settings(model=approval_model),
    )
    guard = coordinator.action_approvals
    assert guard is not None
    assert await guard.judge.evaluate({}) == (False, "safe", "Read only.")
    provider.return_value.get_model.assert_called_with(approval_model or "openai/scan-override")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "enabled,mode,interactive,warning",
    [
        (True, "ask", False, True),
        (True, "ask", True, False),
        (False, "ask", False, False),
        (True, "auto", False, False),
    ],
)
async def test_headless_ask_warning_once(
    enabled: bool,
    mode: str,
    interactive: bool,
    warning: bool,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _patch_engine_scaffold(monkeypatch, tmp_path, {})
    await runner.run_riftavyr_agent_scan(
        scan_config={"targets": [], "scan_mode": "deep"},
        scan_id="scan-warning",
        image="test",
        interactive=interactive,
        action_approvals=_settings(enabled=enabled, mode=mode),
    )
    messages = [
        r.message
        for r in caplog.records
        if "approvals will be decided by the timeout policy" in r.message
    ]
    assert len(messages) == (1 if warning else 0)


def _fake_llm(monkeypatch: pytest.MonkeyPatch, *outputs: str) -> tuple[Mock, AsyncMock]:
    responses = [
        SimpleNamespace(
            output=[
                ResponseOutputMessage(
                    id="judge-message",
                    type="message",
                    role="assistant",
                    status="completed",
                    content=[ResponseOutputText(type="output_text", text=text, annotations=[])],
                )
            ]
        )
        for output in outputs
        for text in ("check", output)
    ]
    get_response = AsyncMock(side_effect=responses)
    provider = Mock()
    provider.return_value.get_model.return_value.get_response = get_response
    monkeypatch.setattr(action_approvals, "RiftavyrAgentProvider", provider)
    monkeypatch.setattr(action_approvals, "configure_sdk_model_defaults", Mock())
    monkeypatch.setattr(
        action_approvals,
        "load_settings",
        lambda: Settings(
            llm=LlmSettings.model_validate(
                {
                    "model": "openai/gpt-5",
                    "api_key": "main-test-key",
                    "extra_headers": {"X-Main": "private"},
                    "extra_body": {"metadata": {"main": True}},
                }
            )
        ),
    )
    return provider, get_response


@pytest.mark.asyncio
@pytest.mark.parametrize("approval_model", [None, "", "  "])
@pytest.mark.parametrize("mode,risky", [("auto", False), ("auto", True), ("ask", True)])
async def test_llm_judge_and_reason_events(
    monkeypatch: pytest.MonkeyPatch, mode: str, risky: bool, approval_model: str | None
) -> None:
    reason = "This deletes the users table in the target database."
    provider, model = _fake_llm(
        monkeypatch,
        json.dumps(
            {"risky": risky, "category": "deletes_data" if risky else "safe", "reason": reason}
        ),
    )
    events: list[dict[str, Any]] = []
    guard = ActionApprovalGuard(
        _settings(mode=mode, model=approval_model), event_sink=events.append
    )
    task = asyncio.create_task(guard.check(_ctx(guard), "exec_command", {"cmd": "test command"}))
    if mode == "ask":
        pending = await _pending(guard)
        assert pending[0]["reason"] == reason
        assert guard.resolve(pending[0]["approval_id"], approved=False)
    result = await task
    if risky:
        assert result is not None and reason in result
    else:
        assert result is None
    assert all(event["reason"] == reason for event in events)
    provider.assert_called_once_with()
    provider.return_value.get_model.assert_called_with("openai/gpt-5")
    request = model.call_args.kwargs
    assert request["tools"] == [] and request["handoffs"] == []
    assert request["output_schema"] is None
    assert request["system_instructions"] == action_approvals.LLM_SYSTEM_PROMPT
    assert request["model_settings"].extra_headers == {"X-Main": "private"}
    assert request["model_settings"].extra_body["metadata"] == {"main": True}
    assert json.loads(request["input"])["authorized_targets"] == ["example.com"]


@pytest.mark.asyncio
@pytest.mark.parametrize("model_name", ["openai/gpt-5", "deepseek/deepseek-chat", "ollama/qwen3"])
async def test_llm_dedicated_provider_configuration(
    monkeypatch: pytest.MonkeyPatch, model_name: str
) -> None:
    provider, model = _fake_llm(
        monkeypatch, '{"risky":false,"category":"safe","reason":"This only reads public data."}'
    )
    judge = LlmJudge(
        _settings(model=model_name, api_key="judge-key", api_base="https://judge.test/v1")
    )
    assert await judge.evaluate({}) == (0.0, "safe", "This only reads public data.")
    provider.assert_called_once_with(api_key="judge-key", base_url="https://judge.test/v1")
    provider.return_value.get_model.assert_called_with(model_name)
    request = model.call_args.kwargs
    assert request["model_settings"].extra_headers != {"X-Main": "private"}
    assert not request["model_settings"].extra_body
    assert "api_key" not in request["model_settings"].extra_args


@pytest.mark.asyncio
async def test_llm_optional_provider_override(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _ = _fake_llm(
        monkeypatch, '{"risky":false,"category":"safe","reason":"This only reads public data."}'
    )
    await LlmJudge(_settings(model="deepseek/deepseek-chat", api_key="test-key")).evaluate({})
    provider.assert_called_once_with(api_key="test-key", base_url=None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides,expected",
    [
        ({"api_key": "judge-key"}, {"api_key": "judge-key", "base_url": None}),
        (
            {"api_base": "https://judge.test/v1"},
            {"api_key": None, "base_url": "https://judge.test/v1"},
        ),
    ],
)
async def test_llm_provider_override_with_scan_model(
    monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str], expected: dict[str, str | None]
) -> None:
    provider, model = _fake_llm(
        monkeypatch, '{"risky":false,"category":"safe","reason":"This only reads public data."}'
    )
    await LlmJudge(_settings(**overrides)).evaluate({})
    provider.assert_called_once_with(**expected)
    provider.return_value.get_model.assert_called_with("openai/gpt-5")
    assert model.call_args.kwargs["model_settings"].extra_headers != {"X-Main": "private"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "output",
    [
        "",
        "not JSON",
        "[]",
        "{}",
        '{"risky":0,"category":"safe","reason":"Read only."}',
        '{"risky":2,"category":"safe","reason":"Read only."}',
        '{"risky":NaN,"category":"safe","reason":"Read only."}',
        '{"risky":"false","category":"safe","reason":"Read only."}',
        '{"risky":null,"category":"safe","reason":"Read only."}',
        '{"risk":0,"category":"safe","reason":"Read only."}',
        '{"risky":false,"category":"unknown","reason":"Read only."}',
        '{"risky":false,"category":"safe","reason":""}',
        '{"risky":false,"category":"safe","reason":null}',
    ],
)
async def test_llm_invalid_output_retried(monkeypatch: pytest.MonkeyPatch, output: str) -> None:
    _, model = _fake_llm(
        monkeypatch,
        output,
        '{"risky":false,"category":"safe","reason":"This only reads public data."}',
    )
    sleep = AsyncMock()
    monkeypatch.setattr(asyncio, "sleep", sleep)
    guard = ActionApprovalGuard(_settings())
    assert await guard.check(_ctx(guard), "exec_command", {"cmd": "test command"}) is None
    assert model.await_count == 4
    sleep.assert_awaited_once_with(1.0)


@pytest.mark.asyncio
async def test_llm_requires_a_model(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_llm(monkeypatch)
    monkeypatch.setattr(
        action_approvals,
        "load_settings",
        lambda: Settings(llm=LlmSettings.model_validate({"model": None})),
    )
    with pytest.raises(ValueError, match="require an LLM model"):
        await LlmJudge(_settings()).evaluate({})


@pytest.mark.asyncio
@pytest.mark.parametrize("supports_reasoning", [True, False])
async def test_llm_medium_reasoning_only_when_supported(
    monkeypatch: pytest.MonkeyPatch, supports_reasoning: bool
) -> None:
    _, model = _fake_llm(
        monkeypatch, '{"risky":false,"category":"safe","reason":"This only reads public data."}'
    )

    def supports_model_reasoning(_model_name: str) -> bool:
        return supports_reasoning

    monkeypatch.setattr(inputs, "model_supports_reasoning", supports_model_reasoning)
    await LlmJudge(_settings()).evaluate({})
    reasoning = model.call_args.kwargs["model_settings"].reasoning
    assert reasoning.effort == "medium" if supports_reasoning else reasoning is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("model_name", "expected"),
    [("openrouter/vendor/model", {"reasoning": {"enabled": False}}), ("vendor/model", None)],
)
async def test_first_pass_turns_reasoning_off_on_openrouter(
    monkeypatch: pytest.MonkeyPatch, model_name: str, expected: dict[str, Any] | None
) -> None:
    _, model = _fake_llm(
        monkeypatch, '{"risky":false,"category":"safe","reason":"This only reads public data."}'
    )
    await LlmJudge(_settings(model=model_name)).evaluate({})
    first, full = (
        call.kwargs["model_settings"].extra_body or None for call in model.call_args_list
    )
    assert first == expected
    assert full is None


def _message(text: str) -> SimpleNamespace:
    return SimpleNamespace(
        output=[
            ResponseOutputMessage(
                id="judge-message",
                type="message",
                role="assistant",
                status="completed",
                content=[ResponseOutputText(type="output_text", text=text, annotations=[])],
            )
        ]
    )


_RISKY_JSON = '{"risky":true,"category":"deletes_data","reason":"Deletes a real user."}'


@pytest.mark.asyncio
async def test_first_pass_safe_skips_full_check(monkeypatch: pytest.MonkeyPatch) -> None:
    _, model = _fake_llm(monkeypatch)
    model.side_effect = [_message("Safe")]
    judge = action_approvals.LlmJudge(_settings())
    state = {"tool": "exec_command", "registered_test_objects": [{"identifier": "3007"}]}
    assert await judge.evaluate(state) == (False, "safe", "First pass found no risk.")
    assert model.await_count == 1
    first_pass_input = model.await_args_list[0].kwargs["input"]
    assert "registered_test_objects" not in first_pass_input


@pytest.mark.asyncio
@pytest.mark.parametrize("first", [_message("check"), RuntimeError("first pass down")])
async def test_first_pass_check_or_failure_runs_full_check(
    monkeypatch: pytest.MonkeyPatch, first: Any
) -> None:
    _, model = _fake_llm(monkeypatch)
    model.side_effect = [first, _message(_RISKY_JSON)]
    judge = action_approvals.LlmJudge(_settings())
    state = {"tool": "exec_command", "registered_test_objects": [{"identifier": "3007"}]}
    assert await judge.evaluate(state) == (True, "deletes_data", "Deletes a real user.")
    assert "registered_test_objects" in model.await_args_list[1].kwargs["input"]


# ============================================================================
# merged from test_agent_factory.py
# ============================================================================
"""Combined tests from: test_agent_factory_shell.py, test_agent_factory_tool_arguments.py."""

from typing import cast  # noqa: E402

from agents.sandbox.capabilities import Shell  # noqa: E402
from agents.tool import CustomTool  # noqa: E402
from security_analyzer.agent_engine.config import load_settings  # noqa: E402
from security_analyzer.agent_engine.tools.notes.tools import list_notes  # noqa: E402

from security_analyzer.agent_engine.tools.reporting.tool import list_reports  # noqa: E402

# ----------------------------------------------------------------------------
# Merged from test_agent_factory_shell.py
# Tests for the shell tool adapters in the agent factory.
# ----------------------------------------------------------------------------


@pytest.mark.parametrize("is_root", [False, True])
@pytest.mark.parametrize("pty", [False, True])
@pytest.mark.parametrize("chat_completions", [False, True])
@pytest.mark.parametrize("strict_schemas", [False, True])
def test_real_agent_shell_tools_with_approvals_enabled(
    monkeypatch: pytest.MonkeyPatch,
    is_root: bool,
    pty: bool,
    chat_completions: bool,
    strict_schemas: bool,
) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_ACTION_APPROVALS", "true")
    settings = load_settings().model_copy(update={"action_approvals": ActionApprovalSettings()})
    assert settings.action_approvals.enabled
    monkeypatch.setattr(factory, "load_settings", lambda: settings)
    agent = factory.build_riftavyr_agent_agent(
        is_root=is_root,
        chat_completions_tools=chat_completions,
        strict_tool_schemas=strict_schemas,
    )
    session = Mock()
    session.supports_pty.return_value = pty
    shell = next(capability for capability in agent.capabilities if isinstance(capability, Shell))
    shell.bind(session)
    tools = shell.tools()

    assert isinstance(tools[0], ExecCommandTool)
    assert tools[0].session is session
    assert [tool.name for tool in tools] == (
        ["exec_command", "write_stdin"] if pty else ["exec_command"]
    )
    if pty:
        assert isinstance(tools[1], WriteStdinTool)
        assert tools[1].session is session


def _capturing_exec_tool(captured: dict[str, str]) -> FunctionTool:
    async def invoke(_ctx: Any, raw_input: str) -> str:
        captured["raw_input"] = raw_input
        return "ok"

    return FunctionTool(
        name="exec_command",
        description="test tool",
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=invoke,
    )


@pytest.mark.asyncio
async def test_wrap_exec_command_defaults_shell_to_bash() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))

    result = await wrapped.on_invoke_tool(cast("Any", None), json.dumps({"cmd": "source /tmp/env"}))

    assert result == "ok"
    parsed = json.loads(captured["raw_input"])
    assert parsed["cmd"] == "source /tmp/env"
    assert parsed["shell"] == "bash"
    expected_cap = load_settings().context.tool_output_max_tokens
    assert parsed["max_output_tokens"] == expected_cap


@pytest.mark.asyncio
async def test_wrap_exec_command_preserves_smaller_explicit_output_cap() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))

    await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "echo hi", "max_output_tokens": 42})
    )

    assert json.loads(captured["raw_input"])["max_output_tokens"] == 42


@pytest.mark.asyncio
async def test_wrap_exec_command_clamps_oversized_explicit_output_cap() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))
    ceiling = load_settings().context.tool_output_max_tokens

    await wrapped.on_invoke_tool(
        cast("Any", None),
        json.dumps({"cmd": "echo hi", "max_output_tokens": ceiling * 100}),
    )

    assert json.loads(captured["raw_input"])["max_output_tokens"] == ceiling


@pytest.mark.asyncio
@pytest.mark.parametrize("shell", ["/bin/zsh", ""])
async def test_wrap_exec_command_preserves_explicit_shell(shell: str) -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_exec_tool(captured))

    await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "echo test", "shell": shell})
    )

    assert json.loads(captured["raw_input"])["shell"] == shell


def _running_exec_tool(result: str) -> FunctionTool:
    async def invoke(_ctx: Any, _raw_input: str) -> str:
        return result

    return FunctionTool(
        name="exec_command",
        description="Runs a command.",
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=invoke,
    )


_RUNNING_RESULT = (
    "Chunk ID: abc123\nWall time: 30.0012 seconds\nProcess running with session ID 7\nOutput:\n"
)


def test_wrap_exec_command_describes_the_yield_cap() -> None:
    wrapped = factory._wrap_exec_command(_running_exec_tool("ok"))

    assert wrapped.description.startswith("Runs a command. The wait for output is capped at 30 s")
    assert "cannot be read later" in wrapped.description
    assert "tty=true" in wrapped.description


@pytest.mark.asyncio
async def test_wrap_exec_command_flags_a_running_non_tty_process() -> None:
    wrapped = factory._wrap_exec_command(_running_exec_tool(_RUNNING_RESULT))

    result = await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "sleep 60; curl x", "yield_time_ms": 90000})
    )

    assert result == (
        "Chunk ID: abc123\nWall time: 30.0012 seconds\n"
        "Process running with session ID 7\nOutput:\n"
        "Note: yield_time_ms=90000 was capped at 30000 (30 s). this non-TTY process cannot be "
        "polled and its later output is lost. Rerun it in the background "
        "(`cmd > /tmp/out.log 2>&1 &`, then read the log) or with tty=true.\n"
    )


@pytest.mark.asyncio
async def test_wrap_exec_command_flags_a_running_non_tty_process_within_the_cap() -> None:
    wrapped = factory._wrap_exec_command(_running_exec_tool(_RUNNING_RESULT))

    result = await wrapped.on_invoke_tool(cast("Any", None), json.dumps({"cmd": "sleep 60"}))

    assert "Note: this non-TTY process cannot be polled" in result
    assert "was capped" not in result


@pytest.mark.asyncio
async def test_wrap_exec_command_leaves_a_running_tty_process_alone() -> None:
    wrapped = factory._wrap_exec_command(_running_exec_tool(_RUNNING_RESULT))

    result = await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "sleep 30", "tty": True})
    )

    assert result == _RUNNING_RESULT


@pytest.mark.asyncio
async def test_wrap_exec_command_leaves_an_exited_process_alone() -> None:
    exited = "Chunk ID: abc123\nWall time: 0.1 seconds\nProcess exited with code 0\nOutput:\nhi"
    wrapped = factory._wrap_exec_command(_running_exec_tool(exited))

    result = await wrapped.on_invoke_tool(cast("Any", None), json.dumps({"cmd": "echo hi"}))

    assert result == exited


@pytest.mark.asyncio
async def test_wrap_exec_command_ignores_the_running_marker_inside_command_output() -> None:
    exited = (
        "Chunk ID: abc123\nWall time: 0.2 seconds\nProcess exited with code 0\nOutput:\n"
        "Process running with session ID 7\nOutput:\n"
    )
    wrapped = factory._wrap_exec_command(_running_exec_tool(exited))

    result = await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "cat transcript.txt"})
    )

    assert result == exited


@pytest.mark.asyncio
async def test_responses_filesystem_custom_tool_output_is_bounded() -> None:
    async def invoke(_ctx: Any, _inp: str) -> str:
        return "line\n" * 50_000

    toolset = SimpleNamespace(
        read_file=CustomTool(name="read_file", description="read", on_invoke_tool=invoke)
    )
    factory._configure_filesystem_tools(toolset, chat_completions=False)

    assert isinstance(toolset.read_file, CustomTool)
    result = await toolset.read_file.on_invoke_tool(cast("Any", None), "{}")

    assert "truncated" in result
    assert len(result) < len("line\n" * 50_000)


@pytest.mark.asyncio
async def test_chat_completions_filesystem_custom_tool_becomes_function_tool() -> None:
    async def invoke(_ctx: Any, _inp: str) -> str:
        return "ok"

    toolset = SimpleNamespace(
        read_file=CustomTool(name="read_file", description="read", on_invoke_tool=invoke)
    )
    factory._configure_filesystem_tools(toolset, chat_completions=True)

    assert isinstance(toolset.read_file, FunctionTool)


def test_function_tools_are_result_bounded() -> None:
    agent = factory.build_riftavyr_agent_agent(is_root=True)
    by_name = {t.name: t for t in agent.tools}

    assert getattr(by_name["think"], "_riftavyr_bounded", False) is True


@pytest.mark.parametrize(("supports_images", "has_view_image"), [(True, True), (False, False)])
def test_view_image_is_left_out_for_text_only_models(
    supports_images: bool, has_view_image: bool
) -> None:
    agent = factory.build_riftavyr_agent_agent(is_root=True, supports_images=supports_images)
    filesystem = agent.capabilities[0]
    filesystem.bind(cast("Any", object()))

    view_image = next(tool for tool in filesystem.tools() if tool.name == "view_image")
    assert cast("FunctionTool", view_image).is_enabled is has_view_image


# ----------------------------------------------------------------------------
# Merged from test_agent_factory_tool_arguments.py
# Tests for tool-argument shape coercion in the agent factory.
# ----------------------------------------------------------------------------


def _capturing_tool(
    captured: dict[str, str], schema: dict[str, Any], name: str = "probe"
) -> FunctionTool:
    async def invoke(_ctx: Any, raw_input: str) -> str:
        captured["raw_input"] = raw_input
        return "ok"

    return FunctionTool(
        name=name,
        description="test tool",
        params_json_schema={"type": "object", "properties": schema},
        on_invoke_tool=invoke,
    )


async def _roundtrip(
    schema: dict[str, Any], payload: dict[str, Any], name: str = "probe"
) -> dict[str, Any]:
    captured: dict[str, str] = {}
    wrapped = factory._with_coerced_arguments(_capturing_tool(captured, schema, name))
    assert await wrapped.on_invoke_tool(cast("Any", None), json.dumps(payload)) == "ok"
    return cast("dict[str, Any]", json.loads(captured["raw_input"]))


_STRING = {"todos": {"type": "string"}}


@pytest.mark.asyncio
async def test_truncated_arguments_short_circuit_with_a_reissue_message() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._with_coerced_arguments(_capturing_tool(captured, _STRING))

    result = await wrapped.on_invoke_tool(cast("Any", None), '{"todos": "a, b')

    assert "not executed" in result
    assert "Re-issue the call" in result
    assert "raw_input" not in captured


_ARRAY = {"tags": {"type": "array", "items": {"type": "string"}}}
_NULLABLE_ARRAY = {
    "tags": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]}
}
_OBJECT = {"modifications": {"type": "object"}}
OVER_NESTED = '{"a":' + "[" * 100_000


@pytest.mark.asyncio
async def test_structured_value_is_encoded_for_a_string_parameter() -> None:
    parsed = await _roundtrip(_STRING, {"todos": [{"title": "Phase 1: recon"}]})

    assert parsed["todos"] == '[{"title": "Phase 1: recon"}]'


@pytest.mark.asyncio
async def test_string_parameter_keeps_an_already_encoded_value() -> None:
    parsed = await _roundtrip(_STRING, {"todos": '[{"title": "a"}]'})

    assert parsed["todos"] == '[{"title": "a"}]'


@pytest.mark.asyncio
@pytest.mark.parametrize("schema", [_ARRAY, _NULLABLE_ARRAY])
async def test_encoded_list_is_decoded_for_an_array_parameter(schema: dict[str, Any]) -> None:
    parsed = await _roundtrip(schema, {"tags": '["auth", "idor"]'})

    assert parsed["tags"] == ["auth", "idor"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value",
    [
        "auth, idor",
        "auth\nidor",
        "auth",
        "Endpoint /admin leaks user data, and session tokens never expire",
        '"auth"',
    ],
)
async def test_free_form_strings_are_never_split_into_an_array(value: str) -> None:
    parsed = await _roundtrip(_ARRAY, {"tags": value})

    assert parsed["tags"] == value


@pytest.mark.asyncio
@pytest.mark.parametrize("schema", [_ARRAY, _NULLABLE_ARRAY])
@pytest.mark.parametrize("value", ["", "   "])
async def test_empty_string_becomes_an_empty_array(schema: dict[str, Any], value: str) -> None:
    parsed = await _roundtrip(schema, {"tags": value})

    assert parsed["tags"] == []


@pytest.mark.asyncio
async def test_empty_string_becomes_an_empty_object() -> None:
    parsed = await _roundtrip(_OBJECT, {"modifications": ""})

    assert parsed["modifications"] == {}


@pytest.mark.asyncio
async def test_empty_string_for_a_string_parameter_is_untouched() -> None:
    parsed = await _roundtrip(_STRING, {"todos": ""})

    assert parsed["todos"] == ""


@pytest.mark.asyncio
async def test_encoded_mapping_is_decoded_for_an_object_parameter() -> None:
    parsed = await _roundtrip(_OBJECT, {"modifications": '{"method": "POST"}'})

    assert parsed["modifications"] == {"method": "POST"}


@pytest.mark.asyncio
async def test_a_decoded_container_of_the_wrong_kind_is_not_substituted() -> None:
    parsed = await _roundtrip(_OBJECT, {"modifications": '["POST"]'})

    assert parsed["modifications"] == '["POST"]'


@pytest.mark.asyncio
async def test_values_matching_the_schema_are_left_alone() -> None:
    parsed = await _roundtrip({**_ARRAY, **_OBJECT}, {"tags": ["auth"], "modifications": {"a": 1}})

    assert parsed == {"tags": ["auth"], "modifications": {"a": 1}}


@pytest.mark.asyncio
async def test_unknown_and_null_arguments_are_untouched() -> None:
    parsed = await _roundtrip(_NULLABLE_ARRAY, {"tags": None, "other": ["x"]})

    assert parsed == {"tags": None, "other": ["x"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("arguments", ["not json", '{"n": NaN}', OVER_NESTED])
async def test_non_object_payloads_are_reported_instead_of_invoked(arguments: str) -> None:
    captured: dict[str, str] = {}
    wrapped = factory._with_coerced_arguments(_capturing_tool(captured, _ARRAY))

    result = await wrapped.on_invoke_tool(cast("Any", None), arguments)

    assert result.startswith("probe: the tool call was not executed")
    assert "raw_input" not in captured


@pytest.mark.asyncio
async def test_coercion_is_applied_once_per_tool() -> None:
    captured: dict[str, str] = {}
    tool = factory._with_coerced_arguments(_capturing_tool(captured, _ARRAY))

    assert factory._with_coerced_arguments(tool) is tool


_NULLABLE_STRING = {"category": {"anyOf": [{"type": "string"}, {"type": "null"}]}}
_NULLABLE_CONTENT = {"content": {"anyOf": [{"type": "string"}, {"type": "null"}]}}
_NULLABLE_STRING_TYPE_LIST = {"category": {"type": ["string", "null"]}}


@pytest.mark.asyncio
@pytest.mark.parametrize("schema", [_NULLABLE_STRING, _NULLABLE_STRING_TYPE_LIST])
@pytest.mark.parametrize("value", ["null", "none", "NULL", " None ", "nil", "undefined"])
async def test_nullish_string_on_a_nullable_parameter_becomes_none(
    schema: dict[str, Any], value: str
) -> None:
    parsed = await _roundtrip(schema, {"category": value}, "list_probes")

    assert parsed["category"] is None


@pytest.mark.asyncio
async def test_nullish_string_on_a_required_parameter_is_untouched() -> None:
    schema = {"content": {"type": "string"}}
    captured: dict[str, str] = {}
    tool = _capturing_tool(captured, schema, "list_probes")
    tool.params_json_schema["required"] = ["content"]
    wrapped = factory._with_coerced_arguments(tool)

    assert await wrapped.on_invoke_tool(cast("Any", None), json.dumps({"content": "none"})) == "ok"
    assert json.loads(captured["raw_input"])["content"] == "none"


@pytest.mark.asyncio
async def test_a_parameter_absent_from_required_is_treated_as_nullable() -> None:
    captured: dict[str, str] = {}
    tool = _capturing_tool(captured, {"category": {"type": "string"}}, "list_probes")
    tool.params_json_schema["required"] = []
    wrapped = factory._with_coerced_arguments(tool)

    assert await wrapped.on_invoke_tool(cast("Any", None), json.dumps({"category": "null"})) == "ok"
    assert json.loads(captured["raw_input"])["category"] is None


@pytest.mark.asyncio
async def test_nullish_string_without_a_required_list_is_untouched() -> None:
    parsed = await _roundtrip(_STRING, {"todos": "none"}, "list_probes")

    assert parsed["todos"] == "none"


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["update_note", "create_note", "record_coverage"])
@pytest.mark.parametrize("value", ["null", "none"])
async def test_a_nullish_value_survives_on_a_tool_that_writes(name: str, value: str) -> None:
    parsed = await _roundtrip(_NULLABLE_CONTENT, {"content": value}, name)

    assert parsed["content"] == value


@pytest.mark.asyncio
async def test_nullish_looking_content_is_not_coerced() -> None:
    parsed = await _roundtrip(
        _NULLABLE_STRING, {"category": "none of the endpoints reflect input"}, "list_probes"
    )

    assert parsed["category"] == "none of the endpoints reflect input"


@pytest.mark.asyncio
async def test_empty_string_on_a_nullable_string_parameter_is_untouched() -> None:
    parsed = await _roundtrip(_NULLABLE_STRING, {"category": ""})

    assert parsed["category"] == ""


@pytest.mark.asyncio
async def test_nullish_string_on_a_nullable_array_parameter_becomes_none() -> None:
    parsed = await _roundtrip(_NULLABLE_ARRAY, {"tags": "null"}, "list_probes")

    assert parsed["tags"] is None


def test_real_tool_schemas_declare_optional_filters_as_nullable() -> None:
    for tool, params in ((list_notes, ("category", "search")), (list_reports, ("target",))):
        schema = tool.params_json_schema
        for param in params:
            assert factory._is_nullable(param, schema["properties"][param], schema)


# ============================================================================
# merged from test_coverage_tool__dedupe.py
# ============================================================================
import pytest as _merge_pytest  # noqa: E402

# ============================================================================
# merged from test_coverage_tool.py
# ============================================================================
"""Tests for the scan coverage ledger."""


from concurrent.futures import ThreadPoolExecutor  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402

import pytest  # noqa: E402

from security_analyzer.agent_engine.tools.coverage.tools import (  # noqa: E402
    _list_impl,
    _record_impl,
    _update_impl,
    get_coverage_entries,
    hydrate_coverage_from_disk,
    outcome_counts,
)

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=False)
def coverage_store(tmp_path: Path) -> Path:
    hydrate_coverage_from_disk(tmp_path)
    return tmp_path


def _record(**overrides: str) -> dict[str, Any]:
    kwargs = {
        "surface": "POST /api/orders/{id}",
        "risk_area": "object-level authorization",
        "outcome": "no_issue_found",
        "evidence": "Tested with two tenants; both received 403.",
        "agent_id": "agent-1",
        "agent_name": "authz-tester",
    }
    kwargs.update(overrides)
    return _record_impl(**kwargs)


@_merge_pytest.mark.usefixtures('coverage_store')
def test_record_persists_entry(coverage_store: Path) -> None:
    result = _record()
    assert result["success"] is True

    entries = get_coverage_entries()
    assert len(entries) == 1
    assert entries[0]["surface"] == "POST /api/orders/{id}"
    assert entries[0]["outcome"] == "no_issue_found"
    assert entries[0]["agent_name"] == "authz-tester"
    assert (coverage_store / "coverage.json").exists()


@_merge_pytest.mark.usefixtures('coverage_store')
def test_record_normalizes_outcome() -> None:
    assert _record(outcome="Needs Follow-Up")["success"] is True
    assert get_coverage_entries()[0]["outcome"] == "needs_follow_up"


@_merge_pytest.mark.usefixtures('coverage_store')
def test_record_rejects_unknown_outcome() -> None:
    result = _record(outcome="looks fine")
    assert result["success"] is False
    assert any("Invalid outcome" in e for e in result["errors"])
    assert not get_coverage_entries()


@_merge_pytest.mark.usefixtures('coverage_store')
def test_record_requires_surface_and_risk_area() -> None:
    result = _record(surface="  ", risk_area="")
    assert result["success"] is False
    joined = " ".join(result["errors"])
    assert "surface" in joined
    assert "risk_area" in joined


@_merge_pytest.mark.usefixtures('coverage_store')
@pytest.mark.parametrize("outcome", ["ruled_out", "not_applicable", "needs_follow_up"])
def test_evidence_required_for_asserted_outcomes(outcome: str) -> None:
    result = _record(outcome=outcome, evidence="   ")
    assert result["success"] is False
    assert any("evidence is required" in e for e in result["errors"])


@_merge_pytest.mark.usefixtures('coverage_store')
def test_evidence_optional_for_reported() -> None:
    assert _record(outcome="reported", evidence="")["success"] is True


@_merge_pytest.mark.usefixtures('coverage_store')
def test_outcome_counts_and_filtering() -> None:
    _record(surface="/login", outcome="reported", evidence="")
    _record(surface="/search", outcome="no_issue_found")
    _record(surface="/upload", outcome="needs_follow_up", evidence="No credentials to test.")

    assert outcome_counts() == {"reported": 1, "no_issue_found": 1, "needs_follow_up": 1}

    listed = _list_impl(outcome="needs_follow_up", surface=None, caller_agent_id="agent-1")
    assert listed["filtered_count"] == 1
    assert listed["entries"][0]["surface"] == "/upload"
    assert listed["entries"][0]["by_you"] is True

    by_surface = _list_impl(outcome=None, surface="sea", caller_agent_id=None)
    assert by_surface["filtered_count"] == 1
    assert by_surface["entries"][0]["surface"] == "/search"


@_merge_pytest.mark.usefixtures('coverage_store')
def test_list_rejects_unknown_outcome_filter() -> None:
    result = _list_impl(outcome="bogus", surface=None, caller_agent_id=None)
    assert result["success"] is False


@_merge_pytest.mark.usefixtures('coverage_store')
def test_hydrate_reloads_from_disk(coverage_store: Path) -> None:
    _record()
    hydrate_coverage_from_disk(coverage_store)
    entries = get_coverage_entries()
    assert len(entries) == 1
    assert entries[0]["risk_area"] == "object-level authorization"


def _update(entry_id: str, **overrides: str) -> dict[str, Any]:
    kwargs = {
        "entry_id": entry_id,
        "outcome": "reported",
        "evidence": "Got staging credentials and confirmed the IDOR.",
        "agent_id": "agent-2",
        "agent_name": "followup-tester",
    }
    kwargs.update(overrides)
    return _update_impl(**kwargs)


@_merge_pytest.mark.usefixtures('coverage_store')
def test_update_moves_outcome_and_keeps_history() -> None:
    recorded = _record(outcome="needs_follow_up", evidence="No credentials to test.")
    entry_id = str(recorded["entry_id"])

    result = _update(entry_id)

    assert result["success"] is True
    assert result["previous_outcome"] == "needs_follow_up"
    assert result["outcome"] == "reported"

    entries = get_coverage_entries()
    assert len(entries) == 1, "update must not create a parallel entry"
    entry = entries[0]
    assert entry["outcome"] == "reported"
    assert entry["agent_name"] == "followup-tester"
    assert entry["history"] == [
        {
            "outcome": "needs_follow_up",
            "recorded_at": entry["created_at"],
            "evidence": "No credentials to test.",
            "agent_name": "authz-tester",
        }
    ]
    assert outcome_counts() == {"reported": 1}


@_merge_pytest.mark.usefixtures('coverage_store')
def test_update_can_reopen_a_closed_entry() -> None:
    recorded = _record(outcome="ruled_out", evidence="Guard at auth.py:40 covers the path.")
    entry_id = str(recorded["entry_id"])

    _update(
        entry_id,
        outcome="needs_follow_up",
        evidence="The guard is skipped on the /v2 alias; reachability unproven.",
    )

    assert outcome_counts() == {"needs_follow_up": 1}
    listed = _list_impl(outcome=None, surface=None, caller_agent_id=None)
    assert listed["entries"][0]["previous_outcomes"] == ["ruled_out"]


@_merge_pytest.mark.usefixtures('coverage_store')
def test_update_enforces_evidence_for_closing_outcomes() -> None:
    entry_id = str(_record(outcome="needs_follow_up", evidence="unknown")["entry_id"])

    result = _update(entry_id, outcome="ruled_out", evidence="  ")

    assert result["success"] is False
    assert get_coverage_entries()[0]["outcome"] == "needs_follow_up"


@_merge_pytest.mark.usefixtures('coverage_store')
def test_update_rejects_unknown_entry() -> None:
    result = _update("nope")
    assert result["success"] is False
    assert "list_coverage" in str(result["error"])


@_merge_pytest.mark.usefixtures('coverage_store')
def test_update_persists_to_disk(coverage_store: Path) -> None:
    entry_id = str(_record(outcome="needs_follow_up", evidence="No creds.")["entry_id"])
    _update(entry_id)

    hydrate_coverage_from_disk(coverage_store)

    entry = get_coverage_entries()[0]
    assert entry["outcome"] == "reported"
    assert len(entry["history"]) == 1


@_merge_pytest.mark.usefixtures('coverage_store')
def test_recording_a_duplicate_surface_is_refused_with_the_existing_id() -> None:
    first = _record_impl(
        surface="/api/invoices",
        risk_area="IDOR",
        outcome="needs_follow_up",
        evidence="No second tenant account to test cross-tenant reads with.",
        agent_id="a1",
        agent_name="Recon",
    )

    duplicate = _record_impl(
        surface="  /API/Invoices ",
        risk_area="idor",
        outcome="reported",
        evidence="Cross-tenant read confirmed.",
        agent_id="a2",
        agent_name="Authz",
    )

    assert duplicate["success"] is False
    assert duplicate["existing_entry_id"] == first["entry_id"]
    assert duplicate["existing_outcome"] == "needs_follow_up"
    assert "update_coverage" in duplicate["error"]
    assert len(get_coverage_entries()) == 1


@_merge_pytest.mark.usefixtures('coverage_store')
def test_a_different_risk_area_on_one_surface_is_still_its_own_entry() -> None:
    _record_impl(
        surface="/api/invoices",
        risk_area="IDOR",
        outcome="no_issue_found",
        evidence="Tenant id read from the session.",
        agent_id="a1",
        agent_name="Authz",
    )
    second = _record_impl(
        surface="/api/invoices",
        risk_area="SQL injection",
        outcome="no_issue_found",
        evidence="Parameterized throughout.",
        agent_id="a1",
        agent_name="Injection",
    )

    assert second["success"] is True
    assert len(get_coverage_entries()) == 2


@_merge_pytest.mark.usefixtures('coverage_store')
def test_concurrent_records_of_one_surface_yield_a_single_row() -> None:
    """Duplicate detection and insertion must be one critical section.

    Two agents recording the same surface at the same moment would otherwise
    both pass the "no duplicate" check, and the report would show a stale
    conclusion beside its replacement — the exact outcome the rejection exists
    to prevent.
    """
    barrier = threading.Barrier(8)

    def attempt(index: int) -> dict[str, Any]:
        barrier.wait()
        return _record(agent_id=f"agent-{index}", agent_name=f"tester-{index}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))

    assert sum(1 for result in results if result["success"]) == 1
    assert len(get_coverage_entries()) == 1


@_merge_pytest.mark.usefixtures('coverage_store')
def test_concurrent_records_all_survive_persistence(coverage_store: Path) -> None:
    """A writer holding an older snapshot must not win the rename.

    If it did, the mirror would come back short on resume and coverage
    recorded before a crash would silently disappear from the report.
    """
    barrier = threading.Barrier(8)

    def attempt(index: int) -> dict[str, Any]:
        barrier.wait()
        return _record(surface=f"GET /api/resource/{index}", agent_id=f"agent-{index}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(attempt, range(8)))

    persisted = json.loads((coverage_store / "coverage.json").read_text(encoding="utf-8"))
    assert len(persisted) == 8
    hydrate_coverage_from_disk(coverage_store)
    assert len(get_coverage_entries()) == 8


# ============================================================================
# merged from test_dedupe.py
# ============================================================================
"""Combined tests from: test_dedupe_model.py, test_dedupe_decisions.py."""

from unittest.mock import AsyncMock  # noqa: E402

from agents.items import ModelResponse  # noqa: E402
from agents.usage import Usage  # noqa: E402
from security_analyzer.agent_engine.config import loader  # noqa: E402
from security_analyzer.agent_engine.config.settings import DedupeSettings  # noqa: E402
from security_analyzer.agent_engine.report.dedupe import _dedupe_model_settings, resolve_dedupe_model  # noqa: E402

from security_analyzer.agent_engine.report import dedupe  # noqa: E402
from security_analyzer.agent_engine.report.state import ReportState, get_global_report_state, set_global_report_state  # noqa: E402
from security_analyzer.agent_engine.tools.reporting.tool import _do_create  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path as Path__m2


# ----------------------------------------------------------------------------
# Merged from test_dedupe_model.py
# Tests for the dedicated deduplication model configuration.
# ----------------------------------------------------------------------------


def _unwrap(model: object) -> object:
    while hasattr(model, "_inner"):
        model = model._inner
    return model


@pytest.mark.parametrize("managed", [True, False])
def test_dedupe_key_bound_to_model_client_not_global_env(monkeypatch, managed) -> None:
    from ai_agent.engine.agent_engine.config import qito_model
    monkeypatch.setattr(qito_model, "qito_ai_enabled", lambda: managed)
    dedupe = DedupeSettings(RIFTAVYR_AGENT_DEDUPE_MODEL="deepseek/cheap", DEDUPE_LLM_API_KEY="dedupe-key")
    model = _unwrap(resolve_dedupe_model(dedupe, "deepseek/cheap"))
    if managed:
        assert isinstance(model, qito_model.QitoBackedModel)
        assert not hasattr(model, "api_key") and not hasattr(model, "_client")
        assert "dedupe-key" not in repr(vars(model))
        assert "dedupe.example" not in repr(vars(model))
        return
    # The key is bound to the dedupe model's own client, so a shared-provider
    # main key can't clobber it (and vice versa) through the process globals —
    # and it never rides on the request, where every model implementation's own
    # api_key kwarg would collide with it.
    assert model.api_key == "dedupe-key"  # type: ignore[attr-defined]


def test_dedupe_settings_carry_no_request_credentials() -> None:
    dedupe = DedupeSettings(
        RIFTAVYR_AGENT_DEDUPE_MODEL="deepseek/cheap",
        DEDUPE_LLM_API_KEY="dedupe-key",
        DEDUPE_LLM_API_BASE="https://dedupe.example/v1",
    )
    settings = _dedupe_model_settings(dedupe, "deepseek/cheap", 300)
    assert "api_key" not in (settings.extra_args or {})
    assert "api_base" not in (settings.extra_args or {})


@pytest.mark.parametrize("managed", [True, False])
def test_dedupe_endpoint_bound_to_model_client(monkeypatch, managed) -> None:
    from ai_agent.engine.agent_engine.config import qito_model
    monkeypatch.setattr(qito_model, "qito_ai_enabled", lambda: managed)
    dedupe = DedupeSettings(
        RIFTAVYR_AGENT_DEDUPE_MODEL="openai/cheap",
        DEDUPE_LLM_API_KEY="dedupe-key",
        DEDUPE_LLM_API_BASE="https://dedupe.example/v1",
    )
    model = _unwrap(resolve_dedupe_model(dedupe, "openai/cheap"))
    if managed:
        assert isinstance(model, qito_model.QitoBackedModel)
        assert not hasattr(model, "api_key") and not hasattr(model, "_client")
        assert "dedupe-key" not in repr(vars(model))
        assert "dedupe.example" not in repr(vars(model))
        return
    client = model._client  # type: ignore[attr-defined]
    assert client.api_key == "dedupe-key"
    assert str(client.base_url).startswith("https://dedupe.example/v1")


@pytest.mark.parametrize("managed", [True, False])
def test_dedupe_without_credentials_uses_default_provider(monkeypatch, managed) -> None:
    from ai_agent.engine.agent_engine.config import qito_model
    monkeypatch.setattr(qito_model, "qito_ai_enabled", lambda: managed)
    dedupe = DedupeSettings(RIFTAVYR_AGENT_DEDUPE_MODEL="deepseek/cheap")
    model = _unwrap(resolve_dedupe_model(dedupe, "deepseek/cheap"))
    if managed:
        assert isinstance(model, qito_model.QitoBackedModel)
        assert not hasattr(model, "api_key") and not hasattr(model, "_client")
        assert "dedupe-key" not in repr(vars(model))
        assert "dedupe.example" not in repr(vars(model))
        return
    assert model.api_key is None  # type: ignore[attr-defined]


def test_dedicated_dedupe_model_uses_own_headers_not_main() -> None:
    dedupe = DedupeSettings(
        RIFTAVYR_AGENT_DEDUPE_MODEL="deepseek/cheap",
        DEDUPE_LLM_EXTRA_HEADERS={"X-Dedupe": "yes"},
    )
    settings = _dedupe_model_settings(dedupe, "deepseek/cheap", 300)
    assert settings.extra_headers == {"X-Dedupe": "yes"}


def test_dedicated_dedupe_model_gets_no_main_headers_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_EXTRA_HEADERS", json.dumps({"X-Main": "secret"}))
    loader._cached = None
    try:
        dedupe = DedupeSettings(RIFTAVYR_AGENT_DEDUPE_MODEL="deepseek/cheap")
        settings = _dedupe_model_settings(dedupe, "deepseek/cheap", 300)
        assert settings.extra_headers is None
    finally:
        loader._cached = None


def test_fallback_dedupe_inherits_main_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_EXTRA_HEADERS", json.dumps({"X-Main": "svc"}))
    loader._cached = None
    try:
        settings = _dedupe_model_settings(DedupeSettings(), "openai/main-model", 300)
        assert settings.extra_headers == {"X-Main": "svc"}
    finally:
        loader._cached = None


def test_dedupe_defaults_are_empty() -> None:
    settings = DedupeSettings()
    assert settings.model is None
    assert settings.reasoning_effort is None
    assert settings.api_key is None


def test_dedupe_model_read_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_DEDUPE_MODEL", "deepseek/deepseek-v4-flash")
    monkeypatch.setenv("RIFTAVYR_AGENT_DEDUPE_REASONING_EFFORT", "low")

    settings = DedupeSettings()

    assert settings.model == "deepseek/deepseek-v4-flash"
    assert settings.reasoning_effort == "low"


def test_config_file_loads_dedupe_model(
    tmp_path: Path__m2,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in (
        "RIFTAVYR_AGENT_LLM",
        "LLM_API_KEY",
        "OPENAI_API_KEY",
        "LLM_API_BASE",
        "RIFTAVYR_AGENT_DEDUPE_MODEL",
        "RIFTAVYR_AGENT_DEDUPE_REASONING_EFFORT",
    ):
        monkeypatch.delenv(key, raising=False)
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {
                "env": {
                    "RIFTAVYR_AGENT_LLM": "openai/root",
                    "RIFTAVYR_AGENT_DEDUPE_MODEL": "deepseek/cheap",
                    "RIFTAVYR_AGENT_DEDUPE_REASONING_EFFORT": "minimal",
                }
            }
        ),
        encoding="utf-8",
    )
    loader._cached = None
    loader._override = path
    try:
        settings = loader.load_settings()
    finally:
        loader._cached = None
        loader._override = None

    assert settings.dedupe.model == "deepseek/cheap"
    assert settings.dedupe.reasoning_effort == "minimal"
    # Main model stays independent of the dedupe override.
    assert settings.llm.model == "openai/root"


def test_dedicated_dedupe_model_uses_own_body_fields_not_main(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_EXTRA_BODY", json.dumps({"safety_identifier": "main"}))
    loader._cached = None
    try:
        dedupe = DedupeSettings(
            RIFTAVYR_AGENT_DEDUPE_MODEL="deepseek/cheap",
            DEDUPE_LLM_EXTRA_BODY={"service_tier": "flex"},
        )
        settings = _dedupe_model_settings(dedupe, "deepseek/cheap", 300)
        assert settings.extra_body == {"service_tier": "flex"}
    finally:
        loader._cached = None


def test_dedicated_dedupe_model_gets_no_main_body_fields_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_EXTRA_BODY", json.dumps({"safety_identifier": "main"}))
    loader._cached = None
    try:
        dedupe = DedupeSettings(RIFTAVYR_AGENT_DEDUPE_MODEL="deepseek/cheap")
        settings = _dedupe_model_settings(dedupe, "deepseek/cheap", 300)
        assert settings.extra_body is None
    finally:
        loader._cached = None


def test_fallback_dedupe_inherits_main_body_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_EXTRA_BODY", json.dumps({"safety_identifier": "main"}))
    loader._cached = None
    try:
        settings = _dedupe_model_settings(DedupeSettings(), "openai/main-model", 300)
        assert settings.extra_body == {"safety_identifier": "main"}
    finally:
        loader._cached = None


# ----------------------------------------------------------------------------
# Merged from test_dedupe_decisions.py
# Only validated model decisions may suppress a finding.
# ----------------------------------------------------------------------------


@pytest.fixture
def report_state(tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    previous = get_global_report_state()
    state = ReportState(run_name="dedupe-decisions")
    set_global_report_state(state)
    state.add_vulnerability_report(title="Existing finding", severity="low")
    try:
        yield state
    finally:
        set_global_report_state(previous)


def _mock_judge(monkeypatch: pytest.MonkeyPatch, decision: dict[str, Any]) -> AsyncMock:
    settings = loader.load_settings().model_copy(deep=True)
    settings.llm.model = "openai/synthetic-model"
    model = AsyncMock()
    model.get_response.return_value = ModelResponse(
        output=[
            ResponseOutputMessage(
                id="msg_synthetic",
                type="message",
                role="assistant",
                status="completed",
                content=[
                    ResponseOutputText(
                        type="output_text",
                        annotations=[],
                        text=json.dumps({"confidence": 0.95, "reason": "Synthetic", **decision}),
                    )
                ],
            )
        ],
        usage=Usage(),
        response_id="synthetic",
    )
    monkeypatch.setattr(dedupe, "load_settings", lambda: settings)
    monkeypatch.setattr(dedupe, "configure_sdk_model_defaults", lambda _: None)
    monkeypatch.setattr(dedupe, "resolve_dedupe_model", lambda *_: model)
    return model


async def _file_finding() -> dict[str, Any]:
    return await _do_create(
        title="New finding",
        description="The endpoint reflects unencoded input.",
        impact="The reflected script executes in a victim's browser.",
        target="https://example.invalid",
        technical_analysis="Input is interpolated into HTML without encoding.",
        poc_description="Open the endpoint with the reflected parameter.",
        poc_script_code="print('synthetic reproduction')",
        remediation_steps="Encode output for its HTML context.",
        evidence="The synthetic response contains the unencoded parameter.",
        assumptions="A victim follows the crafted link.",
        counterevidence="No encoding or content security policy is present.",
        confidence="high",
        severity_change_conditions="A strict content security policy would lower the impact.",
        fix_effort="low",
        cvss_breakdown={
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "R",
            "scope": "U",
            "confidentiality": "L",
            "integrity": "L",
            "availability": "N",
        },
        endpoint="/search",
        method="GET",
        cve=None,
        cwe="CWE-79",
        code_locations=None,
    )


@pytest.mark.parametrize("value", ["false", "true", 0, 1, None, [], {}])
def test_dedupe_parser_requires_a_boolean(value: Any) -> None:
    with pytest.raises(TypeError, match="is_duplicate"):
        dedupe._parse_dedupe_response(json.dumps({"is_duplicate": value}))


@pytest.mark.parametrize(
    "decision",
    [
        {"is_duplicate": "false", "duplicate_id": "vuln-0001"},
        {"is_duplicate": "true", "duplicate_id": "vuln-0001"},
        {"is_duplicate": 1, "duplicate_id": "vuln-0001"},
        {"is_duplicate": True, "duplicate_id": "vuln-9999"},
        {"is_duplicate": True, "duplicate_id": ""},
        {"is_duplicate": True, "duplicate_id": None},
        {"is_duplicate": True, "duplicate_id": ["vuln-0001"]},
        {"is_duplicate": True},
    ],
)
async def test_invalid_dedupe_decision_does_not_suppress_finding(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch, decision: dict[str, Any]
) -> None:
    model = _mock_judge(monkeypatch, decision)

    result = await _file_finding()

    assert result["success"] is True
    model.get_response.assert_awaited_once()
    saved = json.loads((report_state.get_run_dir() / "vulnerabilities.json").read_text())
    assert [report["title"] for report in saved] == ["Existing finding", "New finding"]
    assert (report_state.get_run_dir() / "vulnerabilities" / "vuln-0002.md").is_file()


@pytest.mark.parametrize("is_duplicate", [False, True])
async def test_valid_dedupe_decisions_keep_their_meaning(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch, is_duplicate: bool
) -> None:
    # An extraneous ID must not turn a valid false decision into a duplicate.
    _mock_judge(monkeypatch, {"is_duplicate": is_duplicate, "duplicate_id": "vuln-0001"})

    result = await _file_finding()

    assert result["success"] is not is_duplicate
    saved = json.loads((report_state.get_run_dir() / "vulnerabilities.json").read_text())
    assert len(saved) == (1 if is_duplicate else 2)
    if is_duplicate:
        assert result["duplicate_of"] == "vuln-0001"


async def test_dedupe_id_is_matched_without_truncation(monkeypatch: pytest.MonkeyPatch) -> None:
    existing_id = "x" * 64
    _mock_judge(monkeypatch, {"is_duplicate": True, "duplicate_id": existing_id + "-unknown"})

    result = await dedupe.check_duplicate(
        {"title": "New finding"}, [{"id": existing_id, "title": "Existing finding"}]
    )

    assert result["is_duplicate"] is False
    assert "error" in result


# ============================================================================
# merged from test_hooks__inputs.py
# ============================================================================
# ============================================================================
# merged from test_hooks.py
# ============================================================================
"""Tests for budget enforcement in ReportUsageHooks."""


from typing import TYPE_CHECKING  # noqa: E402
from unittest.mock import MagicMock, patch  # noqa: E402

import pytest  # noqa: E402
from security_analyzer.agent_engine.core.hooks import (  # noqa: E402
    BudgetExceededError,
    ReportUsageHooks,
    recomputed_budget_flags,
)

if TYPE_CHECKING:
    from pathlib import Path


def _make_hooks(max_budget: float | None) -> ReportUsageHooks:
    return ReportUsageHooks(model="test-model", max_budget_usd=max_budget)


def _make_report_state(cost: float) -> MagicMock:
    state = MagicMock()
    state.get_total_llm_cost.return_value = cost
    state.record_sdk_usage = MagicMock()
    return state


def _make_context(agent_id: str = "test-agent", parent_id: str | None = None) -> MagicMock:
    ctx: MagicMock = MagicMock()
    ctx.context = {"agent_id": agent_id, "parent_id": parent_id}
    return ctx


def _make_warn_context(
    *,
    requests: int,
    parent_id: str | None = None,
    agent_id: str = "test-agent",
) -> MagicMock:
    ctx: MagicMock = MagicMock()
    ctx.context = {"agent_id": agent_id, "parent_id": parent_id}
    ctx.usage = MagicMock()
    ctx.usage.requests = requests
    return ctx


@pytest.mark.asyncio
async def test_no_budget_never_raises() -> None:
    hooks = _make_hooks(None)
    state = _make_report_state(9999.0)
    with patch("security_analyzer.agent_engine.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())


def test_budget_exceeded_error_is_runtime_error() -> None:
    err = BudgetExceededError("test")
    assert isinstance(err, RuntimeError)


def test_non_positive_max_turns_rejected() -> None:
    with pytest.raises(ValueError, match="positive integer"):
        ReportUsageHooks(model="test-model", max_turns=0)


@pytest.mark.asyncio
async def test_no_turn_warning_below_first_band() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    await hooks.on_llm_start(_make_warn_context(requests=68), MagicMock(), None, items)
    assert items == []


@pytest.mark.asyncio
async def test_turn_warning_notice_band() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    await hooks.on_llm_start(_make_warn_context(requests=69), MagicMock(), None, items)
    assert len(items) == 1
    content = items[0]["content"]
    assert "[NOTICE]" in content
    assert "finish_scan" in content


@pytest.mark.asyncio
async def test_turn_warning_escalates_and_names_subagent_tool() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    await hooks.on_llm_start(
        _make_warn_context(requests=95, parent_id="root-1"), MagicMock(), None, items
    )
    assert len(items) == 1
    content = items[0]["content"]
    assert "[CRITICAL]" in content
    assert "agent_finish" in content


@pytest.mark.asyncio
async def test_turn_warning_root_directive_distinct_from_subagent() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)

    root_items: list[Any] = []
    await hooks.on_llm_start(
        _make_warn_context(requests=85, parent_id=None), MagicMock(), None, root_items
    )
    root = root_items[0]["content"]

    sub_items: list[Any] = []
    await hooks.on_llm_start(
        _make_warn_context(requests=85, parent_id="root-1"), MagicMock(), None, sub_items
    )
    sub = sub_items[0]["content"]

    assert root != sub
    assert "root agent" in root
    assert "finish_scan" in root
    assert "agent_finish" not in root
    assert "whole scan" in root
    assert "sub-agent" in sub
    assert "agent_finish" in sub
    assert "finish_scan" not in sub
    assert "confirmed" in sub


@pytest.mark.asyncio
async def test_root_directive_names_the_coordinators_finish_tool() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    coordinator = AgentCoordinator()
    coordinator.root_finish_tool = "finish_pr_review"
    ctx = _make_warn_context(requests=85, parent_id=None)
    ctx.context["coordinator"] = coordinator

    items: list[Any] = []
    await hooks.on_llm_start(ctx, MagicMock(), None, items)

    assert "finish_pr_review" in items[0]["content"]
    assert "finish_scan" not in items[0]["content"]


@pytest.mark.parametrize("parent_id", [None, "root-1"])
@pytest.mark.asyncio
async def test_turn_warning_directive_escalates_per_stage(parent_id: str | None) -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    contents: dict[str, str] = {}
    for label, requests in (("notice", 69), ("urgent", 85), ("critical", 95)):
        items: list[Any] = []
        await hooks.on_llm_start(
            _make_warn_context(requests=requests, parent_id=parent_id), MagicMock(), None, items
        )
        contents[label] = items[0]["content"]

    assert len({contents["notice"], contents["urgent"], contents["critical"]}) == 3
    assert "[NOTICE]" in contents["notice"] and "begin planning" in contents["notice"]
    assert "[URGENT]" in contents["urgent"] and "prioritize" in contents["urgent"]
    assert "[CRITICAL]" in contents["critical"] and "STOP" in contents["critical"]


@pytest.mark.asyncio
async def test_no_turn_warning_when_max_turns_unset() -> None:
    hooks = ReportUsageHooks(model="test-model")
    items: list[Any] = []
    await hooks.on_llm_start(_make_warn_context(requests=999), MagicMock(), None, items)
    assert items == []


def _make_interactive_hooks(max_budget: float | None) -> ReportUsageHooks:
    return ReportUsageHooks(model="test-model", max_budget_usd=max_budget, interactive=True)


@pytest.mark.parametrize(
    ("cost", "max_budget", "interactive", "expected"),
    [
        (0.0, None, False, (False, False)),
        (100.0, None, False, (False, False)),
        (5.0, 10.0, False, (False, False)),
        (9.0, 10.0, False, (False, True)),
        (10.0, 10.0, False, (True, True)),
        (10.0, 20.0, False, (False, False)),
        (10.0, 10.0, True, (False, False)),
    ],
)
def test_recomputed_budget_flags(
    cost: float,
    max_budget: float | None,
    interactive: bool,
    expected: tuple[bool, bool],
) -> None:
    assert recomputed_budget_flags(cost, max_budget, interactive=interactive) == expected


@pytest.mark.asyncio
async def test_turn_limit_warns_ten_before_and_repeats_past_it() -> None:
    hooks = ReportUsageHooks(model="test-model")
    noticed = []
    for requests in range(40):
        ctx = _make_warn_context(requests=requests, parent_id="root-1")
        ctx.context["turn_limit"] = 25
        items: list[Any] = []
        await hooks.on_llm_start(ctx, MagicMock(), None, items)
        if items:
            noticed.append((requests + 1, items[0]["content"]))

    assert [turn for turn, _ in noticed] == [15, 25, 30, 35, 40]
    assert "15 of your 25-turn limit" in noticed[0][1]
    assert "past your 25-turn limit" in noticed[1][1]


@pytest.mark.asyncio
async def test_turn_notices_name_the_subagents_own_finish_tool() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    for requests in (14, 95):
        ctx = _make_warn_context(requests=requests, parent_id="root-1")
        ctx.context.update(turn_limit=25, finish_tool="validator_finish")
        items: list[Any] = []
        await hooks.on_llm_start(ctx, MagicMock(), None, items)
        assert "validator_finish" in items[-1]["content"]
        assert "agent_finish" not in items[-1]["content"]


@pytest.mark.asyncio
async def test_no_turn_limit_no_notice() -> None:
    hooks = ReportUsageHooks(model="test-model")
    items: list[Any] = []
    await hooks.on_llm_start(
        _make_warn_context(requests=14, parent_id="root-1"), MagicMock(), None, items
    )
    assert items == []


# ============================================================================
# merged from test_inputs.py
# ============================================================================
"""Tests for pure input builders in security_analyzer.agent_engine.core.inputs."""


from itertools import pairwise  # noqa: E402

import litellm  # noqa: E402
from security_analyzer.agent_engine.core.inputs import (  # noqa: E402
    build_root_task,
    build_scan_targets,
    build_scope_context,
    child_initial_input,
    make_model_settings,
)


def _child_kwargs(parent_history: list[Any]) -> dict[str, Any]:
    return {
        "name": "scout",
        "child_id": "agent-2",
        "parent_id": "agent-1",
        "task": "Audit the login flow.",
        "parent_history": parent_history,
    }


def test_child_initial_input_single_message_without_history() -> None:
    result = child_initial_input(**_child_kwargs([]))

    assert len(result) == 1
    assert result[0]["role"] == "user"
    content = result[0]["content"]
    assert "agent scout (agent-2)" in content
    assert "Audit the login flow." in content
    assert "Inherited context" not in content


def test_child_initial_input_names_the_finish_tool() -> None:
    assert "Call agent_finish" in child_initial_input(**_child_kwargs([]))[0]["content"]
    content = child_initial_input(**_child_kwargs([]), finish_tool="validator_finish")[0]["content"]
    assert "Call validator_finish" in content


def test_child_initial_input_single_message_with_history() -> None:
    history = [{"role": "assistant", "content": "previous work"}]
    result = child_initial_input(**_child_kwargs(history))

    assert len(result) == 1
    assert result[0]["role"] == "user"
    content = result[0]["content"]
    assert "Inherited context from parent" in content
    assert "previous work" in content
    assert "agent scout (agent-2)" in content
    assert "Audit the login flow." in content


@pytest.mark.parametrize(
    "parent_history",
    [[], [{"role": "assistant", "content": "previous work"}]],
)
def test_child_initial_input_no_consecutive_same_role(parent_history: list[Any]) -> None:
    result = child_initial_input(**_child_kwargs(parent_history))

    roles = [msg["role"] for msg in result]
    assert all(prev != nxt for prev, nxt in pairwise(roles))


def _cache_points(model_name: str) -> Any:
    extra = make_model_settings(None, model_name=model_name).extra_args or {}
    return extra.get("cache_control_injection_points")


def test_make_model_settings_enables_prompt_cache_for_bedrock_claude() -> None:
    assert _cache_points("bedrock/global.anthropic.claude-opus-4-8") == [
        {"location": "message", "role": "system"},
        {"location": "message", "index": -1},
    ]


@pytest.mark.parametrize(
    "model_name",
    [
        "anthropic/claude-sonnet-4-5",
        "openrouter/anthropic/claude-3.5-sonnet",
        "vertex_ai/claude-sonnet-4-5",
    ],
)
def test_make_model_settings_enables_prompt_cache_for_non_bedrock_claude(model_name: str) -> None:
    assert _cache_points(model_name) == [
        {"location": "message", "role": "system"},
        {"location": "message", "index": -1},
    ]


@pytest.mark.parametrize(
    "model_name",
    ["claude-sonnet-4-5", "openai/claude-sonnet-4-5", "any-llm/anthropic/claude-sonnet-4-5"],
)
def test_no_prompt_cache_for_claude_off_the_litellm_route(model_name: str) -> None:
    # These names are served by SDK clients that raise TypeError on LiteLLM-only
    # request kwargs — e.g. a gateway in front of Claude reached with a bare name.
    assert _cache_points(model_name) is None


def test_tool_config_point_not_leaked_to_non_bedrock_claude() -> None:
    # LiteLLM only consumes tool_config on Bedrock; elsewhere it leaks onto the
    # wire and native Anthropic 400s.
    for model in ("anthropic/claude-sonnet-4-5", "openrouter/anthropic/claude-3.5-sonnet"):
        points = _cache_points(model) or []
        assert all(p.get("location") != "tool_config" for p in points)


def test_prompt_cache_can_be_disabled() -> None:
    assert (
        make_model_settings(
            None, model_name="anthropic/claude-sonnet-4-5", prompt_cache=False
        ).extra_args
        is None
    )


@pytest.mark.parametrize("model_name", ["gpt-5", "vertex_ai/gemini-2.5-pro", "openai/o3"])
def test_make_model_settings_no_prompt_cache_for_non_claude(model_name: str) -> None:
    assert make_model_settings(None, model_name=model_name).extra_args is None


def test_no_prompt_cache_for_unmapped_bedrock_claude_model(monkeypatch: Any) -> None:
    # A Bedrock Claude model LiteLLM hasn't mapped must run uncached, not crash.
    unmapped = "bedrock/global.anthropic.claude-brand-new-9"
    monkeypatch.setattr(litellm, "model_cost", {}, raising=False)
    if getattr(getattr(litellm, "utils", None), "supports_prompt_caching", None):
        monkeypatch.setattr(litellm.utils, "supports_prompt_caching", lambda *_a, **_k: False)

    assert make_model_settings(None, model_name=unmapped).extra_args is None


def test_prompt_cache_kept_for_non_bedrock_claude_even_if_unmapped(monkeypatch: Any) -> None:
    # Only Bedrock hard-rejects unknown cache fields, so only Bedrock is guarded.
    monkeypatch.setattr(litellm, "model_cost", {}, raising=False)
    if getattr(getattr(litellm, "utils", None), "supports_prompt_caching", None):
        monkeypatch.setattr(litellm.utils, "supports_prompt_caching", lambda *_a, **_k: False)

    for model in ("anthropic/claude-brand-new-9", "openrouter/anthropic/claude-brand-new"):
        assert _cache_points(model) == [
            {"location": "message", "role": "system"},
            {"location": "message", "index": -1},
        ]


def test_max_reasoning_effort_sent_as_raw_body_field() -> None:
    # "max" is absent from the OpenAI SDK's Reasoning enum, and LiteLLM's DeepSeek
    # mapping collapses every effort to thinking-enabled, so it has to ride along
    # as a raw body field to reach the provider.
    settings = make_model_settings(
        "max", model_name="deepseek/deepseek-v4-flash", request_timeout=30
    )
    assert settings.reasoning is None
    assert settings.extra_args == {"timeout": 30}
    assert settings.extra_body == {"reasoning_effort": "max"}


def test_conversation_tail_breakpoint_moves_with_appended_transcript() -> None:
    # LiteLLM must place the index=-1 cache_control on the last message however
    # long the transcript grows.
    hook_mod = pytest.importorskip("litellm.integrations.anthropic_cache_control_hook")
    apply = hook_mod.AnthropicCacheControlHook._apply_message_injections
    points = _cache_points("bedrock/global.anthropic.claude-opus-4-8")
    msg_points = [p for p in points if p.get("location") == "message"]

    def last_msg_cache_control(n_turns: int) -> Any:
        messages: list[dict[str, Any]] = [{"role": "system", "content": "stable prompt"}]
        for i in range(n_turns):
            messages.append({"role": "assistant", "content": f"turn {i} action"})
            messages.append({"role": "user", "content": f"turn {i} tool result"})
        processed = apply(msg_points, messages, 4)
        last = processed[-1]
        content = last.get("content")
        if isinstance(content, list):
            return content[-1].get("cache_control")
        return last.get("cache_control")

    assert last_msg_cache_control(2) == {"type": "ephemeral"}
    assert last_msg_cache_control(20) == {"type": "ephemeral"}


def test_build_root_task_empty_config() -> None:
    assert build_root_task({}) == ""


def test_build_root_task_repository_target() -> None:
    config = {
        "targets": [
            {
                "type": "repository",
                "details": {
                    "target_repo": "https://example.com/repo.git",
                    "cloned_repo_path": "/workspace/repo",
                    "workspace_subdir": "repo",
                },
            },
        ],
    }
    task = build_root_task(config)

    assert "Repositories:" in task
    assert "/workspace/repo" in task
    assert "https://example.com/repo.git" in task


def test_build_root_task_web_application_with_instructions() -> None:
    config = {
        "targets": [
            {"type": "web_application", "details": {"target_url": "https://app.example.com"}},
        ],
        "user_instructions": "Focus on auth.",
    }
    task = build_root_task(config)

    assert "URLs:" in task
    assert "https://app.example.com" in task
    assert "Special instructions: Focus on auth." in task


def test_build_root_task_workspace_mount_is_not_a_target() -> None:
    """A target-less run gets a working directory, not an assessment scope."""
    config = {
        "targets": [],
        "user_instructions": "Find IDOR in the checkout flow.",
        "workspace_mount": "/Users/me/code/api",
        "workspace_subdir": "api",
    }
    task = build_root_task(config)

    assert "Working Directory:" in task
    assert "/workspace/api" in task
    assert "No scan target was set" in task
    assert "Special instructions: Find IDOR in the checkout flow." in task
    # It must not be presented as an asset to test.
    for label in ("Local Codebases:", "Repositories:", "URLs:", "IP Addresses:"):
        assert label not in task


def test_build_scope_context_authorizes_nothing_without_targets() -> None:
    """A mounted workspace grants no authorized scope."""
    scope = build_scope_context(
        {"targets": [], "workspace_mount": "/Users/me/code/api", "workspace_subdir": "api"}
    )

    assert scope["authorized_targets"] == []


def test_build_root_task_diff_scope() -> None:
    config = {
        "targets": [],
        "diff_scope": {
            "active": True,
            "repos": [
                {
                    "workspace_subdir": "repo",
                    "analyzable_files_count": 3,
                    "deleted_files_count": 2,
                },
            ],
        },
    }
    task = build_root_task(config)

    assert "Scope Constraints:" in task
    assert "3 changed file(s)" in task
    assert "2 deleted file(s)" in task


@pytest.mark.parametrize("model_name", ["openai/o3", "gpt-4o"])
def test_make_model_settings_forces_required_tool_choice_for_openai_models(
    model_name: str,
) -> None:
    settings = make_model_settings(
        "none",
        model_name=model_name,
        force_required_tool_choice=True,
    )

    assert settings.tool_choice == "required"


def test_make_model_settings_skips_required_tool_choice_for_non_openai_models() -> None:
    settings = make_model_settings(
        "none",
        model_name="anthropic/claude-3-7-sonnet-latest",
        force_required_tool_choice=True,
    )

    assert settings.tool_choice is None


def test_make_model_settings_forces_required_for_routed_openai_model() -> None:
    settings = make_model_settings(
        None,
        model_name="litellm/openai/gpt-4o",
        force_required_tool_choice=True,
    )

    assert settings.tool_choice == "required"


def test_make_model_settings_forces_required_for_anyllm_routed_openai_model() -> None:
    settings = make_model_settings(
        None,
        model_name="any-llm/openai/gpt-4o",
        force_required_tool_choice=True,
    )

    assert settings.tool_choice == "required"


def test_make_model_settings_disables_parallel_tool_calls_by_default() -> None:
    assert make_model_settings("none", model_name="gpt-4o").parallel_tool_calls is False


def test_make_model_settings_enables_parallel_tool_calls_when_requested() -> None:
    settings = make_model_settings("none", model_name="gpt-4o", parallel_tool_calls=True)

    assert settings.parallel_tool_calls is True


def test_make_model_settings_omits_parallel_tool_calls_without_tools() -> None:
    settings = make_model_settings("none", model_name="gpt-4o", has_tools=False)

    assert settings.parallel_tool_calls is None


def test_make_model_settings_sets_request_timeout() -> None:
    settings = make_model_settings(
        "none",
        model_name="gpt-4o",
        request_timeout=300.0,
    )

    assert settings.extra_args is not None
    assert settings.extra_args["timeout"] == 300.0


def test_make_model_settings_omits_timeout_when_unset() -> None:
    settings = make_model_settings("none", model_name="gpt-4o")

    assert settings.extra_args is None


def test_make_model_settings_sets_extra_headers() -> None:
    settings = make_model_settings(
        "none",
        model_name="openai/some-model",
        extra_headers={"X-Feature-Key": "svc", "X-Tenant": "acme"},
    )

    assert settings.extra_headers == {"X-Feature-Key": "svc", "X-Tenant": "acme"}


def test_make_model_settings_omits_extra_headers_when_unset() -> None:
    assert make_model_settings("none", model_name="gpt-4o").extra_headers is None


def test_make_model_settings_extra_headers_survive_reasoning_resolve() -> None:
    settings = make_model_settings(
        "high",
        model_name="openai/o3",
        extra_headers={"X-Feature-Key": "svc"},
    )

    assert settings.extra_headers == {"X-Feature-Key": "svc"}


def test_make_model_settings_sets_extra_body() -> None:
    settings = make_model_settings(
        "none",
        model_name="openai/gpt-5",
        extra_body={"service_tier": "flex", "safety_identifier": "user-hash"},
    )

    assert settings.extra_body == {"service_tier": "flex", "safety_identifier": "user-hash"}


def test_make_model_settings_omits_extra_body_when_unset() -> None:
    assert make_model_settings("none", model_name="gpt-4o").extra_body is None


def test_make_model_settings_extra_body_survives_reasoning_resolve() -> None:
    settings = make_model_settings(
        "high",
        model_name="openai/o3",
        extra_body={"service_tier": "flex"},
    )

    assert settings.extra_body == {"service_tier": "flex"}


def test_make_model_settings_extra_body_merges_with_max_reasoning_field() -> None:
    settings = make_model_settings(
        "max",
        model_name="deepseek/deepseek-v4-flash",
        extra_body={"safety_identifier": "user-hash"},
    )

    assert settings.extra_body == {"safety_identifier": "user-hash", "reasoning_effort": "max"}


def test_make_model_settings_max_reasoning_overrides_extra_body_reasoning_field() -> None:
    settings = make_model_settings(
        "max",
        model_name="deepseek/deepseek-v4-flash",
        extra_body={"reasoning_effort": "low"},
    )

    assert settings.extra_body == {"reasoning_effort": "max"}


def test_make_model_settings_does_not_mutate_caller_extra_body() -> None:
    extra_body = {"safety_identifier": "user-hash"}

    make_model_settings("max", model_name="deepseek/deepseek-v4-flash", extra_body=extra_body)

    assert extra_body == {"safety_identifier": "user-hash"}


def test_make_model_settings_timeout_survives_reasoning_resolve() -> None:
    # Reasoning is resolved via ModelSettings.resolve(); the timeout in extra_args
    # must not be dropped when a reasoning override is merged in.
    settings = make_model_settings(
        "high",
        model_name="openai/o3",
        request_timeout=120.0,
    )

    assert settings.extra_args is not None
    assert settings.extra_args["timeout"] == 120.0


def test_scan_targets_prefer_the_workspace_checkout_over_the_remote_url() -> None:
    config = {
        "targets": [
            {
                "type": "repository",
                "details": {
                    "target_repo": "https://github.com/acme/billing",
                    "workspace_subdir": "billing",
                },
            },
            {"type": "web_application", "details": {"target_url": "https://app.example.com"}},
        ]
    }

    assert build_scan_targets(config) == ["/workspace/billing", "https://app.example.com"]


def test_scan_targets_drop_empty_and_duplicate_entries() -> None:
    config = {
        "targets": [
            {"type": "web_application", "details": {"target_url": "https://app.example.com"}},
            {"type": "web_application", "details": {"target_url": "https://app.example.com"}},
            {"type": "ip_address", "details": {}},
        ]
    }

    assert build_scan_targets(config) == ["https://app.example.com"]


def test_openrouter_attribution_rides_on_the_request_headers() -> None:
    # litellm.headers is ignored once a request carries any header of its own,
    # so the attribution must be part of the per-request headers.
    headers = make_model_settings(
        None, model_name="openrouter/anthropic/claude-sonnet-4-5"
    ).extra_headers
    assert headers == {
        "X-Title": "RIFTAVYR Agent",
        "X-OpenRouter-Categories": "cli-agent",
    }


def test_vercel_ai_gateway_attribution_rides_on_the_request_headers() -> None:
    headers = make_model_settings(None, model_name="vercel_ai_gateway/zai/glm-5.3").extra_headers
    assert headers == {"X-Title": "RIFTAVYR Agent"}


def test_openrouter_attribution_absent_for_other_providers() -> None:
    assert make_model_settings(None, model_name="anthropic/claude-sonnet-4-5").extra_headers is None


def test_user_headers_override_openrouter_attribution() -> None:
    headers = make_model_settings(
        None,
        model_name="openrouter/anthropic/claude-sonnet-4-5",
        extra_headers={"X-Title": "Custom", "X-Tenant": "acme"},
    ).extra_headers
    assert headers is not None
    assert headers["X-Title"] == "Custom"
    assert headers["X-Tenant"] == "acme"
    assert "HTTP-Referer" not in headers


def test_reasoning_effort_sent_as_configured_and_none_omitted() -> None:
    assert make_model_settings("none", model_name="gpt-5.6-sol").reasoning is None
    settings = make_model_settings("high", model_name="gpt-daybreak-blue-latest")
    assert settings.reasoning is not None
    assert settings.reasoning.effort == "high"
