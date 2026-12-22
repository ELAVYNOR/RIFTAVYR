"""AI Agent step 10: engine todo, scope, budget and MCP resilience.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_59_engine_todo_scope_budget_mcp_resilience.py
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
# Source section 1/1: test_engine_todo_scope_budget_mcp_resilience.py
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
# Merged from legacy tests/test_59_engine_todo_scope_budget_mcp_resilience.py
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
# merged from test_todo__tool_calls.py
# ============================================================================
# ============================================================================
# merged from test_todo.py
# ============================================================================
import json  # noqa: E402

import pytest  # noqa: E402
import pytest as _merge_pytest  # noqa: E402
from agents.tool_context import ToolContext  # noqa: E402
from security_analyzer.agent_engine.tools.todo import tools  # noqa: E402
from security_analyzer.agent_engine.tools.todo.tools import _coerce_priority, create_todo  # noqa: E402


@pytest.fixture(autouse=False)
def _isolate_store() -> Any:
    tools._todos_storage.clear()
    yield
    tools._todos_storage.clear()


async def _create(todos: list[Any], agent_id: str = "root") -> dict[str, Any]:
    ctx = ToolContext(
        context={"agent_id": agent_id},
        tool_name="create_todo",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    raw = await create_todo.on_invoke_tool(ctx, json.dumps({"todos": json.dumps(todos)}))
    return json.loads(raw)  # type: ignore[no-any-return]


@_merge_pytest.mark.usefixtures('_isolate_store')
def test_unknown_priority_falls_back_to_normal() -> None:
    assert _coerce_priority("medium") == "normal"
    assert _coerce_priority("urgent") == "normal"
    assert _coerce_priority("high") == "high"


@_merge_pytest.mark.usefixtures('_isolate_store')
@pytest.mark.asyncio
async def test_one_bad_priority_no_longer_discards_the_batch() -> None:
    result = await _create(
        [
            {"title": "Recon", "priority": "medium"},
            {"title": "Probe /admin", "priority": "sky-high"},
            {"title": "Report"},
        ]
    )

    assert result["success"] is True
    assert result["created_count"] == 3
    by_title = {c["title"]: c["priority"] for c in result["created"]}
    assert by_title["Recon"] == "normal"
    assert by_title["Probe /admin"] == "normal"
    assert by_title["Report"] == "normal"


@_merge_pytest.mark.usefixtures('_isolate_store')
@pytest.mark.asyncio
async def test_duplicate_titles_within_a_batch_are_skipped() -> None:
    result = await _create(
        [
            {"title": "Subdomain enumeration"},
            {"title": "Content discovery"},
            {"title": "Subdomain enumeration"},
            {"title": "content discovery"},
        ]
    )

    assert result["created_count"] == 2
    assert {c["title"] for c in result["created"]} == {
        "Subdomain enumeration",
        "Content discovery",
    }
    assert len(result["skipped"]) == 2
    assert all(s["reason"] == "duplicate title" for s in result["skipped"])


@_merge_pytest.mark.usefixtures('_isolate_store')
@pytest.mark.asyncio
async def test_a_title_already_on_the_list_is_not_created_again() -> None:
    await _create([{"title": "Crawl with katana"}])
    result = await _create([{"title": "crawl with katana"}, {"title": "JS analysis"}])

    assert [c["title"] for c in result["created"]] == ["JS analysis"]
    assert [s["title"] for s in result["skipped"]] == ["crawl with katana"]
    assert result["total_count"] == 2


@_merge_pytest.mark.usefixtures('_isolate_store')
def test_coerce_never_raises() -> None:
    assert _coerce_priority("nonsense") == "normal"
    assert _coerce_priority(None) == "normal"
    assert _coerce_priority("high") == "high"
    for value in (2, ["high"], {"p": 1}, True):
        assert _coerce_priority(value) == "normal"  # type: ignore[arg-type]


@_merge_pytest.mark.usefixtures('_isolate_store')
@pytest.mark.asyncio
async def test_non_string_priority_does_not_fail_the_batch() -> None:
    result = await _create(
        [
            {"title": "Recon", "priority": 2},
            {"title": "Probe", "priority": ["high"]},
            {"title": "Report"},
        ]
    )

    assert result["success"] is True
    assert result["created_count"] == 3
    assert {c["priority"] for c in result["created"]} == {"normal"}


# ============================================================================
# merged from test_tool_calls.py
# ============================================================================
"""Combined tests from: test_tool_call_arguments.py, test_tool_call_ids.py, test_tool_call_limits.py."""

import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402

from agents import Agent, Runner, function_tool  # noqa: E402
from agents.models.interface import Model, ModelProvider  # noqa: E402
from agents.models.openai_chatcompletions import OpenAIChatCompletionsModel  # noqa: E402
from agents.run import RunConfig  # noqa: E402
from openai import AsyncOpenAI, BadRequestError  # noqa: E402
from openai.types.responses import ResponseFunctionToolCall  # noqa: E402
from security_analyzer.agent_engine.config import loader  # noqa: E402
from security_analyzer.agent_engine.config.loader import load_settings  # noqa: E402
from security_analyzer.agent_engine.config.models import RiftavyrAgentProvider, _NonStreamingModel, _TurnGuardModel  # noqa: E402
from security_analyzer.agent_engine.config.tool_call_arguments import (  # noqa: E402
    MALFORMED_ARGUMENTS_KEY,
    _loads_strict,
    describe_malformed_arguments,
    repair_arguments,
    repair_history_arguments,
    repair_input,
)
from security_analyzer.agent_engine.config.tool_call_ids import TurnCallIdRewriter, dedupe_history_call_ids  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterator


# ----------------------------------------------------------------------------
# Merged from test_tool_call_arguments.py
# Tests for keeping replayed tool-call arguments valid JSON.
#
# A model that emits a tool call with malformed ``arguments`` fails that one
# call, but the raw string is recorded in the session. Strict OpenAI-compatible
# servers validate every assistant tool call in the request, so each later turn
# is rejected and the agent can never recover. A gateway that validates
# arguments the way those servers do proves both the failure and the fix.
# ----------------------------------------------------------------------------


TRUNCATED = '{"n": 1'
OVER_NESTED = '{"a":' + "[" * 100_000


def _tool_call_completion(arguments: str) -> dict[str, Any]:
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
                            "function": {"name": "do_thing", "arguments": arguments},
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


_REQUESTS: list[list[dict[str, Any]]] = []


def _assistant_arguments(messages: list[dict[str, Any]]) -> list[str]:
    return [
        str(call["function"]["arguments"])
        for message in messages
        for call in message.get("tool_calls") or []
    ]


def _tool_results(messages: list[dict[str, Any]]) -> list[str]:
    return [str(m.get("content")) for m in messages if m.get("role") == "tool"]


class _StrictHandler(BaseHTTPRequestHandler):
    """Gateway that rejects malformed assistant tool-call arguments, like vLLM/SGLang do."""

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        messages = body.get("messages", [])
        _REQUESTS.append(messages)

        for arguments in _assistant_arguments(messages):
            try:
                json.loads(arguments)
            except ValueError:
                self._respond(
                    400,
                    {
                        "object": "error",
                        "message": "Assistant tool call function.arguments must be valid JSON.",
                        "type": "BadRequest",
                        "param": None,
                        "code": 400,
                    },
                )
                return

        if len(_REQUESTS) == 1:
            self._respond(200, _tool_call_completion(TRUNCATED))
        else:
            self._respond(200, _text_completion("all done"))

    def _respond(self, status: int, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


@pytest.fixture
def strict_gateway() -> Iterator[str]:
    _REQUESTS.clear()
    server = HTTPServer(("127.0.0.1", 0), _StrictHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    finally:
        server.shutdown()
        server.server_close()


def _model(base_url: str) -> Model:
    client = AsyncOpenAI(api_key="tok", base_url=base_url, max_retries=0)
    return _NonStreamingModel(OpenAIChatCompletionsModel(model="gw-model", openai_client=client))


async def _run_agent(base_url: str, *, wrap: bool) -> Any:
    @function_tool
    def do_thing(n: int) -> str:
        return f"did {n}"

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:  # noqa: ARG002
            model = _model(base_url)
            return _TurnGuardModel(model) if wrap else model

    agent = Agent(name="t", instructions="use the tool", tools=[do_thing], model="gw-model")
    result = Runner.run_streamed(
        agent, input="please", run_config=RunConfig(model_provider=_Provider())
    )
    async for _ in result.stream_events():
        pass
    return result


@pytest.mark.asyncio
async def test_malformed_arguments_poison_every_later_turn_without_the_wrapper(
    strict_gateway: str,
) -> None:
    # Repro: the model truncates a tool call's arguments once. The tool fails
    # that call gracefully, but the next request replays the raw string and
    # the provider rejects the whole conversation from then on.
    with pytest.raises(BadRequestError, match="must be valid JSON"):
        await _run_agent(strict_gateway, wrap=False)

    assert _assistant_arguments(_REQUESTS[-1]) == [TRUNCATED]


@pytest.mark.asyncio
async def test_malformed_arguments_are_replayed_as_valid_json(strict_gateway: str) -> None:
    result = await _run_agent(strict_gateway, wrap=True)

    assert result.final_output == "all done"
    (arguments,) = _assistant_arguments(_REQUESTS[-1])
    assert json.loads(arguments) == {MALFORMED_ARGUMENTS_KEY: TRUNCATED}
    (tool_result,) = _tool_results(_REQUESTS[-1])
    assert "JSON" in tool_result


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ('{"cmd": "ls', json.dumps({MALFORMED_ARGUMENTS_KEY: '{"cmd": "ls'})),
        ("[1, 2]", json.dumps({MALFORMED_ARGUMENTS_KEY: "[1, 2]"})),
        ("", "{}"),
        ("  ", "{}"),
        (None, "{}"),
    ],
)
def test_repair_arguments_rewrites_anything_but_a_json_object(
    arguments: str | None, expected: str
) -> None:
    assert repair_arguments(arguments) == expected


@pytest.mark.parametrize(
    "arguments", ["{}", '{"cmd": "ls -la"}', '{"nested": {"a": [1]}}', '{"n": "NaN"}']
)
def test_repair_arguments_leaves_json_objects_alone(arguments: str) -> None:
    assert repair_arguments(arguments) is None


@pytest.mark.parametrize("arguments", ['{"n": NaN}', '{"n": Infinity}', '{"n": -Infinity}'])
def test_repair_arguments_wraps_non_standard_json_constants(arguments: str) -> None:
    repaired = repair_arguments(arguments)

    assert repaired is not None
    assert _loads_strict(repaired) == {MALFORMED_ARGUMENTS_KEY: arguments}


def test_repair_arguments_wraps_over_nested_json() -> None:
    repaired = repair_arguments(OVER_NESTED)

    assert repaired is not None
    assert _loads_strict(repaired) == {MALFORMED_ARGUMENTS_KEY: OVER_NESTED}


def test_history_repair_rewrites_only_malformed_calls() -> None:
    items = [
        {"role": "user", "content": "go"},
        {"type": "function_call", "call_id": "a", "name": "x", "arguments": '{"cmd": "ls'},
        {"type": "function_call_output", "call_id": "a", "output": "invalid JSON"},
        {"type": "function_call", "call_id": "b", "name": "y", "arguments": '{"ok": true}'},
        ResponseFunctionToolCall(call_id="c", name="z", arguments="", type="function_call"),
    ]

    rebuilt, changed = repair_history_arguments(items)

    assert changed
    assert rebuilt[0] is items[0]
    assert json.loads(rebuilt[1]["arguments"]) == {MALFORMED_ARGUMENTS_KEY: '{"cmd": "ls'}
    assert rebuilt[1]["call_id"] == "a"
    assert rebuilt[2] is items[2]
    assert rebuilt[3] is items[3]
    assert isinstance(rebuilt[4], ResponseFunctionToolCall)
    assert rebuilt[4].arguments == "{}"
    assert isinstance(items[1], dict)
    assert items[1]["arguments"] == '{"cmd": "ls'


def test_repair_input_returns_same_object_when_nothing_changes() -> None:
    items = [{"type": "function_call", "call_id": "a", "name": "x", "arguments": "{}"}]

    assert repair_input(items) is items
    assert repair_input("plain prompt") == "plain prompt"


def test_repair_input_wraps_over_nested_function_call_arguments() -> None:
    items = [
        {
            "type": "function_call",
            "call_id": "a",
            "name": "x",
            "arguments": OVER_NESTED,
        }
    ]

    repaired = repair_input(items)

    assert isinstance(repaired, list)
    assert _loads_strict(repaired[0]["arguments"]) == {MALFORMED_ARGUMENTS_KEY: OVER_NESTED}


@pytest.mark.parametrize(
    "arguments",
    ['{"cmd": "ls -la', "[1, 2]", "null", "not json", '{"n": NaN}', OVER_NESTED],
)
def test_describe_malformed_arguments_tells_the_model_to_reissue(arguments: str) -> None:
    message = describe_malformed_arguments("exec_command", arguments)

    assert message is not None
    assert message.startswith("exec_command: the tool call was not executed")
    assert "Re-issue the call" in message


@pytest.mark.parametrize("arguments", ["", "   ", "{}", '{"cmd": "ls"}'])
def test_describe_malformed_arguments_accepts_objects_and_empty_input(arguments: str) -> None:
    assert describe_malformed_arguments("exec_command", arguments) is None


# ----------------------------------------------------------------------------
# Merged from test_tool_call_ids.py
# Tests for tool-call id presence and uniqueness.
#
# Providers that number tool calls per turn (``exec_command:0``, ``:1``, ...)
# restart the counter on every turn, so the same id eventually appears twice in
# one conversation. Others hand back a tool call with no id at all, leaving the
# paired tool message with a blank ``tool_call_id``. Strict providers reject the
# whole request either way, and because the history is replayed on every retry
# the agent can never recover. Gateways that validate ids the way those
# providers do prove both failures and their fixes.
# ----------------------------------------------------------------------------


def _tool_call_completion_tool_call_ids(call_id: str, n: int = 1) -> dict[str, Any]:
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
                            "id": call_id,
                            "type": "function",
                            "function": {"name": "do_thing", "arguments": json.dumps({"n": n})},
                        }
                    ],
                },
            }
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
    }


def _text_completion_tool_call_ids(text: str) -> dict[str, Any]:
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


_REQUESTS_tool_call_ids: list[list[dict[str, Any]]] = []


def _assistant_call_ids(messages: list[dict[str, Any]]) -> list[str]:
    return [str(call.get("id")) for message in messages for call in message.get("tool_calls") or []]


def _tool_results_tool_call_ids(messages: list[dict[str, Any]]) -> list[str]:
    return [str(m.get("content")) for m in messages if m.get("role") == "tool"]


class _StrictHandler_tool_call_ids(BaseHTTPRequestHandler):
    """Gateway that rejects a history reusing a tool-call id, like strict providers do."""

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        messages = body.get("messages", [])
        _REQUESTS_tool_call_ids.append(messages)
        call_ids = _assistant_call_ids(messages)

        if len(call_ids) != len(set(call_ids)):
            self._respond(
                400,
                {
                    "error": {
                        "message": (
                            "tool messages need a resolvable tool name: carry `tool`/`name`, "
                            "or match a preceding assistant tool_call by order"
                        )
                    }
                },
            )
            return

        turn = len(_REQUESTS_tool_call_ids)
        if turn <= 2:
            # The provider restarts its per-turn counter, so both turns say ":0".
            self._respond(200, _tool_call_completion_tool_call_ids("exec_command:0", n=turn))
        else:
            self._respond(200, _text_completion_tool_call_ids("all done"))

    def _respond(self, status: int, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class _BlankIdHandler(BaseHTTPRequestHandler):
    """Gateway that hands out an id-less tool call and rejects blank ids, like GLM does."""

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        messages = body.get("messages", [])
        _REQUESTS_tool_call_ids.append(messages)

        for index, message in enumerate(messages):
            if message.get("role") == "tool" and not message.get("tool_call_id"):
                self._respond(
                    400,
                    {
                        "error": {
                            "message": (
                                f"messages[{index}]: tool messages must include "
                                "a non-empty string tool_call_id"
                            ),
                            "code": 400,
                        }
                    },
                )
                return

        if len(_REQUESTS_tool_call_ids) == 1:
            self._respond(200, _tool_call_completion_tool_call_ids(""))
        else:
            self._respond(200, _text_completion_tool_call_ids("all done"))

    def _respond(self, status: int, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def _serve(handler: type[BaseHTTPRequestHandler]) -> Iterator[str]:
    _REQUESTS_tool_call_ids.clear()
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def strict_gateway_tool_call_ids() -> Iterator[str]:
    yield from _serve(_StrictHandler_tool_call_ids)


@pytest.fixture
def blank_id_gateway() -> Iterator[str]:
    yield from _serve(_BlankIdHandler)


def _model_tool_call_ids(base_url: str) -> Model:
    # The gateway answers plain JSON, so the run loop's streamed turns are
    # served non-streamed; the ids on the wire are the same either way.
    client = AsyncOpenAI(api_key="tok", base_url=base_url, max_retries=0)
    return _NonStreamingModel(OpenAIChatCompletionsModel(model="gw-model", openai_client=client))


async def _run_agent_tool_call_ids(base_url: str, *, wrap: bool) -> Any:
    @function_tool
    def do_thing(n: int) -> str:
        return f"did {n}"

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:  # noqa: ARG002
            model = _model_tool_call_ids(base_url)
            return _TurnGuardModel(model) if wrap else model

    agent = Agent(name="t", instructions="use the tool", tools=[do_thing], model="gw-model")
    result = Runner.run_streamed(
        agent, input="please", run_config=RunConfig(model_provider=_Provider())
    )
    async for _ in result.stream_events():
        pass
    return result


@pytest.mark.asyncio
async def test_recycled_call_id_erases_a_turn_without_the_wrapper(strict_gateway_tool_call_ids: str) -> None:
    # Repro: two turns run a tool and both are labelled ``exec_command:0``, so
    # the colliding call and its result are dropped as duplicates. The agent
    # ends the run having silently lost a turn of its own work — and a provider
    # that does not drop them instead rejects the malformed history outright.
    result = await _run_agent_tool_call_ids(strict_gateway_tool_call_ids, wrap=False)

    assert result.final_output == "all done"
    assert _assistant_call_ids(_REQUESTS_tool_call_ids[-1]) == ["exec_command:0"]
    assert _tool_results_tool_call_ids(_REQUESTS_tool_call_ids[-1]) == ["did 2"]


@pytest.mark.asyncio
async def test_recycled_call_id_is_rewritten_so_no_turn_is_lost(strict_gateway_tool_call_ids: str) -> None:
    result = await _run_agent_tool_call_ids(strict_gateway_tool_call_ids, wrap=True)

    assert result.final_output == "all done"
    call_ids = _assistant_call_ids(_REQUESTS_tool_call_ids[-1])
    assert len(call_ids) == len(set(call_ids)) == 2
    assert call_ids[0] == "exec_command:0"
    assert call_ids[1].startswith("call_")
    assert _tool_results_tool_call_ids(_REQUESTS_tool_call_ids[-1]) == ["did 1", "did 2"]


def test_history_dedupe_keeps_outputs_paired_with_their_call() -> None:
    items = [
        {"type": "function_call", "call_id": "exec_command:0", "name": "a", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "exec_command:0", "output": "first"},
        {"type": "function_call", "call_id": "exec_command:0", "name": "b", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "exec_command:0", "output": "second"},
    ]

    rebuilt, changed = dedupe_history_call_ids(items)

    assert changed
    ids = [item["call_id"] for item in rebuilt]
    assert ids[0] == ids[1] == "exec_command:0"
    assert ids[2] == ids[3] != "exec_command:0"
    assert rebuilt[3]["output"] == "second"


def test_history_dedupe_pairs_parallel_calls_by_order() -> None:
    items = [
        {"type": "function_call", "call_id": "dup", "name": "a", "arguments": "{}"},
        {"type": "function_call", "call_id": "dup", "name": "b", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "dup", "output": "for-a"},
        {"type": "function_call_output", "call_id": "dup", "output": "for-b"},
    ]

    rebuilt, changed = dedupe_history_call_ids(items)

    assert changed
    assert rebuilt[0]["call_id"] == rebuilt[2]["call_id"] == "dup"
    assert rebuilt[1]["call_id"] == rebuilt[3]["call_id"]
    assert rebuilt[1]["call_id"] != "dup"


@pytest.mark.asyncio
async def test_blank_call_id_is_rejected_by_the_provider_without_the_wrapper(
    blank_id_gateway: str,
) -> None:
    # Repro: the model answers with a tool call carrying no id, so the paired
    # tool result goes back as a ``tool`` message with a blank ``tool_call_id``
    # and the provider rejects the whole replayed history with a 400.
    with pytest.raises(Exception, match="non-empty string tool_call_id"):
        await _run_agent_tool_call_ids(blank_id_gateway, wrap=False)


@pytest.mark.asyncio
async def test_blank_call_id_is_filled_in_so_the_history_stays_valid(
    blank_id_gateway: str,
) -> None:
    result = await _run_agent_tool_call_ids(blank_id_gateway, wrap=True)

    assert result.final_output == "all done"
    call_ids = _assistant_call_ids(_REQUESTS_tool_call_ids[-1])
    assert len(call_ids) == 1
    assert call_ids[0].startswith("call_")
    assert _tool_results_tool_call_ids(_REQUESTS_tool_call_ids[-1]) == ["did 1"]


def test_history_dedupe_fills_in_blank_ids_and_keeps_outputs_paired() -> None:
    items = [
        {"type": "function_call", "call_id": "", "name": "a", "arguments": "{}"},
        {"type": "function_call", "call_id": "", "name": "b", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "", "output": "for-a"},
        {"type": "function_call_output", "call_id": "", "output": "for-b"},
    ]

    rebuilt, changed = dedupe_history_call_ids(items)

    assert changed
    ids = [item["call_id"] for item in rebuilt]
    assert all(call_id.startswith("call_") for call_id in ids)
    assert ids[0] == ids[2]
    assert ids[1] == ids[3]
    assert ids[0] != ids[1]


def test_history_dedupe_fills_in_a_missing_call_id_key() -> None:
    items = [
        {"type": "function_call", "name": "a", "arguments": "{}"},
        {"type": "function_call_output", "output": "x"},
    ]

    rebuilt, changed = dedupe_history_call_ids(items)

    assert changed
    assert rebuilt[0]["call_id"] == rebuilt[1]["call_id"]
    assert rebuilt[0]["call_id"].startswith("call_")


def test_history_dedupe_leaves_unique_ids_alone() -> None:
    items = [
        {"type": "function_call", "call_id": "call_a", "name": "a", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "call_a", "output": "x"},
        {"type": "function_call", "call_id": "call_b", "name": "b", "arguments": "{}"},
    ]

    rebuilt, changed = dedupe_history_call_ids(items)

    assert not changed
    assert rebuilt == items


def test_turn_rewriter_is_stable_across_repeated_sightings() -> None:
    history = [{"type": "function_call", "call_id": "exec_command:0", "name": "a"}]
    rewriter = TurnCallIdRewriter(history)
    call = ResponseFunctionToolCall(
        call_id="exec_command:0", name="a", arguments="{}", type="function_call"
    )

    first = rewriter.rewrite_item(call)
    second = rewriter.rewrite_item(first)

    assert first.call_id != "exec_command:0"
    assert second.call_id == first.call_id


def test_turn_rewriter_fills_in_a_blank_id_stably() -> None:
    rewriter = TurnCallIdRewriter([])
    call = ResponseFunctionToolCall(
        id="fc_1", call_id="", name="a", arguments="{}", type="function_call"
    )

    first = rewriter.rewrite_item(call)
    second = rewriter.rewrite_item(call)

    assert first.call_id.startswith("call_")
    assert second.call_id == first.call_id
    assert rewriter.rewrite_item(first).call_id == first.call_id


def test_turn_rewriter_gives_parallel_blank_calls_distinct_ids() -> None:
    rewriter = TurnCallIdRewriter([])
    a = ResponseFunctionToolCall(
        id="fc_1", call_id="", name="a", arguments="{}", type="function_call"
    )
    b = ResponseFunctionToolCall(
        id="fc_2", call_id="", name="b", arguments="{}", type="function_call"
    )

    assert rewriter.rewrite_item(a).call_id != rewriter.rewrite_item(b).call_id


# ----------------------------------------------------------------------------
# Merged from test_tool_call_limits.py
# Tests for the per-response tool-call cap.
#
# A degenerate generation can emit hundreds of tool calls in one assistant
# response — a wait/poll loop the model writes out ahead of time. The run loop
# honours every one of them, so the agent stops reacting for hours. The cap
# keeps the first N calls of a response and drops the tail.
# ----------------------------------------------------------------------------


_RUNAWAY_CALLS = 200
_CAP = 32


def _runaway_completion() -> dict[str, Any]:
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
                            "id": f"call_{i}",
                            "type": "function",
                            "function": {"name": "wait_for_message", "arguments": "{}"},
                        }
                        for i in range(_RUNAWAY_CALLS)
                    ],
                },
            }
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
    }


def _text_completion_tool_call_limits() -> dict[str, Any]:
    return {
        "id": "chatcmpl-2",
        "object": "chat.completion",
        "created": 0,
        "model": "gw-model",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "done"},
            }
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
    }


_TURNS: list[int] = []


class _RunawayHandler(BaseHTTPRequestHandler):
    """First turn queues a huge poll loop; the next turn ends the run."""

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        _TURNS.append(1)
        payload = _runaway_completion() if len(_TURNS) == 1 else _text_completion_tool_call_limits()
        encoded = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


@pytest.fixture
def runaway_gateway() -> Iterator[str]:
    _TURNS.clear()
    server = HTTPServer(("127.0.0.1", 0), _RunawayHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    finally:
        server.shutdown()
        server.server_close()


def _model_tool_call_limits(base_url: str) -> Model:
    client = AsyncOpenAI(api_key="tok", base_url=base_url, max_retries=0)
    return _NonStreamingModel(OpenAIChatCompletionsModel(model="gw-model", openai_client=client))


async def _run_agent_tool_call_limits(base_url: str, *, cap: int) -> list[int]:
    executed: list[int] = []

    @function_tool
    def wait_for_message() -> str:
        executed.append(1)
        return "nothing new"

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:  # noqa: ARG002
            return _TurnGuardModel(_model_tool_call_limits(base_url), max_tool_calls_per_turn=cap)

    agent = Agent(name="t", instructions="orchestrate", tools=[wait_for_message], model="gw-model")
    result = Runner.run_streamed(
        agent, input="go", run_config=RunConfig(model_provider=_Provider())
    )
    async for _ in result.stream_events():
        pass
    assert result.final_output == "done"
    return executed


@pytest.mark.asyncio
async def test_runaway_response_runs_every_queued_call_when_uncapped(runaway_gateway: str) -> None:
    # Repro: one response queues 200 calls and the run loop honours all of them.
    executed = await _run_agent_tool_call_limits(runaway_gateway, cap=0)

    assert len(executed) == _RUNAWAY_CALLS


@pytest.mark.asyncio
async def test_runaway_response_is_capped(runaway_gateway: str) -> None:
    executed = await _run_agent_tool_call_limits(runaway_gateway, cap=_CAP)

    assert len(executed) == _CAP


@pytest.mark.asyncio
async def test_response_below_the_cap_is_untouched(runaway_gateway: str) -> None:
    executed = await _run_agent_tool_call_limits(runaway_gateway, cap=_RUNAWAY_CALLS + 1)

    assert len(executed) == _RUNAWAY_CALLS


@pytest.fixture
def _reset_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for key in ("RIFTAVYR_AGENT_LLM", "LLM_DISABLE_STREAMING", "LLM_MAX_TOOL_CALLS_PER_TURN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", None)
    yield


class _DummyModel(Model):
    async def get_response(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    def stream_response(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError


def test_cap_is_configurable(monkeypatch: pytest.MonkeyPatch, _reset_settings: None) -> None:
    monkeypatch.setattr("security_analyzer.agent_engine.config.models.MultiProvider.get_model", lambda *_: _DummyModel())
    monkeypatch.setenv("LLM_MAX_TOOL_CALLS_PER_TURN", "7")
    load_settings()

    model = RiftavyrAgentProvider().get_model("openai/gpt-4o-mini")
    assert isinstance(model, _TurnGuardModel)
    assert model._max_tool_calls_per_turn == 7


# ============================================================================
# merged from test_agent_scope_guard__verify_candidate_tool.py
# ============================================================================
# ============================================================================
# merged from test_agent_scope_guard.py
# ============================================================================
import pytest  # noqa: E402

pytest.importorskip("agents")

from security_analyzer.agent_engine.core.scope_guard import (  # noqa: E402
    require_in_scope,
    reset_scope_engine,
    set_scope_engine,
)

from security_analyzer.core.exceptions import ScopeViolationError  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy  # noqa: E402


def test_out_of_scope_url_is_refused() -> None:
    engine = ScopeEngine(ScopePolicy(allowed_domains=["example.com"], allowed_schemes=["https"], allowed_ports=[443]))
    token = set_scope_engine(engine)
    try:
        with pytest.raises(ScopeViolationError):
            require_in_scope("https://evil.example/")
    finally:
        reset_scope_engine(token)


def test_refuses_when_scope_is_not_bound() -> None:
    with pytest.raises(ScopeViolationError):
        require_in_scope("https://example.com/")


# ============================================================================
# merged from test_verify_candidate_tool.py
# ============================================================================
import json  # noqa: E402

pytest.importorskip("agents")

from security_analyzer.agent_engine.tools.verification import tool as verify_tool  # noqa: E402


class _Replayer:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def replay_candidate(self, candidate, *, stage_id):
        self.calls.append((candidate, stage_id))
        return self.result


async def _call(**kwargs):
    arguments = json.dumps(kwargs)
    context = ToolContext(
        context={},
        tool_name="verify_candidate",
        tool_call_id="call-1",
        tool_arguments=arguments,
    )
    return await verify_tool.verify_candidate.on_invoke_tool(context, arguments)


@pytest.mark.asyncio
async def test_unavailable_without_scan_replayer() -> None:
    verify_tool.reset_stats()
    result = json.loads(await _call(finding_id="f", endpoint="https://example.com/"))
    assert result["status"] == "unavailable"


@pytest.mark.asyncio
async def test_replay_result_is_never_confirmed_and_budget_applies() -> None:
    replay = _Replayer({"verification_status": "partial", "reason": "candidate unproven"})
    tokens = verify_tool.set_replayer(replay, max_calls=1)
    try:
        first = json.loads(await _call(finding_id="f", endpoint="https://example.com/"))
        second = json.loads(await _call(finding_id="g", endpoint="https://example.com/"))
    finally:
        verify_tool.reset_replayer(tokens)
    assert first["status"] == "partial"
    assert second["status"] == "refused"
    assert len(replay.calls) == 1


@pytest.mark.asyncio
async def test_agent_claim_without_replayable_proof_can_never_be_confirmed() -> None:
    replay = _Replayer({
        "verification_status": "confirmed",
        "verified": True,
        "reason": "model supplied assertion only",
    })
    tokens = verify_tool.set_replayer(replay, max_calls=1)
    try:
        result = json.loads(await _call(
            finding_id="unproven-1", endpoint="https://example.com/"
        ))
    finally:
        verify_tool.reset_replayer(tokens)
    assert result["status"] == "not_replayable"
    assert result["status"] != "confirmed"


# ============================================================================
# merged from test_budget_pause_policy__config_loader.py
# ============================================================================
import pytest as _merge_pytest  # noqa: E402

# ============================================================================
# merged from test_budget_pause_policy.py
# ============================================================================
"""``budget_policy="pause"``: agents park before a paid call and never hear about budgets."""


import asyncio  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402
from unittest.mock import MagicMock, patch  # noqa: E402

import pytest  # noqa: E402
from security_analyzer.agent_engine.core.agents import AgentCoordinator  # noqa: E402
from security_analyzer.agent_engine.core.execution import _start_child_runner, run_agent_loop  # noqa: E402
from security_analyzer.agent_engine.core.hooks import (  # noqa: E402
    BudgetPausedError,
    ReportUsageHooks,
)
from security_analyzer.agent_engine.core.sessions import open_agent_session  # noqa: E402

from security_analyzer.agent_engine.core import execution  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable
    from pathlib import Path


COST_PER_CALL = 1.0
_CALL_LATENCY_S = 0.005


class _FakeLedger:
    def __init__(self) -> None:
        self.on_pause: Callable[[], Awaitable[None]] | None = None
        self.cost = 0.0
        self.calls: list[str] = []
        self.remaining: dict[str, int] = {}
        self.warned_inputs: list[list[Any]] = []
        self.gate: asyncio.Event | None = None
        self.in_flight = 0

    def record_sdk_usage(self, **_kwargs: Any) -> None:
        return

    def get_total_llm_cost(self) -> float:
        return self.cost


class _FakeStream:
    """One ``Runner.run_streamed`` call: several LLM turns, each guarded by the hooks.

    Mirrors the SDK's ordering: ``on_llm_start`` runs before the paid request,
    ``on_llm_end`` after it. A ``BudgetPausedError`` from ``on_llm_start`` ends
    the stream without spending, exactly like the SDK surfacing a hook error.
    """

    def __init__(
        self,
        *,
        ledger: _FakeLedger,
        hooks: ReportUsageHooks,
        context: dict[str, Any],
        agent: Any,
        coordinator: AgentCoordinator,
    ) -> None:
        self._ledger = ledger
        self._hooks = hooks
        self._context = context
        self._agent = agent
        self._coordinator = coordinator
        self.run_loop_exception: BaseException | None = None
        self.final_output = None

    async def stream_events(self) -> AsyncIterator[Any]:
        agent_id = str(self._context.get("agent_id"))
        ctx_wrapper = MagicMock()
        ctx_wrapper.context = self._context
        while self._ledger.remaining.get(agent_id, 0) > 0:
            input_items: list[Any] = []
            try:
                await self._hooks.on_llm_start(ctx_wrapper, self._agent, None, input_items)
            except BudgetPausedError as exc:
                self.run_loop_exception = exc
                if self._ledger.on_pause is not None:
                    await self._ledger.on_pause()
                return
            self._ledger.warned_inputs.append(input_items)
            if self._ledger.gate is not None:
                self._ledger.in_flight += 1
                await self._ledger.gate.wait()
                self._ledger.in_flight -= 1
            self._ledger.cost += COST_PER_CALL
            self._ledger.calls.append(agent_id)
            self._ledger.remaining[agent_id] -= 1
            await self._hooks.on_llm_end(ctx_wrapper, self._agent, MagicMock())
            await asyncio.sleep(_CALL_LATENCY_S)
        if self._coordinator.statuses.get(agent_id) == "running":
            await self._coordinator.set_status(agent_id, "completed")
        items: tuple[Any, ...] = ()
        for item in items:
            yield item

    def cancel(self, mode: str = "immediate") -> None:  # noqa: ARG002
        return


def _fake_runner(ledger: _FakeLedger, coordinator: AgentCoordinator) -> Any:
    class _FakeRunner:
        @staticmethod
        def run_streamed(
            agent: Any,
            input: Any,  # noqa: A002, ARG004
            *,
            run_config: Any,  # noqa: ARG004
            context: dict[str, Any],
            max_turns: int,  # noqa: ARG004
            session: Any,  # noqa: ARG004
            hooks: ReportUsageHooks,
        ) -> _FakeStream:
            return _FakeStream(
                ledger=ledger,
                hooks=hooks,
                context=context,
                agent=agent,
                coordinator=coordinator,
            )

    return _FakeRunner


async def _noop_compact(*_args: Any, **_kwargs: Any) -> bool:
    return False


async def _wait_until(predicate: Callable[[], bool], *, timeout: float = 5.0) -> None:
    async def _poll() -> None:
        while not predicate():
            await asyncio.sleep(0.001)

    await asyncio.wait_for(_poll(), timeout=timeout)


def _all_parked(coordinator: AgentCoordinator, *agent_ids: str) -> bool:
    return all(coordinator.statuses.get(aid) == "budget_paused" for aid in agent_ids)


class _Scan:
    """Root + children driven through the real non-interactive loops."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        max_budget_usd: float | None,
        budget_policy: str = "pause",
    ) -> None:
        self.ledger = _FakeLedger()
        self.hooks = ReportUsageHooks(
            model="test-model",
            max_budget_usd=max_budget_usd,
            budget_policy=budget_policy,  # type: ignore[arg-type]
        )
        self.coordinator = AgentCoordinator()
        self.coordinator.set_budget_policy(budget_policy)  # type: ignore[arg-type]
        self.coordinator.set_budget_limit_setter(self.hooks.set_max_budget_usd)
        monkeypatch.setattr(execution, "Runner", _fake_runner(self.ledger, self.coordinator))
        monkeypatch.setattr(execution, "_compact_session", _noop_compact)
        self.db_path = tmp_path / "agents.sqlite"
        self.sessions: list[Any] = []
        self.run_config = MagicMock()
        self.root_ctx: dict[str, Any] = {
            "agent_id": "root",
            "parent_id": None,
            "coordinator": self.coordinator,
        }
        self.root_task: asyncio.Task[Any] | None = None

    async def start_root(self, *, calls: int) -> None:
        self.ledger.remaining["root"] = calls
        await self.coordinator.register("root", "riftavyr", parent_id=None)
        session = open_agent_session("root", self.db_path)
        self.sessions.append(session)
        self.root_task = asyncio.create_task(
            run_agent_loop(
                agent=MagicMock(),
                initial_input=[],
                run_config=self.run_config,
                context=self.root_ctx,
                max_turns=500,
                coordinator=self.coordinator,
                agent_id="root",
                interactive=False,
                session=session,
                hooks=self.hooks,
            )
        )

    async def start_child(self, child_id: str, *, calls: int) -> None:
        self.ledger.remaining[child_id] = calls
        await self.coordinator.register(child_id, "recon", parent_id="root")
        await _start_child_runner(
            parent_ctx=self.root_ctx,
            coordinator=self.coordinator,
            agents_db_path=self.db_path,
            sessions_to_close=self.sessions,
            run_config=self.run_config,
            max_turns=500,
            interactive=False,
            child_agent=MagicMock(),
            child_id=child_id,
            name=f"recon-{child_id}",
            parent_id="root",
            task="probe things",
            skills=[],
            initial_input=[],
            hooks=self.hooks,
        )

    def tasks(self) -> list[asyncio.Task[Any]]:
        tasks = [self.root_task] if self.root_task is not None else []
        tasks.extend(rt.task for rt in self.coordinator.runtimes.values() if rt.task is not None)
        return tasks

    async def teardown(self) -> None:
        for task in self.tasks():
            task.cancel()
        await asyncio.gather(*self.tasks(), return_exceptions=True)
        for session in self.sessions:
            session.close()


@pytest.mark.asyncio
async def test_resume_between_park_decision_and_wait_is_not_missed() -> None:
    coordinator = AgentCoordinator()
    coordinator.set_budget_policy("pause")
    await coordinator.register("a", "riftavyr", parent_id=None)

    parked_epoch = coordinator.resume_epoch
    await coordinator.park_for_budget("a")
    assert _all_parked(coordinator, "a")
    await coordinator.resume_budget()

    await asyncio.wait_for(
        coordinator.wait_for_budget_resume("a", parked_epoch=parked_epoch), timeout=1.0
    )
    assert coordinator.statuses["a"] == "running"


@pytest.mark.asyncio
async def test_parked_wait_returns_on_stop_signals() -> None:
    coordinator = AgentCoordinator()
    coordinator.set_budget_policy("pause")
    await coordinator.register("a", "riftavyr", parent_id=None)
    await coordinator.register("b", "recon", parent_id="a")
    await coordinator.park_for_budget("a")
    await coordinator.park_for_budget("b")

    wait_a = asyncio.create_task(
        coordinator.wait_for_budget_resume("a", parked_epoch=coordinator.resume_epoch)
    )
    wait_b = asyncio.create_task(
        coordinator.wait_for_budget_resume("b", parked_epoch=coordinator.resume_epoch)
    )
    await asyncio.sleep(0.02)
    assert not wait_a.done()
    assert not wait_b.done()

    await coordinator.request_stop("b")
    await asyncio.wait_for(wait_b, timeout=1.0)
    assert coordinator.statuses["b"] == "stopped"
    assert not wait_a.done()

    await coordinator.trigger_budget_stop()
    await asyncio.wait_for(wait_a, timeout=1.0)
    assert coordinator.statuses["a"] == "budget_paused"


@pytest.mark.asyncio
async def test_park_never_overwrites_a_stop_that_landed_first() -> None:
    coordinator = AgentCoordinator()
    coordinator.set_budget_policy("pause")
    await coordinator.register("a", "riftavyr", parent_id=None)

    parked_epoch = coordinator.resume_epoch
    await coordinator.request_stop("a")
    assert await coordinator.park_for_budget("a") is False
    assert coordinator.statuses["a"] == "stopped"

    await asyncio.wait_for(
        coordinator.wait_for_budget_resume("a", parked_epoch=parked_epoch), timeout=1.0
    )
    assert coordinator.statuses["a"] == "stopped"


@pytest.mark.asyncio
async def test_parked_children_keep_the_scan_open() -> None:
    coordinator = AgentCoordinator()
    coordinator.set_budget_policy("pause")
    await coordinator.register("root", "riftavyr", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    assert await coordinator.park_for_budget("child") is True

    active = await coordinator.active_agents_except("root")
    assert [a["agent_id"] for a in active] == ["child"]
    assert active[0]["status"] == "budget_paused"


def _ctx(coordinator: AgentCoordinator | None, *, parent_id: str | None = None) -> MagicMock:
    wrapper = MagicMock()
    wrapper.context = {"agent_id": "x", "parent_id": parent_id}
    if coordinator is not None:
        wrapper.context["coordinator"] = coordinator
    return wrapper


def _pause_flags(coordinator: AgentCoordinator) -> tuple[bool, bool]:
    return coordinator.budget_paused, coordinator.operator_paused


@pytest.mark.asyncio
async def test_operator_pause_holds_under_the_stop_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None, budget_policy="stop")
    agents = ("root", "child-a", "child-b")

    with patch("security_analyzer.agent_engine.core.hooks.get_global_report_state", return_value=scan.ledger):
        await scan.start_root(calls=6)
        await scan.start_child("child-a", calls=6)
        await scan.start_child("child-b", calls=6)

        await _wait_until(lambda: scan.ledger.cost >= 3.0)
        await scan.coordinator.pause_budget()
        spent_at_pause = scan.ledger.cost
        await _wait_until(lambda: _all_parked(scan.coordinator, *agents))
        assert _pause_flags(scan.coordinator) == (True, True)
        assert all(not task.done() for task in scan.tasks())

        await scan.coordinator.send("child-a", {"from": "root", "content": "status?"})
        await scan.coordinator.send("root", {"from": "user", "content": "keep going"})
        await asyncio.sleep(0.05)
        assert _pause_flags(scan.coordinator) == (True, True)
        assert scan.ledger.cost == pytest.approx(spent_at_pause)
        assert _all_parked(scan.coordinator, *agents)

        woken = await scan.coordinator.resume_budget()
        assert sorted(woken) == sorted(agents)
        assert _pause_flags(scan.coordinator) == (False, False)
        await asyncio.wait_for(asyncio.gather(*scan.tasks(), return_exceptions=True), timeout=5.0)
        assert scan.ledger.cost == pytest.approx(18.0)
        assert {aid: str(s) for aid, s in scan.coordinator.statuses.items()} == {
            "root": "completed",
            "child-a": "completed",
            "child-b": "completed",
        }
        root_items = await scan.sessions[0].get_items()
        assert any("keep going" in str(item) for item in root_items)

    for session in scan.sessions:
        session.close()


@pytest.mark.asyncio
async def test_a_resume_that_lands_before_the_park_still_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None, budget_policy="stop")
    resumed = 0

    async def resume_at_once() -> None:
        nonlocal resumed
        resumed += 1
        await scan.coordinator.resume_budget()

    scan.ledger.on_pause = resume_at_once
    with patch("security_analyzer.agent_engine.core.hooks.get_global_report_state", return_value=scan.ledger):
        await scan.start_root(calls=6)
        await scan.start_child("child-a", calls=6)
        await _wait_until(lambda: scan.ledger.cost >= 2.0)
        await scan.coordinator.pause_budget()
        await asyncio.wait_for(asyncio.gather(*scan.tasks(), return_exceptions=True), timeout=5.0)
        assert resumed >= 1
        assert _pause_flags(scan.coordinator) == (False, False)
        assert scan.ledger.cost == pytest.approx(12.0)
        assert {aid: str(s) for aid, s in scan.coordinator.statuses.items()} == {
            "root": "completed",
            "child-a": "completed",
        }

    for session in scan.sessions:
        session.close()


@pytest.mark.asyncio
async def test_operator_pause_gates_the_stop_policy_hooks() -> None:
    coordinator = AgentCoordinator()
    hooks = ReportUsageHooks(model="m", max_budget_usd=None)
    assert hooks.budget_policy == "stop"

    await coordinator.pause_budget()
    with pytest.raises(BudgetPausedError):
        await hooks.on_llm_start(_ctx(coordinator), MagicMock(), None, [])

    await coordinator.resume_budget()
    await hooks.on_llm_start(_ctx(coordinator), MagicMock(), None, [])


@pytest.mark.asyncio
async def test_a_user_message_lifts_only_the_limit_pause(tmp_path: Path) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "riftavyr", parent_id=None)
    session = open_agent_session("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)
    extensions: list[int] = []
    coordinator.set_budget_extender(lambda: extensions.append(1))

    await coordinator.pause_budget()
    await coordinator.park_for_budget("root")
    assert coordinator.statuses["root"] == "budget_paused"
    await coordinator.send("root", {"from": "user", "content": "keep going"})
    assert _pause_flags(coordinator) == (True, True)
    assert extensions == []
    assert coordinator.pending_counts["root"] == 1

    await coordinator.resume_budget()
    await coordinator.pause_for_budget("root")
    await coordinator.send("root", {"from": "user", "content": "keep going"})
    assert _pause_flags(coordinator) == (False, False)
    assert extensions == [1]
    session.close()


@pytest.mark.asyncio
async def test_snapshot_and_reset_keep_an_operator_pause() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "riftavyr", parent_id=None)
    await coordinator.pause_budget()
    snap = await coordinator.snapshot()

    restored = AgentCoordinator()
    await restored.restore(snap)
    assert _pause_flags(restored) == (True, True)
    await restored.reset_budget_stops(budget_stopped=False, reserve_stopped=False)
    assert _pause_flags(restored) == (True, True)

    await restored.resume_budget()
    await restored.pause_for_budget("root")
    await restored.reset_budget_stops(budget_stopped=False, reserve_stopped=False)
    assert _pause_flags(restored) == (False, False)
    assert restored.statuses["root"] == "waiting"


# ============================================================================
# merged from test_config_loader.py
# ============================================================================
"""Tests for security_analyzer.agent_engine.config.loader: JSON overrides, alias resolution, persistence."""


import json  # noqa: E402

from pydantic import AliasChoices, Field, ValidationError  # noqa: E402
from pydantic.fields import FieldInfo  # noqa: E402
from security_analyzer.agent_engine.config.settings import ContextSettings  # noqa: E402

if TYPE_CHECKING:
    from pathlib import Path as Path__m2


_LLM_ENV_KEYS = [
    "RIFTAVYR_AGENT_ACTION_APPROVALS",
    "RIFTAVYR_AGENT_ACTION_APPROVAL_MODE",
    "RIFTAVYR_AGENT_ACTION_APPROVAL_TOOLS",
    "RIFTAVYR_AGENT_ACTION_APPROVAL_MODEL",
    "RIFTAVYR_AGENT_ACTION_APPROVAL_THRESHOLD",
    "RIFTAVYR_AGENT_ACTION_APPROVAL_TIMEOUT_SECONDS",
    "RIFTAVYR_AGENT_ACTION_APPROVAL_ON_TIMEOUT",
    "ACTION_APPROVAL_API_KEY",
    "ACTION_APPROVAL_API_BASE",
    "RIFTAVYR_AGENT_LLM",
    "LLM_API_KEY",
    "OPENAI_API_KEY",
    "LLM_API_BASE",
    "OPENAI_API_BASE",
    "OPENAI_BASE_URL",
    "LITELLM_BASE_URL",
    "OLLAMA_API_BASE",
    "RIFTAVYR_AGENT_REASONING_EFFORT",
    "RIFTAVYR_AGENT_FORCE_REQUIRED_TOOL_CHOICE",
    "LLM_TIMEOUT",
    "PERPLEXITY_API_KEY",
    "EXA_API_KEY",
    "RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER",
    # RuntimeSettings
    "RIFTAVYR_AGENT_IMAGE",
    "RIFTAVYR_AGENT_RUNTIME_BACKEND",
    # TelemetrySettings
    "RIFTAVYR_AGENT_TELEMETRY",
    # JSON-object settings
    "LLM_EXTRA_HEADERS",
    "LLM_EXTRA_BODY",
    "RIFTAVYR_AGENT_DEDUPE_MODEL",
    "DEDUPE_LLM_EXTRA_HEADERS",
    "DEDUPE_LLM_EXTRA_BODY",
]


@pytest.fixture(autouse=False)
def _reset_loader_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reset module globals and clear known env vars for deterministic runs."""
    for key in _LLM_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", None)


# --------------------------------------------------------------------------- #
# _read_json_overrides
# --------------------------------------------------------------------------- #


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_missing_file(tmp_path: Path__m2) -> None:
    assert loader._read_json_overrides(tmp_path / "nope.json") == {}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_corrupt_json(tmp_path: Path__m2) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text("{not valid json", encoding="utf-8")
    assert loader._read_json_overrides(path) == {}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_non_dict_env(tmp_path: Path__m2) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": ["not", "a", "dict"]}), encoding="utf-8")
    assert loader._read_json_overrides(path) == {}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_maps_to_nested_settings(tmp_path: Path__m2) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text(
        json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "my-model", "PERPLEXITY_API_KEY": "pk"}}),
        encoding="utf-8",
    )
    assert loader._read_json_overrides(path) == {
        "llm": {"model": "my-model"},
        "integrations": {"perplexity_api_key": "pk"},
    }


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_maps_exa_and_provider(tmp_path: Path__m2) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text(
        json.dumps({"env": {"EXA_API_KEY": "exa-key", "RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER": "exa"}}),
        encoding="utf-8",
    )
    assert loader._read_json_overrides(path) == {
        "integrations": {"exa_api_key": "exa-key", "web_search_provider": "exa"},
    }


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_skips_keys_already_in_environ(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_LLM", "from-env")
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "from-file"}}), encoding="utf-8")
    # env wins -> the JSON value is not surfaced as an init kwarg.
    assert loader._read_json_overrides(path) == {}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_env_wins_across_field_aliases(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    # api_key resolves from AliasChoices("LLM_API_KEY", "OPENAI_API_KEY"). The env
    # sets one alias while the persisted file holds another. Env must still win, so
    # the stale file value must not be surfaced as an init kwarg (which outranks env).
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env")
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": {"LLM_API_KEY": "sk-file"}}), encoding="utf-8")
    assert loader._read_json_overrides(path) == {}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_env_wins_case_insensitively(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Settings use case_sensitive=False, so a lowercase env var also counts as set.
    monkeypatch.setenv("riftavyr_agent_llm", "from-env")
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "from-file"}}), encoding="utf-8")
    assert loader._read_json_overrides(path) == {}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_read_json_overrides_uses_json_when_no_alias_in_environ(tmp_path: Path__m2) -> None:
    # No alias of api_key is set in the environment -> the file value is used, even
    # when it is stored under a non-first alias.
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": {"OPENAI_API_KEY": "sk-file"}}), encoding="utf-8")
    assert loader._read_json_overrides(path) == {"llm": {"api_key": "sk-file"}}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_tool_output_max_bytes_rejects_sub_notice_values() -> None:
    with pytest.raises(ValidationError):
        ContextSettings(RIFTAVYR_AGENT_TOOL_OUTPUT_MAX_BYTES=64)


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_tool_output_max_bytes_accepts_floor() -> None:
    assert ContextSettings(RIFTAVYR_AGENT_TOOL_OUTPUT_MAX_BYTES=1024).tool_output_max_bytes == 1024


# --------------------------------------------------------------------------- #
# _aliases_for
# --------------------------------------------------------------------------- #


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_aliases_for_simple_alias() -> None:
    finfo = FieldInfo(alias="SIMPLE_ALIAS")
    assert loader._aliases_for(finfo) == ["SIMPLE_ALIAS"]


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_aliases_for_alias_choices() -> None:
    finfo: FieldInfo = Field(  # type: ignore[assignment]
        default=None,
        validation_alias=AliasChoices("FIRST", "SECOND"),
    )
    assert loader._aliases_for(finfo) == ["FIRST", "SECOND"]


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_aliases_for_string_validation_alias() -> None:
    finfo: FieldInfo = Field(default=None, validation_alias="STR_ALIAS")  # type: ignore[assignment]
    assert loader._aliases_for(finfo) == ["STR_ALIAS"]


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_aliases_for_no_alias() -> None:
    assert loader._aliases_for(FieldInfo()) == []


# --------------------------------------------------------------------------- #
# apply_config_override + load_settings round-trip
# --------------------------------------------------------------------------- #


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_apply_override_and_load_settings_round_trip(tmp_path: Path__m2) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text(
        json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "round-trip-model", "PERPLEXITY_API_KEY": "pk"}}),
        encoding="utf-8",
    )

    loader.apply_config_override(path)
    settings = loader.load_settings()

    assert settings.llm.model == "round-trip-model"
    assert settings.integrations.perplexity_api_key == "pk"
    # Second call is memoized -> same object.
    assert loader.load_settings() is settings


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_apply_config_override_invalidates_cache(tmp_path: Path__m2) -> None:
    first = tmp_path / "first.json"
    first.write_text(json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "first-model"}}), encoding="utf-8")
    second = tmp_path / "second.json"
    second.write_text(json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "second-model"}}), encoding="utf-8")

    loader.apply_config_override(first)
    assert loader.load_settings().llm.model == "first-model"

    loader.apply_config_override(second)
    assert loader.load_settings().llm.model == "second-model"


# --------------------------------------------------------------------------- #
# persist_current
# --------------------------------------------------------------------------- #


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_persist_current_writes_env_block(tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_LLM", "persisted-model")
    target = tmp_path / "sub" / "cli-config.json"
    loader.apply_config_override(target)

    loader.persist_current()

    assert target.exists()
    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"RIFTAVYR_AGENT_LLM": "persisted-model"}
    }


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_persist_current_keeps_file_values_when_env_is_unset(tmp_path: Path__m2) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    assert loader.load_settings().llm.model == "file-model"

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"RIFTAVYR_AGENT_LLM": "file-model", "LLM_API_KEY": "file-key"}
    }


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_persist_current_env_overrides_file_value(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "file-model", "PERPLEXITY_API_KEY": "file-pplx"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("PERPLEXITY_API_KEY", "env-pplx")

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"RIFTAVYR_AGENT_LLM": "file-model", "PERPLEXITY_API_KEY": "env-pplx"}
    }


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_linked_llm_model_change_drops_stored_key_and_base(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps(
            {
                "env": {
                    "RIFTAVYR_AGENT_LLM": "file-model",
                    "LLM_API_KEY": "file-key",
                    "LLM_API_BASE": "http://file-base",
                    "PERPLEXITY_API_KEY": "pplx",
                }
            }
        ),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("RIFTAVYR_AGENT_LLM", "env-model")

    llm = loader.load_settings().llm
    assert llm.model == "env-model"
    assert llm.api_key is None
    assert llm.api_base is None

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"RIFTAVYR_AGENT_LLM": "env-model", "PERPLEXITY_API_KEY": "pplx"}
    }


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_linked_llm_key_change_drops_stored_model(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("LLM_API_KEY", "new-key")

    assert loader.load_settings().llm.model is None

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"LLM_API_KEY": "new-key"}}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_linked_llm_secondary_alias_in_env_is_not_a_change(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("LLM_API_KEY", "file-key")
    monkeypatch.setenv("OPENAI_API_KEY", "unrelated-global-key")

    llm = loader.load_settings().llm
    assert llm.model == "file-model"
    assert llm.api_key == "file-key"

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"RIFTAVYR_AGENT_LLM": "file-model", "LLM_API_KEY": "file-key"}
    }


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_linked_llm_unchanged_env_keeps_stored_key(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("RIFTAVYR_AGENT_LLM", "file-model")

    assert loader.load_settings().llm.api_key == "file-key"

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"RIFTAVYR_AGENT_LLM": "file-model", "LLM_API_KEY": "file-key"}
    }


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_persist_current_env_alias_replaces_other_alias_in_file(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(json.dumps({"env": {"OPENAI_API_KEY": "old-key"}}), encoding="utf-8")
    loader.apply_config_override(target)
    monkeypatch.setenv("LLM_API_KEY", "new-key")

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"LLM_API_KEY": "new-key"}}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_persist_current_empty_env_clears_file_value(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"RIFTAVYR_AGENT_LLM": "file-model", "PERPLEXITY_API_KEY": "pplx"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("PERPLEXITY_API_KEY", "")

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"RIFTAVYR_AGENT_LLM": "file-model"}}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_persist_current_empty_primary_alias_does_not_save_sibling(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(json.dumps({"env": {"PERPLEXITY_API_KEY": "pplx"}}), encoding="utf-8")
    loader.apply_config_override(target)
    monkeypatch.setenv("LLM_API_KEY", "")
    monkeypatch.setenv("OPENAI_API_KEY", "sibling-key")

    assert loader.load_settings().llm.api_key == ""

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"PERPLEXITY_API_KEY": "pplx"}}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_persist_current_replaces_corrupt_file(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text("{not json", encoding="utf-8")
    loader.apply_config_override(target)
    monkeypatch.setenv("RIFTAVYR_AGENT_LLM", "env-model")

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"RIFTAVYR_AGENT_LLM": "env-model"}}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
@pytest.mark.parametrize(
    ("env_var", "section", "field"),
    [
        ("LLM_EXTRA_HEADERS", "llm", "extra_headers"),
        ("LLM_EXTRA_BODY", "llm", "extra_body"),
        ("DEDUPE_LLM_EXTRA_HEADERS", "dedupe", "extra_headers"),
        ("DEDUPE_LLM_EXTRA_BODY", "dedupe", "extra_body"),
    ],
)
def test_persisted_json_object_setting_reloads_without_env(
    tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch, env_var: str, section: str, field: str
) -> None:
    loader.apply_config_override(tmp_path / "cli-config.json")
    monkeypatch.setenv(env_var, '{"X-Tenant": "acme"}')
    loader.load_settings()
    loader.persist_current()
    monkeypatch.delenv(env_var)
    loader.apply_config_override(tmp_path / "cli-config.json")

    settings = loader.load_settings()

    assert getattr(getattr(settings, section), field) == {"X-Tenant": "acme"}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_json_object_setting_saved_as_object_still_loads(tmp_path: Path__m2) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"LLM_EXTRA_BODY": {"service_tier": "flex"}}}), encoding="utf-8"
    )
    loader.apply_config_override(target)

    assert loader.load_settings().llm.extra_body == {"service_tier": "flex"}


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_invalid_saved_json_object_setting_is_rejected(tmp_path: Path__m2) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(json.dumps({"env": {"LLM_EXTRA_BODY": "not json"}}), encoding="utf-8")
    loader.apply_config_override(target)

    with pytest.raises(ValidationError):
        loader.load_settings()


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_saved_string_setting_is_not_json_decoded(tmp_path: Path__m2) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(json.dumps({"env": {"RIFTAVYR_AGENT_LLM": '{"not": "decoded"}'}}), encoding="utf-8")
    loader.apply_config_override(target)

    assert loader.load_settings().llm.model == '{"not": "decoded"}'


@_merge_pytest.mark.usefixtures('_reset_loader_state')
def test_persist_current_sets_0600_mode(tmp_path: Path__m2, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIFTAVYR_AGENT_LLM", "persisted-model")
    target = tmp_path / "cli-config.json"
    loader.apply_config_override(target)

    loader.persist_current()

    assert target.stat().st_mode & 0o777 == 0o600


# ============================================================================
# merged from test_mcp_resilience__runner__threat_model_tool.py
# ============================================================================
import pytest as _merge_pytest  # noqa: E402

# ============================================================================
# merged from test_mcp_resilience.py
# ============================================================================
"""Fast regression tests for MCP failure handling and lifecycle resilience."""


from datetime import UTC, datetime, timedelta  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
from agents.exceptions import UserError  # noqa: E402
from mcp.shared.exceptions import McpError  # noqa: E402
from mcp.types import ErrorData  # noqa: E402
from security_analyzer.agent_engine.tools.mcp import BearerAuth, McpConnectionConfig  # noqa: E402
from security_analyzer.agent_engine.tools.mcp import session as mcp_session  # noqa: E402
from security_analyzer.agent_engine.tools.mcp.failures import FailureInfo, HttpStatusRecorder, classify  # noqa: E402


def _built_server(server: Any) -> Any:
    return mcp_client.BuiltMcpServer(server, None)


def _http_error(status: int, *, retry_after: str | None = None) -> httpx.HTTPStatusError:
    request = httpx.Request(
        "POST",
        "https://provider.example/tools?token=secret-query",
        headers={"Authorization": "Bearer secret-header"},
        content=b"secret-body",
    )
    response = httpx.Response(
        status,
        request=request,
        headers={"Retry-After": retry_after} if retry_after else None,
    )
    return httpx.HTTPStatusError("provider failure", request=request, response=response)


@pytest.mark.parametrize(
    ("exc", "kind"),
    [
        (_http_error(401), "auth"),
        (_http_error(403), "permission"),
        (_http_error(429), "rate_limit"),
        (_http_error(503), "server"),
        (_http_error(404), "protocol"),
        (httpx.ReadTimeout("timed out"), "timeout"),
        (httpx.ConnectError("disconnected"), "transport"),
        (McpError(ErrorData(code=-1, message="bad response")), "protocol"),
        (UserError("Failed to call tool: HTTP error 403"), "permission"),
    ],
)
def test_classifies_failures(exc: BaseException, kind: str) -> None:
    assert classify(exc).kind == kind


def test_classifies_nested_exception_groups_by_specificity() -> None:
    error = ExceptionGroup(
        "outer",
        [ExceptionGroup("inner", [httpx.ConnectError("down"), _http_error(401)])],
    )
    info = classify(error)
    assert info.kind == "auth"
    assert info.status == 401
    assert info.retryable is False


def test_classifies_permission_before_rate_limit() -> None:
    error = ExceptionGroup("outer", [_http_error(429), _http_error(403)])
    info = classify(error)
    assert info.kind == "permission"
    assert info.status == 403
    assert info.retryable is False


@pytest.mark.parametrize("control_flow", [SystemExit, KeyboardInterrupt])
@pytest.mark.asyncio
async def test_control_flow_exceptions_propagate(
    control_flow: type[BaseException],
) -> None:
    server = _sequence_server("control-flow", control_flow("stop"))
    session = mcp_session.SupervisedMcpSession.adopt(server, name="control-flow")

    with pytest.raises(control_flow):
        await session.dispatch("read", {}, label="control_flow")

    await session.aclose()


@pytest.mark.asyncio
async def test_retry_after_parses_seconds_and_http_date() -> None:
    seconds = HttpStatusRecorder()
    await seconds(_http_error(429, retry_after="12").response)
    assert seconds.take() is not None
    assert seconds.take() is None

    date = (datetime.now(UTC) + timedelta(seconds=20)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    recorder = HttpStatusRecorder()
    await recorder(_http_error(429, retry_after=date).response)
    info = recorder.take()
    assert info is not None
    retry_after = info.retry_after
    assert retry_after is not None
    assert 0 <= retry_after <= 20


@pytest.mark.asyncio
async def test_successful_response_clears_previous_auth_failure() -> None:
    recorder = HttpStatusRecorder()
    await recorder(_http_error(401).response)
    request = httpx.Request("POST", "https://provider.example/tools")
    await recorder(httpx.Response(200, request=request))
    assert recorder.take() is None


@pytest.mark.asyncio
async def test_recorder_only_keeps_non_sensitive_request_metadata() -> None:
    recorder = HttpStatusRecorder()
    response = _http_error(500, retry_after="3").response
    await recorder(response)
    info = recorder.take()
    assert info == FailureInfo(
        "server",
        500,
        "Internal Server Error",
        3,
        "POST",
        "/tools",
    )
    assert "secret" not in repr(info)
    assert recorder.take() is None


def _config(name: str, **kwargs: Any) -> McpConnectionConfig:
    return McpConnectionConfig(
        name=name,
        url="https://provider.example/mcp",
        auth=BearerAuth(token="secret-token"),  # noqa: S106  # nosec B106
        **kwargs,
    )


async def _no_sleep(_delay: float) -> None:
    return None


def _zero_delay(_attempt: int, _retry_after: float | None) -> float:
    return 0


def _sequence_server(name: str, error: BaseException | None = None) -> Any:
    server = FakeMCPServer(name, [_mcp_tool("read")])
    original_call_tool = server.call_tool

    async def call_tool(tool_name: str, arguments: dict[str, Any] | None, meta: Any = None) -> Any:
        if error is not None:
            raise error
        return await original_call_tool(tool_name, arguments, meta)

    server.call_tool = call_tool
    return server


def _list_tools_error_server(name: str, error: BaseException) -> Any:
    server = FakeMCPServer(name, [_mcp_tool("read")])

    async def list_tools(*_args: Any, **_kwargs: Any) -> Any:
        raise error

    server.list_tools = list_tools
    return server


@pytest.mark.asyncio
async def test_rate_limit_retries_and_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mcp_session, "_retry_delay", _zero_delay)
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    builds = iter(
        [
            _sequence_server("rate", _http_error(429, retry_after="0")),
            _sequence_server("rate"),
        ]
    )
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(next(builds)))
    session = mcp_session.SupervisedMcpSession(_config("rate"))
    assert await session.start()
    result = await session.dispatch("read", {}, label="rate_read")
    assert result == {"type": "text", "text": "routed:read"}
    assert session.is_dead is False
    await session.aclose()


@pytest.mark.asyncio
async def test_server_exhaustion_quarantines_then_revives(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mcp_session, "_retry_delay", _zero_delay)
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    clock = [100.0]
    monkeypatch.setattr("security_analyzer.agent_engine.tools.mcp.session.time.monotonic", lambda: clock[0])
    builds = iter(
        [
            _sequence_server("quarantine", _http_error(500)),
            _sequence_server("quarantine", _http_error(500)),
            _sequence_server("quarantine", _http_error(500)),
            _sequence_server("quarantine"),
        ]
    )
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(next(builds)))
    session = mcp_session.SupervisedMcpSession(_config("quarantine"))
    assert await session.start()
    result = await session.dispatch("read", {}, label="quarantine_read")
    assert result["success"] is False
    assert session.is_dead is False
    assert session.is_unavailable is True
    assert session.server is None
    clock[0] += 31
    result = await session.dispatch("read", {}, label="quarantine_read")
    assert result == {"type": "text", "text": "routed:read"}
    await session.aclose()


@pytest.mark.asyncio
async def test_success_resets_quarantine_strikes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A quarantine strike must be cleared by a successful revival, so transient
    # failure bursts separated by successes do not accumulate toward permanent
    # retirement. Without the reset, three such bursts would mark the connection
    # dead even though it recovered between each one.
    monkeypatch.setattr(mcp_session, "_retry_delay", _zero_delay)
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    clock = [100.0]
    monkeypatch.setattr("security_analyzer.agent_engine.tools.mcp.session.time.monotonic", lambda: clock[0])
    builds = iter(
        [
            _sequence_server("strikes", _http_error(500)),
            _sequence_server("strikes", _http_error(500)),
            _sequence_server("strikes", _http_error(500)),
            _sequence_server("strikes"),
        ]
    )
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(next(builds)))
    session = mcp_session.SupervisedMcpSession(_config("strikes"))
    assert await session.start()

    # First burst exhausts three attempts and quarantines: one strike.
    result = await session.dispatch("read", {}, label="strikes_read")
    assert result["success"] is False
    assert session._quarantine_count == 1

    # The revive succeeds, which must clear the strike back to zero.
    clock[0] += 31
    result = await session.dispatch("read", {}, label="strikes_read")
    assert result == {"type": "text", "text": "routed:read"}
    assert session._quarantine_count == 0
    assert session.is_dead is False
    await session.aclose()


@pytest.mark.asyncio
async def test_auth_failure_dies_without_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    builds = [_sequence_server("auth", _http_error(401))]
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(builds.pop()))
    session = mcp_session.SupervisedMcpSession(_config("auth"))
    assert await session.start()
    result = await session.dispatch("read", {}, label="auth_read")
    assert result["success"] is False
    assert session.is_dead is True
    assert builds == []
    await session.aclose()


@pytest.mark.parametrize(
    ("status", "name"),
    [(403, "permission-call"), (400, "protocol-call")],
)
@pytest.mark.asyncio
async def test_call_http_rejection_preserves_session(
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    name: str,
) -> None:
    first = _sequence_server(name, _http_error(status))
    second = _sequence_server(name)
    builds = iter([first, second])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(next(builds)))

    session = mcp_session.SupervisedMcpSession(_config(name))
    assert await session.start()
    result = await session.dispatch("read", {}, label=f"{name}_read")
    assert result["success"] is False
    assert "not the connection" in result["content"]
    assert session.is_dead is False
    assert session.is_unavailable is False
    assert session._quarantine_count == 0

    result = await session.dispatch("read", {}, label=f"{name}_read")
    assert result == {"type": "text", "text": "routed:read"}
    assert session.is_dead is False
    await session.aclose()


@pytest.mark.asyncio
async def test_call_jsonrpc_error_preserves_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A JSON-RPC error is a well-formed reply to this request, so the session stays
    # up: no reconnect, no retry, no quarantine. The streamable-HTTP client also
    # synthesizes one (status-less "Session terminated") for an HTTP 404, which some
    # providers return for a missing resource.
    error = McpError(ErrorData(code=32600, message="Session terminated"))
    builds = 0

    def build(_config: Any) -> Any:
        nonlocal builds
        builds += 1
        return _built_server(_sequence_server("rpc-error", error))

    monkeypatch.setattr(mcp_client, "_build_server", build)
    monkeypatch.setattr(mcp_session, "_retry_delay", _zero_delay)

    session = mcp_session.SupervisedMcpSession(_config("rpc-error"))
    assert await session.start()
    result = await session.dispatch("read", {}, label="rpc_error_read")
    assert result["success"] is False
    assert "not the connection" in result["content"]
    assert "still available" in result["content"]
    assert session.is_dead is False
    assert session.is_unavailable is False
    assert session._quarantine_count == 0
    assert builds == 1
    await session.aclose()


@pytest.mark.asyncio
async def test_list_tools_during_quarantine_reports_temporary_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mcp_session, "_retry_delay", _zero_delay)
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    clock = [100.0]
    monkeypatch.setattr("security_analyzer.agent_engine.tools.mcp.session.time.monotonic", lambda: clock[0])
    builds = iter([_sequence_server("cooldown", _http_error(500)) for _ in range(3)])
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(next(builds)))
    session = mcp_session.SupervisedMcpSession(_config("cooldown"))
    assert await session.start()
    await session.dispatch("read", {}, label="cooldown_read")
    assert session.is_unavailable is True

    with pytest.raises(mcp_session.McpConnectionUnavailableError) as excinfo:
        await session.list_tools()
    message = str(excinfo.value)
    assert "temporarily unavailable" in message
    assert "retrying in about 30 seconds" in message
    assert "rest of this run" not in message
    await session.aclose()


@pytest.mark.asyncio
async def test_call_http_403_during_list_tools_dies() -> None:
    server = _list_tools_error_server("connect-403", _http_error(403))
    session = mcp_session.SupervisedMcpSession.adopt(
        server,
        name="connect-403",
        config=_config("connect-403"),
    )

    with pytest.raises(mcp_session.McpConnectionUnavailableError):
        await session.list_tools()
    assert session.is_dead is True
    await session.aclose()


@pytest.mark.asyncio
async def test_cancelled_call_uses_recorded_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = HttpStatusRecorder()
    first = _sequence_server("cancelled", asyncio.CancelledError())
    second = _sequence_server("cancelled")
    builds = iter(
        [
            mcp_client.BuiltMcpServer(first, recorder),
            mcp_client.BuiltMcpServer(second, None),
        ]
    )
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: next(builds))
    monkeypatch.setattr(mcp_session, "_retry_delay", _zero_delay)
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)

    session = mcp_session.SupervisedMcpSession(_config("cancelled"))
    assert await session.start()
    await recorder(_http_error(503).response)
    result = await session.dispatch("read", {}, label="cancelled_read")
    assert result == {"type": "text", "text": "routed:read"}
    await session.aclose()


@pytest.mark.asyncio
async def test_build_server_passes_explicit_http_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class Server:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)

    monkeypatch.setattr(mcp_client, "MCPServerStreamableHttp", Server)
    config = _config(
        "values",
        http_timeout_seconds=11,
        sse_read_timeout_seconds=22,
        session_timeout_seconds=33,
    )
    mcp_client._build_server(config)
    assert captured["params"]["timeout"] == 11
    assert captured["params"]["sse_read_timeout"] == 22
    assert captured["client_session_timeout_seconds"] == 33
    factory = captured["params"]["httpx_client_factory"]
    client = factory(headers={}, timeout=httpx.Timeout(1), auth=None)
    assert client.event_hooks["response"]
    await client.aclose()


@pytest.mark.asyncio
async def test_same_name_sessions_share_concurrency_cap() -> None:
    active = 0
    peak = 0

    def slow_server() -> Any:
        server = FakeMCPServer("cap", [_mcp_tool("read")])
        original_call_tool = server.call_tool

        async def call_tool(
            tool_name: str, arguments: dict[str, Any] | None, meta: Any = None
        ) -> Any:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            return await original_call_tool(tool_name, arguments, meta)

        server.call_tool = call_tool
        return server

    first = slow_server()
    second = slow_server()
    config = _config("cap", max_concurrent_calls=1)
    left = mcp_session.SupervisedMcpSession.adopt(first, name="cap", config=config)
    right = mcp_session.SupervisedMcpSession.adopt(second, name="cap", config=config)
    await asyncio.gather(
        left.dispatch("read", {}, label="cap_read"),
        right.dispatch("read", {}, label="cap_read"),
    )
    assert peak == 1
    await left.aclose()
    await right.aclose()


def test_same_name_semaphore_works_across_event_loops() -> None:
    async def run_once() -> None:
        server = FakeMCPServer("loop-cap", [_mcp_tool("read")])
        session = mcp_session.SupervisedMcpSession.adopt(
            server,
            name="loop-cap",
            config=_config("loop-cap", max_concurrent_calls=1),
        )
        assert await session.dispatch("read", {}, label="loop_cap_read") == {
            "type": "text",
            "text": "routed:read",
        }
        await session.aclose()

    asyncio.run(run_once())
    asyncio.run(run_once())


@pytest.mark.asyncio
async def test_resilience_logs_do_not_include_request_secrets(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(mcp_session, "_retry_delay", _zero_delay)
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    server = _sequence_server("redaction", _http_error(401))
    monkeypatch.setattr(mcp_client, "_build_server", lambda _config: _built_server(server))
    session = mcp_session.SupervisedMcpSession(_config("redaction"))
    assert await session.start()
    with caplog.at_level("WARNING"):
        await session.dispatch("read", {}, label="redaction_read")
    assert "secret-token" not in caplog.text
    assert "secret-query" not in caplog.text
    assert "secret-header" not in caplog.text
    assert "secret-body" not in caplog.text
    await session.aclose()


# ============================================================================
# merged from test_runner.py
# ============================================================================
"""Combined tests from: test_runner_interrupt.py, test_runner_teardown.py."""




# ----------------------------------------------------------------------------
# Merged from test_runner_interrupt.py
# ----------------------------------------------------------------------------


def _wire_runner(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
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
        return {"client": object(), "session": object(), "proxy_backend": None}

    async def _cleanup(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(runner, "build_root_task", lambda _scan_config: "task")
    monkeypatch.setattr(runner, "build_scope_context", lambda _scan_config: "")
    monkeypatch.setattr(runner, "make_model_settings", lambda *_a, **_k: ModelSettings())
    monkeypatch.setattr(runner, "build_riftavyr_agent_agent", lambda **_kwargs: object())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_kwargs: lambda **_k: object())
    monkeypatch.setattr(runner, "open_agent_session", lambda _root_id, _db: object())


def _root_status(coordinator: AgentCoordinator) -> str:
    roots = [aid for aid, parent in coordinator.parent_of.items() if parent is None]
    assert len(roots) == 1
    return coordinator.statuses[roots[0]]


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, asyncio.CancelledError])
@pytest.mark.asyncio
async def test_user_interrupt_leaves_the_root_running_for_resume(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, interrupt: type[BaseException]
) -> None:
    _wire_runner(monkeypatch, tmp_path)

    async def _interrupt(*_args: Any, **_kwargs: Any) -> None:
        raise interrupt()

    monkeypatch.setattr(runner, "run_agent_loop", _interrupt)
    coordinator = AgentCoordinator()

    with pytest.raises(interrupt):
        await runner.run_riftavyr_agent_scan(
            scan_config={"targets": [], "scan_mode": "deep"},
            scan_id="scan-test",
            image="img",
            coordinator=coordinator,
        )

    assert _root_status(coordinator) == "running"


@pytest.mark.asyncio
async def test_a_real_crash_still_marks_root_failed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _wire_runner(monkeypatch, tmp_path)

    async def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner, "run_agent_loop", _boom)
    coordinator = AgentCoordinator()

    with pytest.raises(RuntimeError, match="boom"):
        await runner.run_riftavyr_agent_scan(
            scan_config={"targets": [], "scan_mode": "deep"},
            scan_id="scan-test",
            image="img",
            coordinator=coordinator,
        )

    assert _root_status(coordinator) == "failed"


# ----------------------------------------------------------------------------
# Merged from test_runner_teardown.py
# ----------------------------------------------------------------------------


def _wire_runner_runner_teardown(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: tmp_path)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: tmp_path)
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: lambda: None)
    monkeypatch.setattr(runner, "set_scan_id", lambda _scan_id: None)

    settings = _settings()
    monkeypatch.setattr(runner, "load_settings", lambda: settings)
    monkeypatch.setattr(runner, "configure_sdk_model_defaults", lambda _s: None)
    monkeypatch.setattr(runner, "uses_chat_completions_tool_schema", lambda _m, _s: False)
    monkeypatch.setattr(todo_tools, "hydrate_todos_from_disk", lambda _d: None)
    monkeypatch.setattr(notes_tools, "hydrate_notes_from_disk", lambda _d: None)

    async def _create_or_reuse(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {"client": object(), "session": object(), "proxy_backend": None}

    async def _cleanup(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(runner, "build_root_task", lambda _c: "task")
    monkeypatch.setattr(runner, "build_scope_context", lambda _c: "")
    monkeypatch.setattr(runner, "make_model_settings", lambda *_a, **_k: ModelSettings())
    monkeypatch.setattr(runner, "build_riftavyr_agent_agent", lambda **_k: object())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_k: lambda **_kk: object())
    monkeypatch.setattr(runner, "open_agent_session", lambda _root_id, _db: object())


def _settings() -> Any:
    return types.SimpleNamespace(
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


@pytest.mark.asyncio
async def test_a_live_child_is_settled_before_sessions_close(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _wire_runner_runner_teardown(monkeypatch, tmp_path)
    coordinator = AgentCoordinator()
    child_started = asyncio.Event()
    child_task: dict[str, asyncio.Task[None]] = {}

    async def _root_finishes(**kwargs: Any) -> None:
        root_id = kwargs["agent_id"]

        async def _child_mid_turn() -> None:
            child_started.set()
            await asyncio.sleep(3600)

        await coordinator.register("child", "Child", parent_id=root_id)
        task = asyncio.create_task(_child_mid_turn())
        child_task["t"] = task
        await coordinator.attach_runtime("child", task=task)
        await child_started.wait()

    monkeypatch.setattr(runner, "run_agent_loop", _root_finishes)

    await runner.run_riftavyr_agent_scan(
        scan_config={"targets": [], "scan_mode": "deep"},
        scan_id="scan-test",
        image="img",
        coordinator=coordinator,
    )

    task = child_task["t"]
    assert task.done(), "the child task was left running past scan teardown"
    assert task.cancelled(), "the child was not cancelled cleanly on a finish"


@pytest.mark.parametrize(("root_status", "logged"), [("completed", False), ("stopped", True)])
@pytest.mark.asyncio
async def test_missing_finish_is_logged_only_when_root_did_not_complete(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    caplog: pytest.LogCaptureFixture,
    root_status: str,
    logged: bool,
) -> None:
    _wire_runner_runner_teardown(monkeypatch, tmp_path)
    coordinator = AgentCoordinator()

    async def _root_ends_with_text(**kwargs: Any) -> Any:
        await coordinator.set_status(kwargs["agent_id"], root_status)
        return types.SimpleNamespace(final_output="The review is complete.")

    monkeypatch.setattr(runner, "run_agent_loop", _root_ends_with_text)

    await runner.run_riftavyr_agent_scan(
        scan_config={"targets": [], "scan_mode": "deep"},
        scan_id="scan-test",
        image="img",
        coordinator=coordinator,
    )

    assert ("ended without calling finish_scan" in caplog.text) is logged


# ============================================================================
# merged from test_threat_model_tool.py
# ============================================================================
"""Tests for the run-scoped threat model store."""


import subprocess  # noqa: E402
from typing import TYPE_CHECKING  # noqa: E402

from ai_agent.engine.agent_engine.agents.factory import _BASE_TOOLS  # noqa: E402
from security_analyzer.agent_engine.tools.threat_model import tools as threat_model_tools  # noqa: E402
from security_analyzer.agent_engine.tools.threat_model.tools import (  # noqa: E402
    _amend_impl,
    _get_impl,
    _save_impl,
    amend_threat_model,
    get_threat_model,
    hydrate_threat_models_from_disk,
    save_threat_model,
)

if TYPE_CHECKING:
    from pathlib import Path


_MODEL = """# Threat Model

## Overview
A multi-tenant billing API. Product code lives in `api/`; `scripts/` is
developer-only tooling and is not deployed.

## Trust Boundaries and Assumptions
Requests arrive from untrusted tenants through `api/router.py`. The tenant id
is taken from the signed session, never from the request body. Operators
configure webhooks; developers control migrations.

## Attack Surface and Attacker Stories
The public REST surface and the webhook receiver are attacker-reachable. A
realistic story is a tenant reading another tenant's invoices. Local CLI
tooling is not a realistic surface.

## Severity Calibration
Critical: cross-tenant write. High: cross-tenant read. Medium: authenticated
self-scoped information leak. Low: verbose errors.
"""


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["/usr/bin/env", "git", *args], cwd=repo, check=True)  # noqa: S603


def _make_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-qm", "init")
    return repo


@pytest.fixture(autouse=False)
def _empty_store() -> None:
    """Each test is its own run, so it starts with an empty, unmirrored store."""
    threat_model_tools._MODELS.clear()
    threat_model_tools._store_path = None


@_merge_pytest.mark.usefixtures('_empty_store')
def test_missing_model_reports_not_found(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)

    result = _get_impl(str(repo))

    assert result["success"] is True
    assert result["found"] is False
    assert "save_threat_model" in result["message"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_saved_model_round_trips(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)

    assert _save_impl(str(repo), _MODEL, "RIFTAVYR Agent")["success"] is True
    result = _get_impl(str(repo))

    assert result["found"] is True
    assert "multi-tenant billing API" in result["content"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_nothing_is_written_outside_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The model must not outlive the scan, so nothing may land in the home dir."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    repo = _make_repo(tmp_path)

    _save_impl(str(repo), _MODEL, "root")
    _amend_impl(str(repo), _ADDENDUM, "agent-a")

    assert list(home.rglob("*")) == []


@_merge_pytest.mark.usefixtures('_empty_store')
def test_a_new_run_starts_without_the_model(tmp_path: Path) -> None:
    """A later scan of the same target inherits nothing from this one."""
    repo = _make_repo(tmp_path)
    hydrate_threat_models_from_disk(tmp_path / "first-run")
    _save_impl(str(repo), _MODEL, "root")

    hydrate_threat_models_from_disk(tmp_path / "second-run")  # a different scan

    assert _get_impl(str(repo))["found"] is False


@_merge_pytest.mark.usefixtures('_empty_store')
def test_resuming_the_same_run_keeps_the_model(tmp_path: Path) -> None:
    """A resumed scan is the same scan, so its agents keep the shared baseline."""
    state_dir = tmp_path / "state"
    repo = _make_repo(tmp_path)
    hydrate_threat_models_from_disk(state_dir)
    _save_impl(str(repo), _MODEL, "root")
    _amend_impl(str(repo), _ADDENDUM, "agent-a")

    threat_model_tools._MODELS.clear()  # what the resuming process starts from
    hydrate_threat_models_from_disk(state_dir)

    result = _get_impl(str(repo))
    assert result["found"] is True
    assert [a["content"] for a in result["amendments"]] == [_ADDENDUM]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_model_survives_a_new_revision_within_the_run(tmp_path: Path) -> None:
    """The model is not pinned to a revision; a commit mid-run does not drop it."""
    repo = _make_repo(tmp_path)
    _save_impl(str(repo), _MODEL, None)

    (repo / "next.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "next.py")
    _git(repo, "commit", "-qm", "next")

    result = _get_impl(str(repo))

    assert result["found"] is True
    assert "multi-tenant billing API" in result["content"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_store_is_keyed_per_repository(tmp_path: Path) -> None:
    first = _make_repo(tmp_path, "first")
    second = _make_repo(tmp_path, "second")
    _save_impl(str(first), _MODEL, None)

    assert _get_impl(str(second))["found"] is False


@_merge_pytest.mark.usefixtures('_empty_store')
def test_rejects_model_missing_required_sections(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    thin = _MODEL.replace("## Severity Calibration", "## Notes")

    result = _save_impl(str(repo), thin, None)

    assert result["success"] is False
    assert "severity calibration" in result["error"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_rejects_stub_model(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)

    result = _save_impl(str(repo), "overview trust boundaries attack surface", None)

    assert result["success"] is False
    assert "too thin" in result["error"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_rejects_empty_target() -> None:
    result = _get_impl("   ")
    assert result["success"] is False
    assert "target cannot be empty" in result["error"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_tools_are_registered() -> None:
    assert get_threat_model in _BASE_TOOLS
    assert save_threat_model in _BASE_TOOLS


_ADDENDUM = (
    "The base model calls the webhook receiver operator-controlled. It is "
    "unauthenticated in `api/webhooks.py:31`, so treat its body as attacker-controlled."
)


@_merge_pytest.mark.usefixtures('_empty_store')
def test_amendment_is_returned_with_the_model(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _save_impl(str(repo), _MODEL, "root")

    assert _amend_impl(str(repo), _ADDENDUM, "webhook-agent")["success"] is True
    result = _get_impl(str(repo))

    assert result["content"] == _MODEL.strip()
    assert [a["content"] for a in result["amendments"]] == [_ADDENDUM]
    assert result["amendments"][0]["by"] == "webhook-agent"


@_merge_pytest.mark.usefixtures('_empty_store')
def test_amendments_accumulate_without_overwriting(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _save_impl(str(repo), _MODEL, "root")

    _amend_impl(str(repo), _ADDENDUM, "agent-a")
    second = "The `scripts/` directory ships in the container image; it is not dev-only."
    _amend_impl(str(repo), second + " See `Dockerfile:14`.", "agent-b")

    amendments = _get_impl(str(repo))["amendments"]
    assert len(amendments) == 2
    assert [a["by"] for a in amendments] == ["agent-a", "agent-b"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_amend_requires_an_existing_model(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)

    result = _amend_impl(str(repo), _ADDENDUM, None)

    assert result["success"] is False
    assert "save_threat_model" in result["error"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_amend_rejects_a_stub(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _save_impl(str(repo), _MODEL, "root")

    assert _amend_impl(str(repo), "looks wrong", None)["success"] is False


@_merge_pytest.mark.usefixtures('_empty_store')
def test_save_clears_amendments_and_says_so(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _save_impl(str(repo), _MODEL, "root")
    _amend_impl(str(repo), _ADDENDUM, "agent-a")

    result = _save_impl(str(repo), _MODEL.replace("billing API", "billing service"), "root")

    assert result["amendments_cleared"] == 1
    assert "cleared" in result["message"]
    assert "amendments" not in _get_impl(str(repo))


@_merge_pytest.mark.usefixtures('_empty_store')
def test_amend_tool_is_registered() -> None:
    assert amend_threat_model in _BASE_TOOLS


_BLACKBOX_MODEL = _MODEL.replace(
    "Product code lives in `api/`; `scripts/` is\ndeveloper-only tooling and is not deployed.",
    "Only the deployed surface is visible; no source. Inferred from recon.",
)


@_merge_pytest.mark.usefixtures('_empty_store')
def test_blackbox_target_round_trips() -> None:
    target = "https://app.example.com"

    assert _save_impl(target, _BLACKBOX_MODEL, "recon")["success"] is True
    result = _get_impl(target)

    assert result["found"] is True
    assert "Inferred from recon" in result["content"]


@_merge_pytest.mark.usefixtures('_empty_store')
def test_blackbox_target_spellings_share_one_model() -> None:
    _save_impl("https://App.Example.com:443/", _BLACKBOX_MODEL, "recon")

    for spelling in ("https://app.example.com", "app.example.com", "https://app.example.com/"):
        assert _get_impl(spelling)["found"] is True, spelling

    assert _get_impl("https://other.example.com")["found"] is False


@_merge_pytest.mark.usefixtures('_empty_store')
def test_blackbox_target_can_be_amended() -> None:
    target = "https://app.example.com"
    _save_impl(target, _BLACKBOX_MODEL, "recon")

    addendum = (
        "The model infers /admin is IP-restricted. It is reachable with any "
        "authenticated session; the restriction is only on /admin/settings."
    )
    assert _amend_impl(target, addendum, "authz-agent")["success"] is True
    assert _get_impl(target)["amendments"][0]["content"] == addendum


@_merge_pytest.mark.usefixtures('_empty_store')
def test_checkout_and_its_remote_are_the_same_target(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _git(repo, "remote", "add", "origin", "https://github.com/acme/billing.git")
    _save_impl(str(repo), _MODEL, "root")

    clone = _make_repo(tmp_path, "clone")
    _git(clone, "remote", "add", "origin", "https://github.com/acme/billing.git")

    assert _get_impl(str(clone))["found"] is True


@_merge_pytest.mark.usefixtures('_empty_store')
def test_path_on_a_known_host_resolves_to_the_scan_target() -> None:
    scan_targets = ["https://app.example.com"]
    _save_impl("https://app.example.com", _BLACKBOX_MODEL, "root", scan_targets)

    # An agent testing one page names that page, not the scan's target string.
    assert _get_impl("https://app.example.com/admin/login", scan_targets)["found"] is True


@_merge_pytest.mark.usefixtures('_empty_store')
def test_two_scan_targets_on_one_host_stay_separate() -> None:
    scan_targets = ["https://example.com/tenant-a", "https://example.com/tenant-b"]
    _save_impl("https://example.com/tenant-a", _BLACKBOX_MODEL, "root", scan_targets)

    assert _get_impl("https://example.com/tenant-b", scan_targets)["found"] is False


@_merge_pytest.mark.usefixtures('_empty_store')
def test_unknown_host_is_not_snapped_onto_the_scan_target() -> None:
    scan_targets = ["https://app.example.com"]
    _save_impl("https://app.example.com", _BLACKBOX_MODEL, "root", scan_targets)

    assert _get_impl("https://unrelated.test", scan_targets)["found"] is False


@_merge_pytest.mark.usefixtures('_empty_store')
def test_empty_target_falls_back_to_a_single_scan_target() -> None:
    scan_targets = ["https://app.example.com"]
    _save_impl("", _BLACKBOX_MODEL, "root", scan_targets)

    assert _get_impl("", scan_targets)["found"] is True
    assert _get_impl("https://app.example.com")["found"] is True


@_merge_pytest.mark.usefixtures('_empty_store')
def test_repository_subdirectory_shares_the_repository_model(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    (repo / "src").mkdir()
    _save_impl(str(repo), _MODEL, "root")

    assert _get_impl(str(repo / "src"))["found"] is True


@_merge_pytest.mark.usefixtures('_empty_store')
def test_checkout_and_its_clone_url_are_one_identity(tmp_path: Path) -> None:
    """The model an agent saves inside the checkout must be visible to an agent
    that names the same repository by the URL it was cloned from."""
    repo = _make_repo(tmp_path)
    _git(repo, "remote", "add", "origin", "https://github.com/acme/billing.git")
    _save_impl(str(repo), _MODEL, "root")

    assert _get_impl("https://github.com/acme/billing")["found"] is True
    assert _get_impl("https://github.com/acme/billing.git")["found"] is True


@_merge_pytest.mark.usefixtures('_empty_store')
def test_ssh_and_https_remotes_are_one_identity(tmp_path: Path) -> None:
    """One repository cloned over scp-style SSH and over HTTPS is one target."""
    over_ssh = _make_repo(tmp_path, "ssh-clone")
    _git(over_ssh, "remote", "add", "origin", "git@github.com:acme/billing.git")
    _save_impl(str(over_ssh), _MODEL, "root")

    over_https = _make_repo(tmp_path, "https-clone")
    _git(over_https, "remote", "add", "origin", "https://github.com/acme/billing.git")

    assert _get_impl(str(over_https))["found"] is True


@_merge_pytest.mark.usefixtures('_empty_store')
def test_different_repositories_on_one_host_stay_separate(tmp_path: Path) -> None:
    first = _make_repo(tmp_path, "billing")
    _git(first, "remote", "add", "origin", "git@github.com:acme/billing.git")
    _save_impl(str(first), _MODEL, "root")

    second = _make_repo(tmp_path, "payments")
    _git(second, "remote", "add", "origin", "git@github.com:acme/payments.git")

    assert _get_impl(str(second))["found"] is False


# ============================================================================
# merged from test_web_search.py
# ============================================================================
from typing import TYPE_CHECKING  # noqa: E402

import pytest  # noqa: E402
import requests  # noqa: E402
from security_analyzer.agent_engine.config.settings import IntegrationSettings  # noqa: E402
from security_analyzer.agent_engine.tools.web_search import tool  # noqa: E402

from security_analyzer.agent_engine.interface.environment import _missing_web_search_vars  # noqa: E402

if TYPE_CHECKING:
    from typing import Self


class _FakeResponse:
    def __init__(self, body: dict[str, Any]) -> None:
        self._body = body
        self.headers: dict[str, str] = {}

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._body


def test_auto_prefers_exa_when_both_keys_set() -> None:
    integrations = IntegrationSettings(PERPLEXITY_API_KEY="pk", EXA_API_KEY="ek")
    assert tool._resolve_provider(integrations) == ("exa", "ek")


def test_auto_falls_back_to_perplexity_when_only_perplexity_is_set() -> None:
    integrations = IntegrationSettings(PERPLEXITY_API_KEY="pk")
    assert tool._resolve_provider(integrations) == ("perplexity", "pk")


def test_explicit_exa_ignores_a_configured_perplexity_key() -> None:
    integrations = IntegrationSettings(
        PERPLEXITY_API_KEY="pk",
        EXA_API_KEY="ek",
        RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER="exa",
    )
    assert tool._resolve_provider(integrations) == ("exa", "ek")


def test_explicit_perplexity_ignores_a_configured_exa_key() -> None:
    integrations = IntegrationSettings(
        PERPLEXITY_API_KEY="pk",
        EXA_API_KEY="ek",
        RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER="perplexity",
    )
    assert tool._resolve_provider(integrations) == ("perplexity", "pk")


def test_explicit_exa_without_a_key_names_only_exa() -> None:
    integrations = IntegrationSettings(
        PERPLEXITY_API_KEY="pk",
        RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER="exa",
    )
    resolved = tool._resolve_provider(integrations)
    assert isinstance(resolved, dict)
    assert resolved["success"] is False
    assert "EXA_API_KEY" in resolved["error"]
    assert "PERPLEXITY_API_KEY" not in resolved["error"]


def test_no_keys_names_both_providers() -> None:
    resolved = tool._resolve_provider(IntegrationSettings())
    assert isinstance(resolved, dict)
    assert "EXA_API_KEY or PERPLEXITY_API_KEY" in resolved["error"]


def test_exa_content_requests_summaries_and_renders_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_post(url: str, **kwargs: Any) -> _FakeResponse:
        captured["url"] = url
        captured["headers"] = kwargs["headers"]
        captured["json"] = kwargs["json"]
        return _FakeResponse(
            {
                "results": [
                    {
                        "url": "https://nvd.example/cve",
                        "title": "NVD entry",
                        "summary": "  CVE-2024-0001 is a heap overflow.  ",
                    },
                    {"id": "https://blog.example/post"},
                    "not-a-dict",
                    {"title": "no url"},
                ],
            }
        )

    monkeypatch.setattr(requests, "post", fake_post)

    content = tool._exa_content("ek", "OpenSSH 7.4 RCE?", "auto", 5)

    assert captured["url"] == "https://api.exa.ai/search"
    assert captured["headers"]["x-api-key"] == "ek"
    assert captured["json"]["query"] == "OpenSSH 7.4 RCE?"
    assert captured["json"]["type"] == "auto"
    assert captured["json"]["numResults"] == 5
    assert captured["json"]["contents"] == {"summary": {"query": tool._EXA_SUMMARY_PROMPT}}
    assert content == (
        "### NVD entry\nhttps://nvd.example/cve\nCVE-2024-0001 is a heap overflow.\n\n"
        "### https://blog.example/post\nhttps://blog.example/post"
    )


def test_exa_content_renders_a_result_without_contents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        requests,
        "post",
        lambda *_a, **_kw: _FakeResponse(
            {"results": [{"url": "https://ex.example", "title": "Ex"}]}
        ),
    )
    assert tool._exa_content("ek", "q", "auto", 5) == "### Ex\nhttps://ex.example"


@pytest.mark.parametrize("body", [{}, {"results": None}, {"results": []}, {"results": ["x"]}])
def test_exa_content_rejects_empty_results(
    monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]
) -> None:
    monkeypatch.setattr(requests, "post", lambda *_a, **_kw: _FakeResponse(body))
    with pytest.raises(ValueError, match="no results"):
        tool._exa_content("ek", "q", "auto", 5)


def test_do_search_reports_empty_exa_results_as_unexpected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Settings:
        integrations = IntegrationSettings(EXA_API_KEY="ek")

    monkeypatch.setattr(tool, "load_settings", _Settings)
    monkeypatch.setattr(requests, "post", lambda *_a, **_kw: _FakeResponse({}))

    result = tool._do_search("q")

    assert result["success"] is False
    assert "unexpected response" in result["error"]


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, ["EXA_API_KEY", "PERPLEXITY_API_KEY"]),
        ({"EXA_API_KEY": "ek"}, []),
        ({"PERPLEXITY_API_KEY": "pk"}, []),
        ({"RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER": "exa", "PERPLEXITY_API_KEY": "pk"}, ["EXA_API_KEY"]),
        ({"RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER": "exa", "EXA_API_KEY": "ek"}, []),
        ({"RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER": "perplexity", "EXA_API_KEY": "ek"}, ["PERPLEXITY_API_KEY"]),
        ({"RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER": "perplexity", "PERPLEXITY_API_KEY": "pk"}, []),
    ],
)
def test_environment_validation_follows_provider_rules(
    env: dict[str, str], expected: list[str]
) -> None:
    integrations = IntegrationSettings.model_validate(env)
    assert _missing_web_search_vars(integrations) == expected


def test_exa_search_type_and_num_results_are_configurable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class _Settings:
        integrations = IntegrationSettings(
            EXA_API_KEY="ek",
            RIFTAVYR_AGENT_EXA_SEARCH_TYPE="deep-reasoning",
            RIFTAVYR_AGENT_EXA_NUM_RESULTS=3,
        )

    def fake_post(_url: str, **kwargs: Any) -> _FakeResponse:
        captured["json"] = kwargs["json"]
        return _FakeResponse({"results": [{"url": "https://ex.example", "title": "Ex"}]})

    monkeypatch.setattr(tool, "load_settings", _Settings)
    monkeypatch.setattr(requests, "post", fake_post)

    assert tool._do_search("q")["success"] is True
    assert captured["json"]["type"] == "deep-reasoning"
    assert captured["json"]["numResults"] == 3


def test_exa_page_text_requests_full_text_and_renders_pages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_post(url: str, **kwargs: Any) -> _FakeResponse:
        captured["url"] = url
        captured["headers"] = kwargs["headers"]
        captured["json"] = kwargs["json"]
        return _FakeResponse(
            {
                "results": [
                    {
                        "url": "https://nvd.example/cve",
                        "title": "NVD entry",
                        "text": "  Full advisory body.  ",
                    },
                    {"url": "https://empty.example", "text": "   "},
                    "not-a-dict",
                    {"text": "no url"},
                ],
            }
        )

    monkeypatch.setattr(requests, "post", fake_post)

    content, fetched = tool._exa_page_text("ek", ["https://nvd.example/cve"])

    assert captured["url"] == "https://api.exa.ai/contents"
    assert captured["headers"]["x-api-key"] == "ek"
    assert captured["json"] == {"urls": ["https://nvd.example/cve"], "text": True}
    assert content == "### NVD entry\nhttps://nvd.example/cve\n\nFull advisory body."
    assert fetched == {"https://nvd.example/cve"}


def test_exa_page_text_truncates_a_long_page(monkeypatch: pytest.MonkeyPatch) -> None:
    body = "A" * (tool._EXA_PAGE_MAX_CHARS + 500)
    monkeypatch.setattr(
        requests,
        "post",
        lambda *_a, **_kw: _FakeResponse(
            {"results": [{"url": "https://ex.example", "text": body}]}
        ),
    )
    content, _fetched = tool._exa_page_text("ek", ["https://ex.example"])
    assert "truncated at" in content
    assert content.count("A") == tool._EXA_PAGE_MAX_CHARS


@pytest.mark.parametrize("body", [{}, {"results": []}, {"results": [{"url": "u"}]}])
def test_exa_page_text_rejects_pages_without_text(
    monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]
) -> None:
    monkeypatch.setattr(requests, "post", lambda *_a, **_kw: _FakeResponse(body))
    with pytest.raises(ValueError, match="no page contents"):
        tool._exa_page_text("ek", ["https://ex.example"])


@pytest.mark.parametrize("urls", [[], ["", "   "]])
def test_do_get_contents_requires_a_url(urls: list[str]) -> None:
    result = tool._do_get_contents(urls)
    assert result["success"] is False
    assert "at least one URL" in result["error"]


def test_do_get_contents_caps_the_url_count() -> None:
    urls = [f"https://ex{index}.example" for index in range(tool._EXA_MAX_CONTENT_URLS + 1)]
    result = tool._do_get_contents(urls)
    assert result["success"] is False
    assert "Too many URLs" in result["error"]


def test_do_get_contents_needs_an_exa_key(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Settings:
        integrations = IntegrationSettings(PERPLEXITY_API_KEY="pk")

    monkeypatch.setattr(tool, "load_settings", _Settings)

    result = tool._do_get_contents(["https://ex.example"])

    assert result["success"] is False
    assert "EXA_API_KEY" in result["error"]


def test_do_get_contents_refuses_a_perplexity_pinned_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Settings:
        integrations = IntegrationSettings(
            EXA_API_KEY="ek",
            PERPLEXITY_API_KEY="pk",
            RIFTAVYR_AGENT_WEB_SEARCH_PROVIDER="perplexity",
        )

    monkeypatch.setattr(tool, "load_settings", _Settings)

    result = tool._do_get_contents(["https://ex.example"])

    assert result["success"] is False
    assert "web_search" in result["error"]


def test_do_get_contents_returns_page_text(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Settings:
        integrations = IntegrationSettings(EXA_API_KEY="ek")

    monkeypatch.setattr(tool, "load_settings", _Settings)
    monkeypatch.setattr(tool, "_exa_page_text", lambda *_a: ("page", {"https://ex.example"}))

    result = tool._do_get_contents([" https://ex.example "])

    assert result == {
        "success": True,
        "urls": ["https://ex.example"],
        "provider": "exa",
        "content": "page",
    }


def test_do_get_contents_reports_urls_exa_did_not_return(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Settings:
        integrations = IntegrationSettings(EXA_API_KEY="ek")

    monkeypatch.setattr(tool, "load_settings", _Settings)
    monkeypatch.setattr(
        requests,
        "post",
        lambda *_a, **_kw: _FakeResponse(
            {"results": [{"url": "https://ok.example/", "text": "Body."}]}
        ),
    )

    result = tool._do_get_contents(["https://ok.example", "https://blocked.example"])

    assert result["success"] is True
    assert result["urls"] == ["https://ok.example"]
    assert result["failed_urls"] == ["https://blocked.example"]
    assert "1 of 2" in result["warning"]
    assert "blocked.example" not in result["content"]


def test_normalize_url_folds_only_scheme_and_host() -> None:
    assert tool._normalize_url("HTTPS://Ex.Example/Path/") == tool._normalize_url(
        "https://ex.example/Path"
    )
    assert tool._normalize_url("https://ex.example/Path") != tool._normalize_url(
        "https://ex.example/path"
    )
    assert tool._normalize_url("https://ex.example/p?Q=A") != tool._normalize_url(
        "https://ex.example/p?q=a"
    )


def test_do_get_contents_omits_the_warning_when_every_page_returns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Settings:
        integrations = IntegrationSettings(EXA_API_KEY="ek")

    monkeypatch.setattr(tool, "load_settings", _Settings)
    monkeypatch.setattr(
        requests,
        "post",
        lambda *_a, **_kw: _FakeResponse(
            {
                "results": [
                    {"url": "https://a.example", "text": "A."},
                    {"url": "https://b.example", "text": "B."},
                ]
            }
        ),
    )

    result = tool._do_get_contents(["https://a.example", "https://b.example"])

    assert result["urls"] == ["https://a.example", "https://b.example"]
    assert "failed_urls" not in result
    assert "warning" not in result


def test_do_get_contents_sanitizes_a_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Settings:
        integrations = IntegrationSettings(EXA_API_KEY="ek")

    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise requests.exceptions.ConnectionError

    monkeypatch.setattr(tool, "load_settings", _Settings)
    monkeypatch.setattr(requests, "post", boom)

    result = tool._do_get_contents(["https://ex.example"])

    assert result["success"] is False
    assert "network error" in result["error"]
    assert "ek" not in result["error"]


def test_do_search_reports_the_provider_it_used(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Settings:
        integrations = IntegrationSettings(EXA_API_KEY="ek")

    monkeypatch.setattr(tool, "load_settings", _Settings)
    monkeypatch.setattr(tool, "_exa_content", lambda *_a: "answer")

    result = tool._do_search("OpenSSH 7.4 RCE?")

    assert result == {
        "success": True,
        "query": "OpenSSH 7.4 RCE?",
        "provider": "exa",
        "content": "answer",
    }
