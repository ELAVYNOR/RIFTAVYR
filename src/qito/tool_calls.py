"""QITO tool-call text protocol: tools are described in the prompt, calls are parsed out of the reply."""
from __future__ import annotations

import json
import re
from typing import Any, Mapping, Sequence

MARKER = "```tool_calls"
_FENCE = re.compile(r"```tool_calls\s*(.*?)```", re.DOTALL)


def render_tools_prompt(tools: Sequence[Mapping[str, Any]]) -> str:
    if not tools:
        return ""
    lines = [
        "You can call tools. To call one or more tools, reply with a block exactly like this and nothing after it:",
        MARKER,
        '[{"name": "<tool name>", "arguments": {"<param>": "<value>"}}]',
        "```",
        "Available tools:",
    ]
    for tool in tools:
        lines.append(json.dumps(
            {"name": tool.get("name"), "description": tool.get("description", ""),
             "parameters": tool.get("parameters", {})}, default=str, sort_keys=True))
    return "\n".join(lines)


def render_tool_calls(calls: Sequence[Mapping[str, Any]]) -> str:
    return f"{MARKER}\n{json.dumps(list(calls), default=str)}\n```"


def visible_text(text: str) -> str:
    """Text safe to show while a reply is still streaming (never exposes a tool block)."""
    index = text.find(MARKER)
    if index >= 0:
        return text[:index]
    for size in range(len(MARKER) - 1, 0, -1):
        if text.endswith(MARKER[:size]):
            return text[:-size]
    return text


def parse_tool_calls(text: str) -> tuple[str, list[dict[str, Any]]]:
    calls: list[dict[str, Any]] = []
    for block in _FENCE.findall(text or ""):
        try:
            data = json.loads(block)
        except json.JSONDecodeError:
            continue
        if isinstance(data, Mapping):
            data = data.get("tool_calls", [data])
        if not isinstance(data, list):
            continue
        for item in data:
            if isinstance(item, Mapping) and isinstance(item.get("name"), str) and item["name"]:
                args = item.get("arguments", {})
                if not isinstance(args, str):
                    args = json.dumps(args if args is not None else {}, default=str)
                calls.append({"id": str(item.get("id") or ""), "name": item["name"], "arguments": args})
    if not calls:
        return text, []
    return _FENCE.sub("", text).strip(), calls
