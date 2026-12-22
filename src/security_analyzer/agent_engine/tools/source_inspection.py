# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Agent tools exposing only explicitly mounted, read-only source trees."""
from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from security_analyzer.source_access import (
    list_readonly_source_roots,
    read_readonly_source_file,
)


def _roots(ctx: RunContextWrapper) -> list[dict[str, Any]]:
    context = ctx.context if isinstance(ctx.context, dict) else {}
    return list_readonly_source_roots(context.get("local_sources"))


@function_tool(timeout=20)
async def source_list_readonly_roots(ctx: RunContextWrapper) -> str:
    """List only source trees explicitly mounted read-only for this scan."""
    rows = [
        {"workspace_subdir": item["workspace_subdir"], "access": "read_only"}
        for item in _roots(ctx)
    ]
    return json.dumps({"sources": rows, "count": len(rows)}, sort_keys=True)


@function_tool(timeout=20)
async def source_read_file(
    ctx: RunContextWrapper,
    workspace_subdir: str,
    relative_path: str,
) -> str:
    """Read a bounded source/config file from an explicitly read-only source mount.

    Absolute paths, traversal, symlinks, secret files and unsupported binary
    extensions are rejected. This tool has no write operation.
    """
    if not isinstance(workspace_subdir, str) or not isinstance(relative_path, str):
        return json.dumps({"status": "denied", "reason": "paths must be strings"})
    selected = next((row for row in _roots(ctx) if row["workspace_subdir"] == workspace_subdir), None)
    if selected is None:
        return json.dumps({"status": "denied", "reason": "no matching read-only source mount"})
    result = read_readonly_source_file(selected["root"], relative_path)
    result["workspace_subdir"] = workspace_subdir
    return json.dumps(result, ensure_ascii=False)


__all__ = ["source_list_readonly_roots", "source_read_file"]
