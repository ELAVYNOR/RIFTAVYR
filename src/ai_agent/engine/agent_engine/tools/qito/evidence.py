"""Agent-facing, scan-scoped retrieval for QITO externalized evidence."""
from __future__ import annotations
from ai_agent.engine import host as _engine_host

import json
from typing import Any

from agents import RunContextWrapper, function_tool

qc = _engine_host.load("", "qito_client")
REF_PREFIX = _engine_host.load("qito_client", "REF_PREFIX")
redact_secrets = _engine_host.load("qito_client", "redact_secrets")


@function_tool(timeout=20, strict_mode=False)
async def qito_retrieve_evidence(
    ctx: RunContextWrapper,
    reference: str,
    offset: int = 0,
    max_chars: int = 12000,
) -> str:
    """Retrieve a page of original evidence referenced by a qito://evidence/... token.

    Retrieval is restricted to the active scan workspace. Secret values are
    redacted before evidence is returned to the model. Use offset/next_offset
    to page through large artifacts rather than requesting the entire artifact.
    """
    context = ctx.context if isinstance(ctx.context, dict) else {}
    workspace = context.get("workspace")
    if workspace is None or not getattr(workspace, "scan_id", None):
        return json.dumps({
            "status": "unavailable",
            "reason": "active scan workspace is required for evidence retrieval",
        })
    if not isinstance(reference, str) or not reference.startswith(REF_PREFIX) or len(reference) > 128:
        return json.dumps({"status": "invalid", "reason": "invalid QITO evidence reference"})
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        return json.dumps({"status": "invalid", "reason": "offset must be a non-negative integer"})
    if isinstance(max_chars, bool) or not isinstance(max_chars, int):
        return json.dumps({"status": "invalid", "reason": "max_chars must be an integer"})

    limit = min(max(max_chars, 500), 20000)
    try:
        original = qc.retrieve_evidence(reference, workspace=workspace)
    except (OSError, ValueError, TypeError) as exc:
        return json.dumps({
            "status": "unavailable",
            "reason": f"evidence storage error: {type(exc).__name__}",
        })
    if original is None:
        return json.dumps({
            "status": "not_found",
            "reason": "evidence reference is not present in the active scan or failed integrity validation",
        })

    safe_text = redact_secrets(original)
    if offset > len(safe_text):
        return json.dumps({"status": "invalid", "reason": "offset exceeds evidence length"})
    chunk = safe_text[offset:offset + limit]
    next_offset = offset + len(chunk)
    return json.dumps({
        "status": "ok",
        "reference": reference,
        "offset": offset,
        "content": chunk,
        "total_chars": len(safe_text),
        "next_offset": next_offset if next_offset < len(safe_text) else None,
        "complete": next_offset >= len(safe_text),
        "secrets_redacted": safe_text != original,
    }, ensure_ascii=False)
