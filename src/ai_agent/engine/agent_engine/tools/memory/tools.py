# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Agent SDK tools for persistent evidence-aware investigation memory."""
from __future__ import annotations

import json
import threading
from typing import Any

from agents import RunContextWrapper, function_tool

from ai_agent.engine import host as _engine_host
from ai_agent.memory.agent_memory import AgentMemory

_MEMORY_LOCK = threading.RLock()
_MEMORY_BY_WORKSPACE: dict[str, AgentMemory] = {}


def _inner(ctx: RunContextWrapper) -> dict[str, Any]:
    return ctx.context if isinstance(ctx.context, dict) else {}


def _memory(ctx: RunContextWrapper) -> tuple[AgentMemory, dict[str, Any]]:
    inner = _inner(ctx)
    workspace = inner.get("workspace")
    if workspace is None or not getattr(workspace, "scan_id", None):
        raise RuntimeError("persistent memory is unavailable: scan workspace missing")
    key = str(workspace.resolve_path("agent_runtime/memory.jsonl"))
    with _MEMORY_LOCK:
        memory = _MEMORY_BY_WORKSPACE.get(key)
        if memory is None:
            memory = AgentMemory(workspace)
            _MEMORY_BY_WORKSPACE[key] = memory
    return memory, inner


def _json_list(raw: str, field: str, *, maximum: int) -> list[str]:
    try:
        value = json.loads(raw or "[]")
    except json.JSONDecodeError as exc:
        raise ValueError(f"{field} must be a JSON array") from exc
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{field} must be an array with at most {maximum} values")
    if any(not isinstance(item, str) or not item.strip() for item in value):
        raise ValueError(f"{field} entries must be non-empty strings")
    return list(dict.fromkeys(item.strip() for item in value))


def _validate_evidence_refs(workspace: Any, evidence_refs: list[str]) -> None:
    if not evidence_refs:
        return
    UnifiedEvidenceStore = _engine_host.load("verification.unified_evidence", "UnifiedEvidenceStore")

    store = UnifiedEvidenceStore(workspace)
    try:
        for evidence_id in evidence_refs:
            store.get(evidence_id)
    finally:
        store.close()


def _record_result(record) -> dict[str, Any]:
    return {
        "memory_id": record.memory_id,
        "scan_id": record.scan_id,
        "agent_id": record.agent_id,
        "kind": record.kind,
        "content": record.content,
        "confidence": record.confidence,
        "evidence_refs": list(record.evidence_refs),
        "endpoint_id": record.endpoint_id,
        "task_id": record.task_id,
        "visibility": record.visibility,
        "importance": record.importance,
        "tags": list(record.tags),
        "verification_state": "unverified",
        "created_at": record.created_at,
    }


@function_tool(timeout=20)
async def remember_investigation(
    ctx: RunContextWrapper,
    kind: str,
    content: str,
    evidence_refs: str = "[]",
    endpoint_id: str | None = None,
    task_id: str | None = None,
    visibility: str = "shared",
    importance: int = 3,
    tags: str = "[]",
    confidence: str = "medium",
) -> str:
    """Persist a redacted investigation observation or decision across agent restarts.

    Memory is advisory only and is NEVER proof of a vulnerability. Use evidence_refs
    to link existing unified evidence IDs; every supplied ID is validated against
    this scan's evidence store. Default visibility is shared with other agents.
    Use private visibility for agent-local working notes. Do not store credentials,
    cookies, bearer tokens, API keys, or raw request/response bodies.
    """
    try:
        memory, inner = _memory(ctx)
        refs = _json_list(evidence_refs, "evidence_refs", maximum=100)
        tag_values = _json_list(tags, "tags", maximum=AgentMemory.MAX_TAGS)
        workspace = inner["workspace"]
        _validate_evidence_refs(workspace, refs)
        active_task = inner.get("adaptive_task_id")
        if active_task and task_id and str(active_task) != task_id:
            raise ValueError("task_id must match the active adaptive task")
        record = memory.add(
            agent_id=str(inner.get("agent_id") or "unknown"),
            kind=kind,
            content=content,
            confidence=confidence,
            evidence_refs=tuple(refs),
            endpoint_id=endpoint_id,
            task_id=task_id or (str(active_task) if active_task else None),
            visibility=visibility,
            importance=importance,
            tags=tuple(tag_values),
        )
        return json.dumps(
            {"success": True, "memory": _record_result(record),
             "notice": "Advisory memory only; `evidence_verification` remains verification authority."},
            ensure_ascii=False,
        )
    except (ValueError, TypeError, RuntimeError, KeyError) as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)


@function_tool(timeout=20)
async def recall_investigation_memory(
    ctx: RunContextWrapper,
    query: str = "",
    endpoint_id: str | None = None,
    task_id: str | None = None,
    tags: str = "[]",
    limit: int = 20,
) -> str:
    """Search this scan's memory. Returns your private records plus shared agent memory.

    Results contain redacted text and evidence IDs, not protected evidence payloads.
    Memory records are unverified context; retrieve and inspect referenced evidence
    before relying on an observation.
    """
    try:
        memory, inner = _memory(ctx)
        tag_values = _json_list(tags, "tags", maximum=AgentMemory.MAX_TAGS)
        rows = memory.search(
            query,
            agent_id=str(inner.get("agent_id") or "unknown"),
            endpoint_id=endpoint_id,
            task_id=task_id,
            tags=tuple(tag_values),
            limit=limit,
        )
        return json.dumps(
            {"success": True, "records": [_record_result(row) for row in rows],
             "count": len(rows), "verification_authority": "stage_19"},
            ensure_ascii=False,
        )
    except (ValueError, TypeError, RuntimeError, KeyError) as exc:
        return json.dumps({"success": False, "error": str(exc), "records": []},
                          ensure_ascii=False)


@function_tool(timeout=20)
async def checkpoint_investigation(
    ctx: RunContextWrapper,
    summary: str,
    evidence_refs: str = "[]",
) -> str:
    """Save a durable checkpoint of completed work, active work and next steps.

    Include task IDs, endpoint IDs, evidence IDs and blockers. Never include secret
    values. The checkpoint is advisory; active task state remains in the adaptive
    planner and permissions are rechecked by the normal scope/approval controls.
    """
    try:
        memory, inner = _memory(ctx)
        refs = _json_list(evidence_refs, "evidence_refs", maximum=100)
        _validate_evidence_refs(inner["workspace"], refs)
        active_task = inner.get("adaptive_task_id")
        record = memory.checkpoint(
            agent_id=str(inner.get("agent_id") or "unknown"),
            content=summary,
            task_id=str(active_task) if active_task else None,
            evidence_refs=tuple(refs),
        )
        return json.dumps({"success": True, "memory": _record_result(record)},
                          ensure_ascii=False)
    except (ValueError, TypeError, RuntimeError, KeyError) as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
