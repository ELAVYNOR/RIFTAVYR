# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Agent-facing tools for evidence-triggered follow-up planning."""
from __future__ import annotations

import json
import logging
import re
from typing import Any

from agents import RunContextWrapper, function_tool

from ai_agent.engine import host as _engine_host

current_assessment_mode = _engine_host.load("agent_engine.core.scope_guard", "current_assessment_mode")
require_in_scope = _engine_host.load("agent_engine.core.scope_guard", "require_in_scope")
validate_adaptive_task_permissions = _engine_host.load("agent_engine.core.scope_guard", "validate_adaptive_task_permissions")
normalize_endpoint = _engine_host.load("discovery.endpoint_normalizer", "normalize_endpoint")
UnifiedEndpointInventory = _engine_host.load("discovery.inventory_store", "UnifiedEndpointInventory")
AdaptiveInvestigationPlanner = _engine_host.load("intelligence.adaptive_planner", "AdaptiveInvestigationPlanner")
scrub_text = _engine_host.load("utils.redaction", "scrub_text")
UnifiedEvidenceStore = _engine_host.load("verification.unified_evidence", "UnifiedEvidenceStore")

logger = logging.getLogger(__name__)


def _inner(ctx: RunContextWrapper) -> dict[str, Any]:
    return ctx.context if isinstance(ctx.context, dict) else {}


def _planner(workspace: Any) -> AdaptiveInvestigationPlanner:
    return AdaptiveInvestigationPlanner(workspace)


async def _active_child_count(coordinator: Any, current_agent_id: str) -> int:
    try:
        parents, statuses, _, _ = await coordinator.graph_snapshot()
    except Exception:  # noqa: BLE001
        return 0
    return sum(
        1 for agent_id, status in statuses.items()
        if agent_id != current_agent_id
        and parents.get(agent_id) is not None
        and status in {"running", "waiting", "budget_paused"}
    )


def _task_instruction(task: dict[str, Any]) -> str:
    evidence = ", ".join(task.get("evidence_ids") or [])
    return (
        "RIFTAVYR adaptive follow-up task. This is a hypothesis, not a finding.\n"
        f"Task ID: {task['task_id']}\n"
        f"Target: {task['method']} {task['endpoint_url']}\n"
        f"Vulnerability class: {task['vulnerability_class']}\n"
        f"Specialist profile: {task.get('specialist_profile') or task.get('specialist', 'general')}\n"
        f"Reason: {task['reason']}\n"
        f"Discovery: {task.get('discovery_summary', '')}\n"
        f"Supporting evidence IDs: {evidence or '(none)'}\n"
        f"Identity context: {task.get('identity_id') or 'anonymous'}. Use only a registered, valid session; never impersonate another identity.\n"
        f"Execution budget: at most {task['execution_budget']['max_turns']} model turns.\n"
        + (
            "Permissions: remain in scope and read-only; state-changing tests are blocked. "
            if current_assessment_mode() == "active"
            else "Permissions: remain in scope; configured state-changing tests require explicit human approval. "
        )
        + "Destructive actions and permission escalation are never allowed. Do not create a "
        "confirmed vulnerability; report observations, counter-evidence, and unresolved work. "
        "Record test outcomes with record_test_coverage and preserve evidence references. "
        "`evidence_verification` remains the independent verification authority."
    )


def _validate_task_dispatch(task: dict[str, Any], workspace: Any) -> None:
    """Fail closed when a persisted task's scope, permission or identity is stale."""
    endpoint_url = str(task.get("endpoint_url") or "")
    if not endpoint_url:
        raise PermissionError("Adaptive task has no endpoint URL")
    require_in_scope(endpoint_url)
    validate_adaptive_task_permissions(task.get("required_permissions"))
    identity_id = str(task.get("identity_id") or "anonymous")
    if identity_id != "anonymous":
        get_endpoint_coverage_registry = _engine_host.load("intelligence.coverage_registry", "get_endpoint_coverage_registry")

        identity_map = (
            get_endpoint_coverage_registry(workspace).snapshot()
            .get("summary", {}).get("identity_coverage", {})
        )
        identity = identity_map.get(identity_id) if isinstance(identity_map, dict) else None
        if (
            not isinstance(identity, dict)
            or identity.get("authenticated") is not True
            or identity.get("session_valid") is not True
        ):
            raise PermissionError("Adaptive task identity is no longer authenticated and valid")


async def _dispatch_created_tasks(
    *,
    ctx: RunContextWrapper,
    inner: dict[str, Any],
    planner: AdaptiveInvestigationPlanner,
    tasks: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if not planner.policy.get("auto_dispatch", True):
        return []
    coordinator = inner.get("coordinator")
    spawner = inner.get("spawn_child_agent")
    parent_id = inner.get("agent_id")
    if coordinator is None or not callable(spawner) or not isinstance(parent_id, str):
        return []
    if planner.stop_reason(coordinator):
        return []
    dispatched: list[dict[str, Any]] = []
    max_active = int(planner.policy.get("max_active_dynamic_agents", 3))
    for task in tasks:
        if await _active_child_count(coordinator, parent_id) >= max_active:
            break
        try:
            _validate_task_dispatch(task, inner.get("workspace"))
            from ai_agent.engine.agent_engine.skills import validate_requested_skills

            skills = list(task.get("skills") or [])
            skill_error = validate_requested_skills(skills)
            if skill_error:
                planner.mark_status(task["task_id"], "BLOCKED", reason=skill_error[:1000])
                continue
            result = await spawner(
                parent_ctx=inner,
                name=str(task["specialist"]),
                task=_task_instruction(task),
                skills=skills,
                parent_history=list(ctx.turn_input) if ctx.turn_input else [],
                max_turns=int(task["execution_budget"]["max_turns"]),
                adaptive_task_id=str(task["task_id"]),
            )
            if not isinstance(result, dict) or not result.get("success") or not result.get("agent_id"):
                reason = str((result or {}).get("error") or "specialist dispatch failed")
                planner.mark_status(task["task_id"], "FAILED", reason=reason[:1000])
                continue
            planner.mark_dispatched(task["task_id"], str(result["agent_id"]))
            dispatched.append({
                "task_id": task["task_id"],
                "agent_id": result["agent_id"],
                "specialist": task["specialist"],
            })
        except Exception as exc:
            logger.exception("Adaptive task dispatch failed for %s", task.get("task_id"))
            try:
                planner.mark_status(
                    task["task_id"], "BLOCKED",
                    reason=f"Dispatch refused or failed ({type(exc).__name__})",
                )
            except Exception:
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
    return dispatched


@function_tool(timeout=60)
async def record_investigation_discovery(
    ctx: RunContextWrapper,
    endpoint_url: str,
    observation: str,
    method: str = "GET",
    signal_type: str = "technical_signal",
    evidence_ids: list[str] | None = None,
    parent_task_id: str = "",
    identity_id: str = "anonymous",
) -> str:
    """Record a bounded discovery and create evidence-backed adaptive follow-up tasks.

    Use this when investigation reveals a new endpoint or a security-relevant
    signal not represented by the initial threat model. The endpoint is
    normalized and checked against the locked scan scope. The observation is
    stored as agent-originated, unverified evidence. Deterministic trigger rules
    may create specialist tasks; eligible tasks are dispatched under the
    existing child-agent, scope, and tool-permission controls.

    This tool does not execute vulnerability tests or confirm findings.
    """
    inner = _inner(ctx)
    workspace = inner.get("workspace")
    agent_id = inner.get("agent_id")
    if workspace is None or not getattr(workspace, "scan_id", None):
        return json.dumps({"success": False, "error": "Scan workspace unavailable"})
    if not isinstance(agent_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", agent_id):
        return json.dumps({"success": False, "error": "Agent identity unavailable"})
    if not isinstance(identity_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", identity_id or "anonymous"):
        return json.dumps({"success": False, "error": "identity_id must be a registered-style identifier"})
    if signal_type not in {"endpoint_discovery", "technical_signal", "authentication_signal", "workflow_signal", "source_signal"}:
        return json.dumps({"success": False, "error": "Unsupported signal_type"})
    if not isinstance(observation, str) or not 12 <= len(observation.strip()) <= 2000:
        return json.dumps({
            "success": False,
            "error": "observation must contain 12-2000 characters; do not paste raw credentials or full response bodies",
        })
    try:
        normalized_url = require_in_scope(endpoint_url)
        current_scope_engine = _engine_host.load("agent_engine.core.scope_guard", "current_scope_engine")

        endpoint = normalize_endpoint(
            normalized_url,
            scope_engine=current_scope_engine(),
            method=method,
            source="agent_investigation",
            auth_context=identity_id or "anonymous",
            check_dns=True,
        )
        if endpoint is None:
            return json.dumps({"success": False, "error": "Endpoint normalization or scope validation failed"})

        inventory = UnifiedEndpointInventory(workspace)
        parsed_host = endpoint.hostname
        asset = inventory.upsert_asset(
            parsed_host,
            root_domain=parsed_host,
            source="agent_investigation",
            in_scope=True,
        )
        endpoint = inventory.upsert_endpoint(endpoint)
        inventory.save(stage_id="ai_agent_investigation")
        get_endpoint_coverage_registry = _engine_host.load("intelligence.coverage_registry", "get_endpoint_coverage_registry")

        coverage = get_endpoint_coverage_registry(workspace)

        # Validate all caller-supplied references before linking them. An agent
        # cannot make an arbitrary string look like a stored evidence record.
        effective_parent_task_id = parent_task_id or str(inner.get("adaptive_task_id") or "")
        evidence_store = UnifiedEvidenceStore(workspace)
        try:
            valid_refs: list[str] = []
            for evidence_id in (evidence_ids or [])[:50]:
                if not isinstance(evidence_id, str) or not evidence_id:
                    continue
                evidence_store.get(evidence_id)
                valid_refs.append(evidence_id)
            safe_observation = scrub_text(observation.strip())[:2000]
            envelope = evidence_store.ingest(
                source="agent",
                evidence_type="agent_observation",
                payload={
                    "observation": safe_observation,
                    "signal_type": signal_type[:64],
                    "endpoint_id": endpoint.endpoint_id,
                    "method": endpoint.method,
                    "endpoint": endpoint.canonical_url,
                },
                producer_id=agent_id,
                summary=safe_observation,
                stage_id="ai_agent_investigation",
                endpoint_id=endpoint.endpoint_id,
                agent_id=agent_id,
                task_id=effective_parent_task_id or None,
                target_url=endpoint.canonical_url,
                method=endpoint.method,
                metadata={"signal_type": signal_type[:64], "source": "agent_tool"},
            )
            for reference in valid_refs:
                evidence_store.link(reference, envelope.evidence_id, "supports")
        finally:
            evidence_store.close()

        planner = _planner(workspace)
        coordinator = inner.get("coordinator")
        planned = planner.observe(
            endpoint=endpoint.to_dict(),
            observation=safe_observation,
            evidence_id=envelope.evidence_id,
            agent_id=agent_id,
            evidence_ids=valid_refs,
            parent_task_id=effective_parent_task_id,
            identity_id=identity_id or "anonymous",
            coordinator=coordinator,
        )
        dispatched = await _dispatch_created_tasks(
            ctx=ctx, inner=inner, planner=planner, tasks=planned["tasks"]
        )
        planner.flush()
        coverage.flush()
        return json.dumps({
            "success": True,
            "endpoint_id": endpoint.endpoint_id,
            "asset_id": asset.asset_id,
            "evidence_id": envelope.evidence_id,
            "evidence_status": "agent_observation_unverified",
            "observation": planned["observation"],
            "tasks_created": planned["tasks"],
            "tasks_dispatched": dispatched,
            "stop_reason": planned.get("stop_reason") or "",
            "security_boundary": (
                "No vulnerability was confirmed. Child agents inherit the existing scope and "
                "tool permissions; `evidence_verification` remains the verification authority."
            ),
        }, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        logger.info("Adaptive discovery rejected: %s", type(exc).__name__)
        return json.dumps({
            "success": False,
            "error": f"Discovery was rejected ({type(exc).__name__})",
            "security_boundary": "No network action or scope expansion was authorized.",
        })


@function_tool(timeout=90)
async def dispatch_pending_investigation_tasks(
    ctx: RunContextWrapper,
    limit: int = 3,
) -> str:
    """Dispatch previously planned adaptive tasks when specialist slots become free.

    This does not create new tasks or grant permissions. It uses the existing
    scan scope, skill allowlist, child-agent budget, and tool policy.
    """
    inner = _inner(ctx)
    workspace = inner.get("workspace")
    if workspace is None:
        return json.dumps({"success": False, "error": "Scan workspace unavailable"})
    try:
        planner = _planner(workspace)
        bounded_limit = max(1, min(int(limit), 10))
        pending = planner.pending_dispatchable(limit=bounded_limit)
        dispatched = await _dispatch_created_tasks(
            ctx=ctx, inner=inner, planner=planner, tasks=pending
        )
        planner.flush()
        return json.dumps({
            "success": True,
            "pending_considered": len(pending),
            "dispatched": dispatched,
            "remaining_planned": len(planner.pending_dispatchable(limit=20)),
            "stop_reason": planner.stop_reason(inner.get("coordinator")),
        }, ensure_ascii=False, default=str)
    except Exception as exc:
        logger.exception("Could not dispatch pending adaptive tasks")
        return json.dumps({"success": False, "error": type(exc).__name__})


@function_tool(timeout=30)
async def list_adaptive_tasks(ctx: RunContextWrapper, status: str = "") -> str:
    """List scan-local adaptive investigation tasks and why they were created.

    Read-only. Filter by PLANNED, RUNNING, COMPLETED, FAILED, BLOCKED,
    SKIPPED or CANCELLED, or leave status empty for all tasks.
    """
    inner = _inner(ctx)
    workspace = inner.get("workspace")
    if workspace is None:
        return json.dumps({"success": False, "error": "Scan workspace unavailable"})
    try:
        snapshot = _planner(workspace).snapshot()
        rows = list(snapshot.get("tasks", {}).values())
        wanted = status.strip().upper()
        if wanted:
            rows = [row for row in rows if str(row.get("status", "")).upper() == wanted]
        rows.sort(key=lambda row: (
            {"critical": 0, "high": 1, "normal": 2, "low": 3}.get(row.get("priority"), 4),
            row.get("created_at", ""),
        ))
        return json.dumps({
            "success": True,
            "summary": snapshot.get("summary", {}),
            "stop_reason": snapshot.get("stop_reason", ""),
            "tasks": rows[:100],
            "truncated": len(rows) > 100,
        }, ensure_ascii=False, default=str)
    except Exception as exc:
        logger.exception("Could not list adaptive investigation tasks")
        return json.dumps({"success": False, "error": type(exc).__name__})
