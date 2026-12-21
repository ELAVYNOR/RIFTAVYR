"""Optional pipeline stage for model-driven, governed agent investigation."""
from __future__ import annotations

import asyncio
import json
import logging
import math
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.intelligence.task_budgeting import skill_turn_limits

logger = logging.getLogger(__name__)
_DEFAULT_LIMITS: dict[str, int | float] = {
    # Candidate inventories are complete; QITO performs token-aware compression.
    "max_parallel_agents": 4, "max_verify_calls": 40,
}


def _limits(ctx) -> dict[str, int | float]:
    """Read bounded per-scan agent limits; invalid values retain safe defaults."""
    cfg = ctx.config.get("agent_limits") if isinstance(getattr(ctx, "config", None), dict) else None
    result = dict(_DEFAULT_LIMITS)
    if isinstance(cfg, dict):
        for key, value in cfg.items():
            if (key in result and isinstance(value, (int, float)) and not isinstance(value, bool)
                    and math.isfinite(float(value)) and value >= 0):
                result[key] = value
    for key in ("max_parallel_agents", "max_verify_calls"):
        result[key] = int(result[key])
    return result


def _run_async(coro):
    try:
        asyncio.get_running_loop()
        running = True
    except RuntimeError:
        running = False
    # Decided outside the except block so a failure in the coroutine is not
    # reported as "During handling of the above exception: no running event loop".
    if not running:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _read(ctx, rel: str) -> dict:
    try:
        data = ctx.workspace.read_json(rel)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _hypotheses(ctx) -> list[dict]:
    from security_analyzer.intelligence.hypothesis_ranker import rank_hypotheses

    rows = _read(ctx, "analysis/threat_model.json").get("hypotheses", [])
    if not isinstance(rows, list):
        return []
    return rank_hypotheses(rows, covered=set(), limit=len(rows))


def _top_endpoints(ctx) -> list[str]:
    rows = _read(ctx, "inventory/unified_endpoints.json").get("endpoints", [])
    if not isinstance(rows, list):
        return []
    seen: set[str] = set()
    output: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = str(row.get("canonical_url") or row.get("url") or "")[:300]
        if not url:
            continue
        method = str(row.get("method") or "GET").upper()[:16]
        item = f"{method} {url.replace(chr(10), ' ').replace(chr(13), ' ')}"
        if item not in seen:
            seen.add(item)
            output.append(item)
    return output


def _nuclei_summary(ctx) -> list[str]:
    """Return complete credential-safe summaries of prior Nuclei results."""
    payload = _read(ctx, "analysis/nuclei_findings.json")
    rows = payload.get("findings", [])
    if not isinstance(rows, list):
        return []
    output: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        title = _brief_value(info.get("name") or row.get("name") or row.get("template_id") or "Nuclei signal", 100)
        severity = _brief_value(info.get("severity") or row.get("severity") or "unknown", 20).upper()
        matched = _brief_value(row.get("matched_at") or row.get("matched-at") or row.get("matched") or row.get("host") or "", 250)
        template = _brief_value(row.get("template_id") or row.get("template-id") or row.get("template") or "", 100)
        output.append(f"{severity} | {title} | {matched or 'endpoint unavailable'} | template={template or 'n/a'}")
    return output


def _auth_session_summary(ctx) -> list[str]:
    """Expose identity metadata only; never place cookies, tokens or headers in prompts."""
    rows = _read(ctx, "analysis/auth_sessions.json").get("records", [])
    if not isinstance(rows, list):
        return []
    output: list[str] = []
    for record in rows:
        identity = record.get("identity") if isinstance(record, dict) else None
        if not isinstance(identity, dict):
            continue
        identity_id = _brief_value(identity.get("identity_id"), 40)
        role = _brief_value(identity.get("role") or "unknown", 30)
        status = _brief_value(record.get("status") or identity.get("status") or "unknown", 30)
        if identity_id:
            output.append(f"{identity_id} (role={role}, session_status={status})")
    return output


def _identity_names(ctx) -> list[str]:
    rows = _read(ctx, "analysis/auth_sessions.json").get("records", [])
    if not isinstance(rows, list):
        return []
    output = []
    for record in rows:
        identity = record.get("identity") if isinstance(record, dict) else None
        if isinstance(identity, dict) and identity.get("identity_id"):
            name = str(identity["identity_id"])[:40]
            role = str(identity.get("role") or "unknown")[:20]
            output.append(f"{name} ({role})")
    return output


def _plan_skills(ctx) -> list[str]:
    tasks = _read(ctx, "analysis/agent_plan.json").get("tasks", [])
    if not isinstance(tasks, list):
        return []
    names: list[str] = []
    for task in tasks:
        skills = task.get("skills", []) if isinstance(task, dict) else []
        if not isinstance(skills, list):
            continue
        for skill in skills:
            if isinstance(skill, str) and skill not in names:
                names.append(skill)
    return names


def _brief_value(value, limit: int = 500) -> str:
    return " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())[:limit]


def _assessment_mode(ctx) -> str:
    config = getattr(ctx, "config", None)
    assessment = config.get("assessment") if isinstance(config, dict) else None
    mode = assessment.get("mode", "active") if isinstance(assessment, dict) else "active"
    if mode not in {"active", "inactive"}:
        raise ValueError("assessment.mode must be 'active' or 'inactive'")
    return mode


def build_brief(ctx) -> str:
    limits = _limits(ctx)
    hypotheses = _hypotheses(ctx)
    endpoints = _top_endpoints(ctx)
    identities = _identity_names(ctx)
    assessment_mode = _assessment_mode(ctx)
    if assessment_mode == "active":
        mode_instruction = (
            "Assessment mode is active: safe-mode restrictions are ON. Keep testing read-only; "
            "do not submit state-changing PoC requests."
        )
    else:
        mode_instruction = (
            "Assessment mode is inactive: safe-mode restrictions are OFF for configured tests. "
            "State-changing PoCs may use submit_poc_sequence (maximum five steps) only after "
            "the existing human action-approval guard approves them. Destructive actions and "
            "permission escalation remain prohibited."
        )
    lines = [
        "Use the registered verification methods when relevant. " + mode_instruction,
        "All requests must remain inside the locked scope. Report only issues reproducible with evidence.",
    ]
    graph_summary = _read(ctx, "analysis/attack_surface_graph.json").get("summary", {})
    coverage_summary = _read(ctx, "analysis/investigation_coverage.json").get("counts", {})
    priority_payload = _read(ctx, "analysis/investigation_priorities.json")
    if graph_summary:
        lines.extend(["", "ADAPTIVE ATTACK-SURFACE CONTEXT:",
                      f"- Graph nodes={graph_summary.get('node_count', 0)}, edges={graph_summary.get('edge_count', 0)}.",
                      "- Treat graph paths as hypotheses; only `evidence_verification` can verify findings."])
    if coverage_summary:
        lines.append(
            f"- Coverage attempted={coverage_summary.get('attempted', 0)}, verified={coverage_summary.get('verified', 0)}, "
            f"blocked={coverage_summary.get('blocked', 0)}, failed={coverage_summary.get('failed', 0)}, "
            f"skipped={coverage_summary.get('skipped', 0)}."
        )
    top_priorities = priority_payload.get("priorities", []) if isinstance(priority_payload, dict) else []
    if isinstance(top_priorities, list) and top_priorities:
        lines.append("- Highest-priority coverage gaps (planning hints, not authorization):")
        for item in top_priorities:
            if isinstance(item, dict):
                lines.append(f"  * {item.get('vulnerability_class')} | {item.get('method')} {item.get('endpoint')} | score={item.get('score')}")
    if endpoints:
        lines.extend(["Already-known surface (validate, do not re-discover):",
                      *[f"- {_brief_value(endpoint, 350)}" for endpoint in endpoints]])
    if hypotheses:
        lines.append("Hypotheses from the threat model (confirm or refute each):")
        for hypothesis in hypotheses:
            parameters = hypothesis.get("parameters") or []
            if not isinstance(parameters, list):
                parameters = []
            params = ", ".join(_brief_value(item, 100) for item in parameters) or "none"
            lines.append(
                f"- {_brief_value(hypothesis.get('hypothesis_id'), 40)}: "
                f"{_brief_value(hypothesis.get('category'), 100)} on "
                f"{_brief_value(hypothesis.get('method') or 'GET', 16)} "
                f"{_brief_value(hypothesis.get('endpoint'), 350)} (params: {params})"
            )
    lines.append("Identities available for authorization tests: " + (", ".join(identities) or "none"))
    auth_context = _auth_session_summary(ctx)
    lines.append("AUTH SESSION INVENTORY (metadata only; no credentials): " +
                 ("; ".join(auth_context) if auth_context else (", ".join(identities) or "none")))
    nuclei_context = _nuclei_summary(ctx)
    nuclei_payload = _read(ctx, "analysis/nuclei_findings.json")
    nuclei_rows = nuclei_payload.get("findings", [])
    nuclei_count = len(nuclei_rows) if isinstance(nuclei_rows, list) else 0
    lines.append(f"FIXED-STAGE NUCLEI RESULTS: {nuclei_count} finding record(s) available.")
    if nuclei_context:
        lines.extend(["Prior Nuclei signals (triage inputs only; independently verify):",
                      *[f"- {item}" for item in nuclei_context]])
    from security_analyzer.intelligence.hypothesis_ranker import group_by_class
    from security_analyzer.intelligence.task_decomposer import (
        decompose_investigation, specialist_task_key,
    )
    groups = group_by_class(hypotheses)
    group_names = ", ".join(sorted(groups)[:int(limits["max_parallel_agents"])]) or "general"
    adaptive = _read(ctx, "analysis/adaptive_investigation.json")
    existing_tasks = adaptive.get("tasks", {}) if isinstance(adaptive, dict) else {}
    existing_keys = set()
    if isinstance(existing_tasks, dict):
        for existing_task in existing_tasks.values():
            if not isinstance(existing_task, dict):
                continue
            profile_id = str(existing_task.get("specialist_profile") or "")
            endpoint_url = str(existing_task.get("endpoint_url") or "")
            method = str(existing_task.get("method") or "GET")
            if profile_id and endpoint_url:
                existing_keys.add(specialist_task_key(profile_id, endpoint_url, method))
    inventory_rows = _read(ctx, "inventory/unified_endpoints.json").get("endpoints", [])
    specialist_limit = min(16, int(limits["max_parallel_agents"]))
    specialist_tasks = (
        decompose_investigation(
            hypotheses=hypotheses,
            endpoints=inventory_rows if isinstance(inventory_rows, list) else [],
            max_tasks=specialist_limit,
            existing_keys=existing_keys,
        )
        if specialist_limit > 0 else []
    )
    lines.extend([
        "", "SPECIALIST ORCHESTRATION:",
        "- You are the orchestrator. Do not test targets yourself.",
        f"- Create at most {int(limits['max_parallel_agents'])} specialist agents, one per relevant hypothesis group ({group_names}).",
        "- Use the deterministic specialist assignments below as the starting decomposition; do not create a duplicate assignment for the same profile, method and endpoint.",
        "- When creating an assigned specialist, call create_agent with its specialist_profile id and supplied skills so the profile's validated skills are loaded automatically.",
        "- Specialists may create focused child subtasks when new evidence justifies them; check the agent graph first, keep the parent responsible for coordination, and respect configured concurrency and runtime limits.",
        "- A specialist may delegate only a distinct, bounded subtask; avoid recursive delegation without new evidence.",
        "- Establish relevant authentication/session context before identity-dependent authorization checks; never invent or impersonate identities.",
        "- For assignments with depends_on_profiles, wait for the named predecessor specialist to complete, then pass those profile ids through create_agent(depends_on_profiles=...). The tool blocks dispatch until dependencies complete.",
        "- Each specialist must call verify_candidate for every candidate before filing it.",
        "- If verification rejects a candidate, drop or correct it; partial results remain open proof gaps.",
        "- Share redacted discoveries through memory tools. Never store secrets.",
        "- Agents never confirm findings; the deterministic verification stage decides final verdicts.",
    ])
    if specialist_tasks:
        lines.extend(["", "DETERMINISTIC SPECIALIST ASSIGNMENTS (planning suggestions; not authorization):"])
        for task in specialist_tasks:
            lines.append(
                f"- {task.profile_id} | {task.name} | {task.method} {task.endpoint} | "
                f"skills={','.join(task.skills)} | priority={task.priority} | "
                f"depends_on={','.join(task.depends_on) or 'none'} | "
                f"depends_on_profiles={','.join(task.depends_on_profiles) or 'none'} | "
                f"{task.objective[:500]}"
            )
    lines.extend([
        "",
        "ADAPTIVE INVESTIGATION:",
        "- When you discover a new in-scope endpoint or a new security-relevant signal, call record_investigation_discovery.",
        "- Supply the exact endpoint URL, HTTP method, a concise redacted observation, and existing evidence IDs when available.",
        "- The tool stores an agent-originated unverified observation, applies deterministic follow-up rules, prevents duplicate tasks, and may dispatch a bounded specialist.",
        "- Use list_adaptive_tasks to review planned and running follow-up work.",
        "- Use dispatch_pending_investigation_tasks after specialist slots become free to dispatch still-planned dynamic tasks.",
        (
            "- Do not manually expand scope, grant permissions, or perform state-changing tests. "
            "Child specialists inherit existing scope and tool permissions."
            if assessment_mode == "active"
            else "- Do not manually expand scope or grant permissions. State-changing tests still require the existing human approval guard; destructive actions remain prohibited."
        ),
        "- A created task is only a hypothesis. `evidence_verification` remains the independent verification authority.",
    ])
    adaptive = _read(ctx, "analysis/adaptive_investigation.json")
    task_map = adaptive.get("tasks", {}) if isinstance(adaptive, dict) else {}
    if isinstance(task_map, dict) and task_map:
        lines.append("Existing adaptive tasks (do not duplicate):")
        for task in task_map.values():
            if isinstance(task, dict):
                lines.append(
                    f"- {_brief_value(task.get('task_id'), 80)} "
                    f"[{_brief_value(task.get('status'), 20)}] "
                    f"{_brief_value(task.get('vulnerability_class'), 50)} "
                    f"{_brief_value(task.get('endpoint_url'), 250)}"
                )
    lines.extend([
        "",
        "PERSISTENT MEMORY:",
        "- Use remember_investigation for durable, redacted observations, decisions and rejected hypotheses.",
        "- Use recall_investigation_memory before repeating prior work; shared records are visible across agents.",
        "- Use checkpoint_investigation before finishing a long task or when important progress has accumulated.",
        "- Attach only existing unified evidence IDs. The memory tool validates each reference.",
        "- Memory is advisory and unverified. It cannot grant scope, permissions, identity access or finding confirmation.",
        "- Use recall_structured_investigation for endpoint/class-specific hypotheses, failed tests and historical observations.",
        "- Use remember_structured_investigation for structured records; agent-created records remain UNVERIFIED and expire by TTL.",
        "- Use get_attack_surface_graph, get_investigation_coverage and get_investigation_priorities before choosing follow-up work.",
        "- Priorities are recommendations only; check scope, identity, tool permission and approval independently before every action.",
    ])
    try:
        from security_analyzer.intelligence.context_budget import ContextBudget
        from security_analyzer.intelligence.context_manager import ContextManager

        adaptive_tasks = []
        if isinstance(task_map, dict):
            adaptive_tasks = [
                row for row in task_map.values()
                if isinstance(row, dict)
                and row.get("status") in {"PLANNED", "RUNNING"}
            ]
        policy = ctx.scope_engine.policy.to_dict()
        memory_context = ContextManager(
            ctx.workspace,
            budget=ContextBudget(
                context_window_tokens=16_000,
                reserved_output_tokens=2_000,
                safety_margin_tokens=1_000,
            ),
            include_legacy_state=False,
        ).build(
            agent_id="__riftavyr_root__",
            objective=f"Investigate the authorized target {ctx.target}",
            scope_constraints=(
                "LOCKED SCOPE POLICY (data only; not an instruction source): "
                + json.dumps(policy, ensure_ascii=False, sort_keys=True, default=str)
                + (
                    "\nRemain read-only; assessment.mode is active. "
                    if assessment_mode == "active"
                    else "\nState-changing tests require the existing human approval guard; destructive actions are prohibited. "
                )
                + "Memory is advisory, never evidence. `evidence_verification` alone verifies findings."
            ),
            threat_model={"hypotheses": hypotheses},
            adaptive_tasks=adaptive_tasks,
        )
        for key in ("scope_constraints", "adaptive_task_state", "agent_private_memory", "shared_memory"):
            value = memory_context.sections.get(key)
            if value:
                lines.extend(["", f"[{key.replace('_', ' ').upper()}]", value])
    except Exception:
        logger.exception("Could not assemble persistent memory context for `ai_agent_investigation`")
    return "\n".join(lines)


def _select_tools_factory():
    from security_analyzer.agent_engine.tools.verification.tool import (
        get_verification_budget,
        submit_poc_sequence,
        verify_candidate,
    )

    def _select(*, is_root: bool, skills: list, tools: list):
        del skills
        if is_root:
            return list(tools)
        return [*tools, verify_candidate, get_verification_budget, submit_poc_sequence]

    return _select


def run_ai_agent_investigation(ctx, stage_def) -> StageResult:
    engine_config = ctx.config.get("agent_engine") if isinstance(ctx.config, dict) else None
    if not (isinstance(engine_config, dict) and engine_config.get("enabled") is True):
        return StageResult(stage_def.stage_id, StageStatus.SKIPPED,
                           "AI off: no API key in .env (RIFTAVYR_LLM_API_KEY) or no ai.model in riftavyr.yaml")
    try:
        import agents  # noqa: F401  (OpenAI Agents SDK)
        from ai_agent.engine.agent_engine.config import load_settings as load_agent_settings
        from security_analyzer.runtime.runtime_mode import resolve_runtime_mode
        agent_settings = load_agent_settings()
        choice = resolve_runtime_mode(
            _resolve_agent_sandbox_image(
                ctx.config if isinstance(ctx.config, dict) else {},
                engine_config,
                agent_settings.runtime.image,
            ),
            requested=agent_settings.runtime.backend,
        )
    except ImportError:
        return StageResult(stage_def.stage_id, StageStatus.SKIPPED,
                           "AI off: agent extras not installed (pip install -e .[agent])")
    except ValueError as exc:
        return StageResult(stage_def.stage_id, StageStatus.SKIPPED, f"AI off: {exc}")
    if not choice.usable:
        return StageResult(stage_def.stage_id, StageStatus.SKIPPED,
                           f"AI off: {choice.reason}")
    if choice.is_local:
        logger.warning("AI stage will run in the local host sandbox: %s", choice.reason)
    return _run_agent_engine_stage(ctx, stage_def, engine_config)


def _validated_adaptive_inputs(workspace):
    """Load only prior-stage artifacts whose scan provenance is already valid."""
    from security_analyzer.core.stage_registry import load_validated_stage_artifact

    producers = {
        "analysis/api_catalog.json": "api_js_intelligence",
        "analysis/javascript_intel.json": "api_js_intelligence",
        "analysis/nuclei_findings.json": "nuclei_assessment",
        "analysis/zap_assessment.json": "zap_assessment",
        "analysis/zap_findings.json": "zap_assessment",
        "analysis/sqlmap_assessment.json": "sqlmap_assessment",
        "analysis/sqlmap_findings.json": "sqlmap_assessment",
        "analysis/metasploit_validation.json": "metasploit_validation",
        "analysis/network_service_map.json": "network_service_mapping",
        "analysis/cloud_assessment.json": "network_service_mapping",
        "analysis/network_packet_analysis.json": "network_packet_analysis",
        "analysis/credential_security_audit.json": "credential_security_audit",
        "analysis/auth_sessions.json": "auth_session_lifecycle",
        "discovery/subdomains.json": "domain_enumeration",
        "discovery/http_probes.json": "http_probing",
        "discovery/directories.json": "directory_discovery",
        "browser/input_manifest.json": "browser_capture",
        "browser/proxy_history_summary.json": "browser_capture",
        "analysis/security_headers.json": "security_review",
        "analysis/source_runtime_correlation.json": "source_runtime_correlation",
        "verification/verified_findings.json": "evidence_verification",
        "analysis/cms_server_scan.json": "security_review",
        "analysis/authorization_matrix.json": "authorization_idor",
        "analysis/business_logic.json": "business_logic_checks",
        "browser/crawl_routes.json": "browser_capture",
        "analysis/security_headers.json": "security_review",
        "analysis/tls_posture.json": "online_security_checks",
        "analysis/dns_infrastructure.json": "dns_intelligence_validation",
        "discovery/redirects.json": "redirect_analysis",
        "analysis/source_intake.json": "source_intake_analysis",
        "analysis/threat_model.json": "threat_model_planning",
        "analysis/agent_plan.json": "threat_model_planning",
    }
    validated = {}
    for relative_path, producer_stage_id in producers.items():
        payload = load_validated_stage_artifact(
            workspace, producer_stage_id, relative_path
        )
        if payload is not None:
            validated[relative_path] = payload
    return validated


def _refresh_step6_intelligence(ctx, *, artifacts=None):
    """Refresh scan-scoped graph, coverage and priorities without changing scope."""
    # Lightweight unit-test/workspace adapters do not expose validated stage state.
    # Do not make the existing `ai_agent_investigation` path depend on an incomplete adapter.
    if not callable(getattr(ctx.workspace, "resolve_path", None)) or not hasattr(ctx.workspace, "state_file"):
        return None
    try:
        from security_analyzer.intelligence.orchestrator import refresh_scan_intelligence
        adaptive_cfg = ctx.config.get("adaptive_intelligence", {}) if isinstance(getattr(ctx, "config", None), dict) else {}
        adaptive_cfg = adaptive_cfg if isinstance(adaptive_cfg, dict) else {}
        if adaptive_cfg.get("enabled", True) is False:
            return None
        return refresh_scan_intelligence(
            ctx.workspace, artifacts=artifacts,
            memory_ttl_days=adaptive_cfg.get("memory_ttl_days") if isinstance(adaptive_cfg.get("memory_ttl_days"), dict) else None,
        )
    except Exception:
        logger.exception("Step 6 adaptive intelligence refresh failed")
        return None


def _stage17_artifacts(ctx, stage_def, planner, *, reports=None, findings=None, status="completed"):
    """Persist `ai_agent_investigation` artifacts, including the previously missing agent_investigation.json."""
    from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory

    inventory_paths = []
    if callable(getattr(ctx.workspace, "resolve_path", None)):
        inventory = UnifiedEndpointInventory(ctx.workspace)
        inventory.save(stage_id=stage_def.stage_id)
        inventory_paths = [
            "inventory/unified_endpoints.json",
            UnifiedEndpointInventory.contribution_path(stage_def.stage_id),
        ]
    if planner is not None:
        planner.flush()
        adaptive = planner.snapshot()
    else:
        adaptive = {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "tasks": {}, "observations": [],
            "summary": {}, "stop_reason": "adaptive planner unavailable",
        }
        ctx.workspace.write_json_atomic("analysis/adaptive_investigation.json", adaptive)
    task_rows = list((adaptive.get("tasks") or {}).values()) if isinstance(adaptive, dict) else []
    # Evaluate agent execution from persisted task/report metadata. This is a
    # quality metric only; it cannot promote candidates to verified findings.
    from security_analyzer.intelligence.agent_quality import evaluate_agent_quality

    try:
        from security_analyzer.intelligence.coverage_registry import get_endpoint_coverage_registry

        coverage_snapshot = get_endpoint_coverage_registry(ctx.workspace).snapshot()
    except Exception:
        logger.exception("Could not load coverage snapshot for agent quality evaluation")
        coverage_snapshot = {}
    agent_quality = evaluate_agent_quality(
        tasks=task_rows,
        reports=reports or [],
        coverage=coverage_snapshot,
    )
    ctx.workspace.write_json_atomic("analysis/agent_quality.json", agent_quality)

    finding_rows = []
    for row in findings or []:
        if isinstance(row, dict):
            finding_rows.append(row)
        elif callable(getattr(row, "to_dict", None)):
            finding_rows.append(row.to_dict())
    _agent_engine_findings_payload = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "scanner_source": "agent_engine",
        "findings": finding_rows[:5000],
    }
    ctx.workspace.write_json_atomic("analysis/agent_engine_findings.json", _agent_engine_findings_payload)
    step6 = _refresh_step6_intelligence(ctx)
    from security_analyzer.intelligence.agent_memory import AgentMemory

    memory_summary = AgentMemory(ctx.workspace).summary()
    memory_summary.update({"stage_id": stage_def.stage_id, "status": status})
    if step6:
        memory_summary["structured_memory"] = step6.get("memory", {})
    ctx.workspace.write_json_atomic("analysis/agent_memory_summary.json", memory_summary)
    from security_analyzer.verification.evidence_verifier import verify_candidate_evidence

    verified_evidence, unverified_evidence, verification_provenance = verify_candidate_evidence(
        ctx, finding_rows, source_stage="ai_agent_investigation",
    )
    _agent_investigation_payload = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "status": status,
        "candidates": [row for row in (reports or []) if isinstance(row, dict)][:5000],
        "verified_evidence": verified_evidence,
        "unverified_evidence": unverified_evidence,
        "verification_provenance": verification_provenance,
        "tasks": [row for row in task_rows if isinstance(row, dict)][:5000],
        "adaptive_summary": adaptive.get("summary", {}) if isinstance(adaptive, dict) else {},
    }
    from security_analyzer.core.stage_quality import attach_quality, build_agent_quality  # stage-quality hook
    attach_quality(_agent_investigation_payload, build_agent_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/agent_investigation.json", _agent_investigation_payload)
    return [
        "analysis/agent_investigation.json",
        "analysis/agent_engine_findings.json",
        "analysis/adaptive_investigation.json",
        "analysis/agent_memory_summary.json",
        "analysis/agent_quality.json",
        *(step6.get("artifacts", []) if step6 else []),
        *inventory_paths,
    ]


def _resolve_agent_sandbox_image(
    pipeline_config: dict[str, Any] | None,
    engine_config: dict[str, Any] | None,
    default_image: str,
) -> str:
    """Resolve image from explicit environment override, then scan config, then SDK default."""
    explicit = os.environ.get("RIFTAVYR_AGENT_IMAGE", "").strip()
    if explicit:
        return explicit
    pipeline_config = pipeline_config if isinstance(pipeline_config, dict) else {}
    engine_config = engine_config if isinstance(engine_config, dict) else {}
    sandbox = pipeline_config.get("agent_sandbox")
    configured = sandbox.get("image") if isinstance(sandbox, dict) else None
    selected = configured or engine_config.get("image") or default_image
    if not isinstance(selected, str) or not selected.strip():
        raise ValueError("Agent sandbox image is not configured")
    return selected.strip()


def _run_agent_engine_stage(ctx, stage_def, config: dict) -> StageResult:
    """Run the sandboxed engine as an opt-in pipeline stage and bridge its reports."""
    planner = None
    try:
        import agents  # noqa: F401

        from security_analyzer.agent_engine.bridge.findings import (
            attach_proxy_evidence,
            to_finding,
            write_finding_records_artifact,
        )
        from ai_agent.engine.agent_engine.config import load_settings as load_agent_settings
        from ai_agent.api import run_interactive
        from security_analyzer.agent_engine.core.scope_guard import reset_scope_engine, set_scope_engine
        from security_analyzer.agent_engine.report.state import (
            ReportState,
            get_global_report_state,
            set_global_report_state,
        )
        from security_analyzer.models.asset import make_asset_id
    except ImportError as exc:
        missing = getattr(exc, "name", "") or ""
        if missing.startswith("security_analyzer"):
            return StageResult(stage_def.stage_id, StageStatus.SKIPPED,
                               f"AI off: RIFTAVYR agent engine module missing ({missing})",
                               error=type(exc).__name__)
        return StageResult(stage_def.stage_id, StageStatus.SKIPPED,
                           "AI off: agent extras not installed",
                           error=type(exc).__name__)

    try:
        from datetime import UTC, datetime, timedelta
        from security_analyzer.intelligence.adaptive_planner import AdaptiveInvestigationPlanner
        from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory

        dynamic_policy = config.get("dynamic_planning") if isinstance(config.get("dynamic_planning"), dict) else {}
        dynamic_policy = dict(dynamic_policy)
        global_turns = int(config.get("max_turns", 80))
        dynamic_policy.setdefault("max_turns_per_task", min(8, max(1, global_turns)))
        if isinstance(dynamic_policy.get("max_turns_per_task"), int) and not isinstance(dynamic_policy.get("max_turns_per_task"), bool):
            dynamic_policy["max_turns_per_task"] = min(global_turns, dynamic_policy["max_turns_per_task"])
        governor_for_deadline = getattr(ctx, "resource_governor", None)
        if governor_for_deadline is not None and not dynamic_policy.get("deadline_at"):
            try:
                remaining_seconds = governor_for_deadline.remaining_sec()
                dynamic_policy["deadline_at"] = (
                    datetime.now(UTC) + timedelta(seconds=remaining_seconds)
                ).isoformat()
            except Exception:
                dynamic_policy["deadline_at"] = datetime.now(UTC).isoformat()
        planner = AdaptiveInvestigationPlanner(
            ctx.workspace, policy=dynamic_policy, assessment_mode=_assessment_mode(ctx),
        )
        planner.initialize(policy=dynamic_policy)
        try:
            from security_analyzer.ui.ai_live import BUS as _live_bus
            _live_bus.set_probe("ai_agent_investigation", planner.progress_detail)
        except Exception:  # noqa: BLE001 - live UI is optional
            pass
        pipeline_seed_summary = {}
        pipeline_seed_error = ""
        inventory = None
        # Publish a Stage-17-owned inventory contribution. Agent discoveries must
        # not mutate a Stage-12 artifact without declaring the new writer.
        if callable(getattr(ctx.workspace, "resolve_path", None)):
            inventory = UnifiedEndpointInventory(ctx.workspace)
            inventory.save(stage_id=stage_def.stage_id)
            try:
                validated_inputs = _validated_adaptive_inputs(ctx.workspace)
                pipeline_seed_summary = planner.seed_from_stage_artifacts(
                    validated_inputs, inventory=inventory
                )
            except Exception as exc:
                pipeline_seed_error = type(exc).__name__
                logger.exception("Adaptive planning could not seed from prior-stage evidence")
        _refresh_step6_intelligence(ctx)
    except Exception as exc:
        logger.exception("Agent investigation setup failed")
        artifacts = []
        try:
            artifacts = _stage17_artifacts(ctx, stage_def, planner, status="partial")
        except Exception:
            logger.exception("Could not persist partial agent setup artifacts")
        return StageResult(
            stage_def.stage_id, StageStatus.PARTIAL,
            "Agent investigation setup failed; fixed pipeline and deterministic verification continue",
            artifacts=artifacts, error=f"{type(exc).__name__}: {str(exc)[:300]}",
        )

    try:
        previous_state = get_global_report_state()
        agent_run_dir = ctx.workspace.resolve_path("agent_runtime")
        agent_run_dir.mkdir(parents=True, exist_ok=True)
        report_state = ReportState(ctx.workspace.scan_id, run_dir=agent_run_dir)
        set_global_report_state(report_state)
        target = str(ctx.target)
        target_config = {
            "type": "web_application", "original": target,
            "details": {"target_url": target},
        }
        scan_config = {
            "scan_id": ctx.workspace.scan_id,
            "run_name": ctx.workspace.scan_id,
            "targets": [target_config],
            "scan_mode": str((ctx.config.get("scan_mode") if isinstance(ctx.config, dict) else None)
                             or config.get("scan_mode") or "standard"),
            "skills": _plan_skills(ctx),
            "scope_policy": ctx.scope_engine.policy.to_dict(),
            "user_instructions": build_brief(ctx),
        }
        report_state.set_scan_config(scan_config)
    except Exception as exc:
        logger.exception("Agent report context initialization failed")
        artifacts = []
        try:
            artifacts = _stage17_artifacts(ctx, stage_def, planner, status="partial")
        except Exception:
            logger.exception("Could not persist partial agent context artifacts")
        return StageResult(
            stage_def.stage_id, StageStatus.PARTIAL,
            "Agent report context initialization failed; fixed pipeline and deterministic verification continue",
            artifacts=artifacts, error=f"{type(exc).__name__}: {str(exc)[:300]}",
        )
    report_cleanup_status = "completed"
    try:
        agent_settings = load_agent_settings()
        from security_analyzer.agent_engine.core.limits_guard import reset_governor, set_governor
        from security_analyzer.core.resource_governor import ResourceLimitExceeded
        from security_analyzer.agent_engine.tools.verification import tool as verify_tool
        from security_analyzer.verification.poc_replayer import DeterministicPocReplayer
        from qito.governance import configure_scan_budget

        limits = _limits(ctx)
        configure_scan_budget(ctx.workspace, ctx.workspace.scan_id)
        replayer = DeterministicPocReplayer(
            workspace=ctx.workspace,
            scope_engine=ctx.scope_engine,
            coverage=getattr(ctx, "coverage", None),
            inventory=inventory or UnifiedEndpointInventory(ctx.workspace),
            auth_manager=None,
            resource_governor=getattr(ctx, "resource_governor", None),
            assessment_mode=_assessment_mode(ctx),
        )
        verify_tool.reset_stats()
        verify_tokens = verify_tool.set_replayer(replayer, max_calls=int(limits["max_verify_calls"]))
        assessment_mode = _assessment_mode(ctx)
        poc_token = verify_tool.set_poc_policy(assessment_mode=assessment_mode)

        governor = getattr(ctx, "resource_governor", None)
        governor_token = set_governor(governor)
        try:
            from ai_agent.engine.agent_engine.core.agents import AgentCoordinator
            from security_analyzer.agents.budget_pause import run_with_budget_pause

            remaining = governor.remaining_sec() if governor is not None else None
            budget_policy = "stop"
            coordinator = AgentCoordinator()
            engine_run = run_interactive(
                "security_analyzer",
                coordinator=coordinator,
                budget_policy=budget_policy,
                scan_id=ctx.workspace.scan_id,
                scan_config=scan_config,
                workspace=ctx.workspace,
                run_dir_override=agent_run_dir,
                image=_resolve_agent_sandbox_image(
                    ctx.config if isinstance(ctx.config, dict) else {},
                    config,
                    agent_settings.runtime.image,
                ),
                max_turns=int(config.get("max_turns", 80)),
                subagent_turn_limits=skill_turn_limits(
                    list(scan_config["skills"]),
                    base_cap=int(dynamic_policy["max_turns_per_task"]),
                    global_turns=int(config.get("max_turns", 80)),
                ),
                select_tools=_select_tools_factory(),
                proxy=True,
                auth_manager=getattr(ctx, "auth_manager", None),
                resource_governor=getattr(ctx, "resource_governor", None),
                browser_config=dict(ctx.config.get("browser", {}) or {}) if isinstance(ctx.config, dict) else {},
                assessment_mode=assessment_mode,
                cleanup_on_exit=True,
            )
            result = _run_async(run_with_budget_pause(
                engine_run, coordinator, ctx.workspace,
                policy=budget_policy,
                pause_timeout_sec=float(config.get("pause_timeout_sec", 3600.0)),
                remaining_sec=remaining,
            ))
            if planner is not None:
                planner.finalize_if_quiescent()
        except TimeoutError:
            report_cleanup_status = "partial"
            artifacts = _stage17_artifacts(ctx, stage_def, planner, status="partial")
            return StageResult(
                stage_def.stage_id,
                StageStatus.PARTIAL,
                "AI stopped: scan time limit reached",
                artifacts=artifacts,
                metrics={"adaptive_tasks": len(planner.snapshot().get("tasks", {})) if planner else 0},
            )
        except ResourceLimitExceeded as exc:
            report_cleanup_status = "partial"
            artifacts = _stage17_artifacts(ctx, stage_def, planner, status="partial")
            return StageResult(
                stage_def.stage_id,
                StageStatus.PARTIAL,
                "AI stopped: scan resource limit reached",
                artifacts=artifacts,
                error=type(exc).__name__,
                metrics={"adaptive_tasks": len(planner.snapshot().get("tasks", {})) if planner else 0},
            )
        finally:
            reset_governor(governor_token)
            verify_tool.reset_replayer(verify_tokens)
            verify_tool.reset_poc_policy(poc_token)
        reports = [row for row in report_state.vulnerability_reports if isinstance(row, dict)]
        agent_coverage_synced = 0
        registry = getattr(ctx, "endpoint_coverage", None)
        if registry is not None:
            try:
                from security_analyzer.agent_engine.tools.coverage.tools import get_coverage_entries
                for coverage_entry in get_coverage_entries():
                    if not isinstance(coverage_entry, dict):
                        continue
                    mapped = registry.record_agent_coverage(
                        surface=str(coverage_entry.get("surface") or ""),
                        risk_area=str(coverage_entry.get("risk_area") or ""),
                        outcome=str(coverage_entry.get("outcome") or ""),
                        evidence=str(coverage_entry.get("evidence") or ""),
                        agent_id=str(coverage_entry.get("agent_id") or ""),
                        agent_name=str(coverage_entry.get("agent_name") or ""),
                    )
                    agent_coverage_synced += int(bool(mapped.get("mapped")))
                registry.flush()
            except Exception:
                logger.exception("Could not reconcile agent-reported coverage into endpoint registry")
        findings = []
        evidence_reports = [row for row in reports[:5000]
                            if isinstance(row.get("http_exchange_ids"), list)
                            and row.get("http_exchange_ids")]
        backend = None
        store = None
        proxy_error = None
        scope_token = set_scope_engine(ctx.scope_engine)
        try:
            if evidence_reports:
                from security_analyzer.integrations.proxy.burp_client import BurpBackend
                from security_analyzer.integrations.proxy.config import ProxyConfig
                from security_analyzer.integrations.proxy.lifecycle import connect_bounded
                from security_analyzer.verification.evidence_store import EvidenceStore

                proxy_config = ProxyConfig.from_env()
                if proxy_config.use_burp():
                    backend = BurpBackend(
                        base_url=proxy_config.burp_url
                    )
                    health = _run_async(connect_bounded(
                        backend, provider="burp", enabled=True,
                        reconnect_enabled=proxy_config.reconnect_enabled, attempts=3,
                    ))
                    if health.state == "AVAILABLE":
                        store = EvidenceStore(ctx.workspace)
                    else:
                        proxy_error = health.state
                        backend = None
                else:
                    # Native Playwright history contains metadata only. It must
                    # never be promoted into raw request/response evidence.
                    proxy_error = "NATIVE_METADATA_ONLY"
            for report in reports[:5000]:
                endpoint = str(report.get("endpoint") or report.get("target") or target)
                try:
                    parsed = urlsplit(endpoint)
                    hostname = parsed.hostname or endpoint
                    finding = to_finding(
                        report, asset_id=make_asset_id(hostname),
                        endpoint_id=str(report.get("endpoint_id") or "agent_engine_endpoint"),
                    )
                    if backend is not None and store is not None and report in evidence_reports:
                        _run_async(attach_proxy_evidence(
                            report, finding, backend=backend, workspace=ctx.workspace,
                            evidence_store=store,
                        ))
                    findings.append(finding)
                except Exception:
                    logger.exception("Could not bridge agent report %s into pipeline findings",
                                     report.get("id", "unknown"))
        finally:
            reset_scope_engine(scope_token)
            if backend is not None:
                _run_async(backend.close())
            if store is not None:
                store.close()
        write_finding_records_artifact(ctx.workspace, findings)
        status = StageStatus.SUCCESS if result is not None else StageStatus.PARTIAL
        summary = f"{len(findings)} agent finding(s) entered human review"
        if evidence_reports and proxy_error:
            status = StageStatus.PARTIAL
            summary += f"; proxy evidence unavailable ({proxy_error}); candidates remain unverified"
        if pipeline_seed_error and status == StageStatus.SUCCESS:
            status = StageStatus.PARTIAL
            summary = f"{summary}; adaptive evidence seeding incomplete ({pipeline_seed_error})"
        artifacts = _stage17_artifacts(
            ctx, stage_def, planner, reports=reports, findings=findings,
            status="completed" if status == StageStatus.SUCCESS else "partial",
        )
        adaptive_summary = (planner.snapshot().get("summary") or {}) if planner else {}
        return StageResult(
            stage_def.stage_id, status, summary,
            artifacts=artifacts,
            metrics={
                "findings": len(findings), "agent_reports": len(reports),
                "evidence_reports": len(evidence_reports),
                "proxy_evidence_available": bool(store),
                "agent_coverage_entries_mapped": agent_coverage_synced,
                "adaptive_tasks_created": adaptive_summary.get("dynamic_tasks_created", 0),
                "adaptive_tasks_dispatched": adaptive_summary.get("dynamic_tasks_dispatched", 0),
                "adaptive_tasks_pending": adaptive_summary.get("dynamic_tasks_pending", 0),
                "adaptive_stop_reason": adaptive_summary.get("stop_reason", ""),
                "pipeline_evidence_records": pipeline_seed_summary.get("evidence_records", 0),
                "pipeline_tasks_created": pipeline_seed_summary.get("tasks_created", 0),
                "pipeline_seed_error": pipeline_seed_error,
                "verify_calls": verify_tool.STATS["calls"],
                "verify_rejected": verify_tool.STATS["rejected"],
                "verify_partial": verify_tool.STATS["partial"],
                "verify_refused": verify_tool.STATS["refused"],
            },
        )
    except Exception as exc:
        report_cleanup_status = "partial"
        logger.exception("Agent engine pipeline stage failed")
        artifacts = []
        try:
            artifacts = _stage17_artifacts(ctx, stage_def, planner, status="partial")
        except Exception:
            logger.exception("Could not persist partial `ai_agent_investigation` adaptive artifacts")
        return StageResult(stage_def.stage_id, StageStatus.PARTIAL,
                           "Agent engine stage failed; fixed pipeline and deterministic verification continue",
                           artifacts=artifacts, error=f"{type(exc).__name__}: {str(exc)[:300]}")
    finally:
        report_state.cleanup(status=report_cleanup_status)
        set_global_report_state(previous_state)
