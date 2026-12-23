"""Deterministic, ranked hypotheses. Output is always hypothesis_only."""
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import asdict
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.intelligence.threat_model import ThreatModel

logger = logging.getLogger(__name__)

_SENSITIVE_QUERY_RE = re.compile(r"(?:token|secret|password|passwd|api[-_]?key|auth|jwt|session|cookie|csrf|xsrf|otp|nonce)", re.I)
_ID_SEG = re.compile(r"/(\d+|[0-9a-fA-F-]{24,36}|\{[^}/]*\}|:[A-Za-z_]\w*)(/|$)")
_RULES = (
    ("idor", lambda u, m, p: bool(_ID_SEG.search(u)) or any(x.lower().endswith("id") for x in p),
     "vulnerabilities/idor", "authorization-agent", "authorization_idor", 5),
    ("function_level_authz", lambda u, m, p: any(x in u.lower() for x in ("/admin", "/internal", "/manage")),
     "vulnerabilities/broken_function_level_authorization", "authorization-agent", "authorization_idor", 4),
    ("jwt_auth", lambda u, m, p: any(x in u.lower() for x in ("/login", "/auth", "/token", "/oauth")),
     "vulnerabilities/authentication_jwt", "authentication-agent", "auth_session_lifecycle", 4),
    ("ssrf", lambda u, m, p: any(x.lower() in {"url", "uri", "dest", "target", "callback", "webhook"} for x in p)
     or any(x in u.lower() for x in ("/proxy", "/fetch", "/webhook", "/import", "/preview", "/callback")),
     "vulnerabilities/ssrf", "api-agent", "api_js_intelligence", 3),
    ("open_redirect", lambda u, m, p: any(x.lower() in {"next", "redirect", "return", "returnurl", "continue"} for x in p),
     "vulnerabilities/open_redirect", "recon-agent", "redirect_analysis", 3),
    ("mass_assignment", lambda u, m, p: m in {"POST", "PUT", "PATCH"}
     or ("/api/" in u.lower() and m == "GET"),
     "vulnerabilities/mass_assignment", "api-agent", "api_js_intelligence", 2),
    ("graphql", lambda u, m, p: any(x in u.lower() for x in ("/graphql", "/gql", "/query")),
     "protocols/graphql", "api-agent", "api_js_intelligence", 3),
    ("business_logic", lambda u, m, p: any(k in u.lower() for k in
                                             ("/account", "/billing", "/subscription", "/invite", "/upload", "/export", "/reset", "/register", "/profile", "/settings", "/checkout", "/order", "/payment", "/cart", "/coupon", "/transfer")),
     "vulnerabilities/business_logic", "business-logic-agent", "business_logic_checks", 3),
    ("sql_injection", lambda u, m, p: bool(p) and m in {"GET", "POST", "PUT", "PATCH", "DELETE"},
     "vulnerabilities/sql_injection", "api-agent", "nuclei_assessment", 2),
)


def _safe_endpoint(endpoint: dict) -> str | None:
    raw = str(endpoint.get("canonical_url") or endpoint.get("url") or "").strip()
    try:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not host or parsed.username or parsed.password:
        return None
    host_for_validation = f"[{host}]" if ":" in host else host
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\]", host_for_validation):
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    netloc = host_for_validation
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = str(endpoint.get("path") or parsed.path or "/")
    if not path.startswith("/"):
        path = "/" + path
    query = urlencode([
        (key, "[REDACTED]" if _SENSITIVE_QUERY_RE.search(key) else value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
    ])
    return urlunsplit((scheme, netloc, path, query, ""))


def _endpoints(ctx) -> list[dict]:
    try:
        inventory = ctx.workspace.read_json("inventory/unified_endpoints.json")
    except Exception:  # noqa: BLE001
        return []
    rows = inventory.get("endpoints", []) if isinstance(inventory, dict) else []
    return [row for row in rows if isinstance(row, dict)]


def _parameter_names(endpoint: dict) -> list[str]:
    raw = endpoint.get("query_param_names") or endpoint.get("parameters") or endpoint.get("params") or []
    names = [
        str(item.get("name", "") if isinstance(item, dict) else item)
        for item in raw if isinstance(item, (str, dict))
    ]
    for key in ("path_params", "header_params", "cookie_params"):
        values = endpoint.get(key, [])
        if isinstance(values, list):
            names.extend(
                str(item.get("name", "") if isinstance(item, dict) else item)
                for item in values
                if isinstance(item, (str, dict))
            )
    schema = endpoint.get("request_body_schema")
    if isinstance(schema, dict):
        properties = schema.get("properties")
        if isinstance(properties, dict):
            names.extend(str(name) for name in properties)
    return sorted(set(name for name in names if name))


def run_threat_model_planning(ctx, stage_def) -> StageResult:
    mode = str(ctx.config.get("scan_mode", "standard"))
    assessment_mode = get_assessment_mode(ctx.config)
    hypotheses: list[dict] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    safe_rows: list[dict] = []
    rejected_out_of_scope = 0
    rejected_invalid = 0
    endpoint_rows = _endpoints(ctx)
    for endpoint in endpoint_rows:
        url = _safe_endpoint(endpoint)
        if not url:
            rejected_invalid += 1
            continue
        try:
            if getattr(ctx, "scope_engine", None) is not None:
                ctx.scope_engine.enforce_url(url, check_dns=True)
        except Exception:  # noqa: BLE001
            rejected_out_of_scope += 1
            continue
        method = str(endpoint.get("method", "GET")).upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            rejected_invalid += 1
            continue
        params = _parameter_names(endpoint)
        raw_contexts = endpoint.get("identity_contexts") or endpoint.get("auth_contexts") or []
        if not isinstance(raw_contexts, list):
            raw_contexts = []
        identity_contexts = []
        for context in raw_contexts:
            if isinstance(context, dict):
                identity = str(context.get("identity_id") or context.get("id") or context.get("name") or "").strip()
            else:
                identity = str(context or "").strip()
            if identity:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", identity):
                    identity = "ctx_" + hashlib.sha256(identity.encode("utf-8", errors="replace")).hexdigest()[:24]
                if identity not in identity_contexts:
                    identity_contexts.append(identity)
        fallback_identity = str(endpoint.get("identity_id") or "anonymous").strip() or "anonymous"
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", fallback_identity):
            fallback_identity = "ctx_" + hashlib.sha256(fallback_identity.encode("utf-8", errors="replace")).hexdigest()[:24]
        if not identity_contexts:
            identity_contexts = [fallback_identity]
        safe_rows.append({
            "url": url, "method": method,
            "endpoint_id": str(endpoint.get("endpoint_id") or ""),
            "hostname": str(endpoint.get("hostname") or urlsplit(url).hostname or ""),
            "identity_contexts": identity_contexts,
        })
        for identity_id in identity_contexts:
            for category, applies, skill, agent_id, capability, weight in _RULES:
                key = (category, str(endpoint.get("endpoint_id") or ""), url, method, identity_id)
                if key in seen or not applies(url, method, params):
                    continue
                seen.add(key)
                hypotheses.append({
                    "category": category, "endpoint": url,
                    "endpoint_id": endpoint.get("endpoint_id"), "method": method,
                    "identity_id": identity_id,
                    "parameters": params, "skill": skill, "agent_id": agent_id,
                    "capability": capability,
                    "score": weight + (1 if identity_id != "anonymous" or endpoint.get("authenticated") else 0),
                })
    # The optional model pass is additive: it can suggest only allowlisted
    # classes on known in-scope endpoints. Its output remains hypothesis-only.
    ai_cfg = ctx.config.get("ai", {}) if isinstance(getattr(ctx, "config", None), dict) else {}
    ai_client = getattr(ctx, "ai_client", None)
    ai_enabled = isinstance(ai_cfg, dict) and ai_cfg.get("enabled", "auto") in (True, "true", "on", "auto")
    if ai_enabled and ai_client is None:
        from security_analyzer.ai.gateway import build_ai_client

        ai_client = build_ai_client(ctx.config, workspace=ctx.workspace)
    if ai_enabled and ai_client is not None:
        try:
            from security_analyzer.ai.review import generate_ai_hypotheses, merge_hypotheses
            from security_analyzer.runtime.async_bridge import run_coro_sync

            ai_hypotheses = run_coro_sync(
                generate_ai_hypotheses(ctx, ai_client, known_endpoints={row["url"] for row in safe_rows})
            )
            merged = merge_hypotheses(hypotheses, ai_hypotheses)
            rule_metadata = {row[0]: row for row in _RULES}
            endpoint_lookup = {row["url"]: row for row in safe_rows}
            for item in merged[len(hypotheses):]:
                rule = rule_metadata.get(item["category"])
                endpoint_row = endpoint_lookup.get(item["endpoint"], {})
                item.update(
                    endpoint_id=endpoint_row.get("endpoint_id"),
                    method=str(endpoint_row.get("method", "GET")).upper(),
                    parameters=_parameter_names(endpoint_row),
                    skill=rule[2] if rule else "vulnerabilities/business_logic",
                    agent_id=rule[3] if rule else "business-logic-agent",
                    capability=rule[4] if rule else "business_logic_checks",
                    identity_id=str(
                        (endpoint_row.get("identity_contexts") or ["anonymous"])[0]
                    ),
                )
            hypotheses = merged
        except Exception as exc:  # noqa: BLE001 - deterministic hypotheses remain available
            logger.warning("AI threat-model pass unavailable (%s); keeping rule hypotheses", type(exc).__name__)
    # Ranking is scheduling metadata only. Every eligible hypothesis remains
    # in the plan and is assigned a durable task disposition.
    hypotheses.sort(key=lambda item: (
        -item["score"], item["category"], item["endpoint"],
        str(item.get("identity_id") or "anonymous"),
    ))
    for index, hypothesis in enumerate(hypotheses, 1):
        stable_material = "\\0".join((
            str(hypothesis.get("category") or ""),
            str(hypothesis.get("endpoint_id") or ""),
            str(hypothesis.get("method") or "GET"),
            str(hypothesis.get("endpoint") or ""),
            str(hypothesis.get("identity_id") or "anonymous"),
        ))
        stable_id = "H" + hashlib.sha256(stable_material.encode("utf-8", errors="replace")).hexdigest()[:20]
        hypothesis.update(hypothesis_id=stable_id, rank=index,
                           status="hypothesis_only", verified=False)

    model = ThreatModel(ctx.workspace).generate(
        target=ctx.target,
        assets=[{"url": row["url"], "hostname": row["hostname"], "endpoint_id": row["endpoint_id"]}
                for row in safe_rows],
        entrypoints=safe_rows,
        assumptions=[f"scan_mode={mode}", "All hypotheses require independent verification."],
    )
    scan_id = ctx.workspace.scan_id
    tm_payload = {
        "schema_version": "1.0", "scan_id": scan_id, "stage_id": stage_def.stage_id,
        "status": "hypothesis_only", "mode": mode, "assessment_mode": assessment_mode,
        "hypotheses": hypotheses,
        "task_ledger": "analysis/threat_model_tasks.jsonl",
        "base_model": {key: model[key] for key in
                       ("assets", "entrypoints", "trust_boundaries", "assumptions")},
    }
    from security_analyzer.core.stage_quality import attach_quality, build_threat_model_quality  # stage-quality hook
    attach_quality(tm_payload, build_threat_model_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/threat_model.json", tm_payload)
    grouped: dict[str, list[dict]] = {}
    for hypothesis in hypotheses:
        grouped.setdefault(hypothesis["agent_id"], []).append(hypothesis)
    tasks = [{
        "task_id": f"investigate-{agent_id}", "agent_id": agent_id,
        "capabilities": sorted({item["capability"] for item in items}),
        "skills": sorted({item["skill"] for item in items}),
        "hypothesis_ids": [item["hypothesis_id"] for item in items],
    } for agent_id, items in sorted(grouped.items())]
    try:
        from security_analyzer.core.model_capabilities import seed_profile
        from security_analyzer.intelligence.task_budgeting import compute_task_budget

        ai_settings = ctx.config.get("ai", {}) if isinstance(ctx.config, dict) else {}
        profile = seed_profile(str(ai_settings.get("model") or ""))
        hypotheses_by_id = {item["hypothesis_id"]: item for item in hypotheses}
        for task in tasks:
            categories = [hypotheses_by_id[hyp_id]["category"] for hyp_id in task["hypothesis_ids"]]
            budgets = [compute_task_budget(category, profile) for category in categories]
            if budgets:
                # Give the task the highest relevant class budget, bounded by
                # each class's own phase allocation.
                chosen = max(budgets, key=lambda item: item.total_turns)
                task["budget"] = {
                    "total_turns": chosen.total_turns,
                    "phase_turns": chosen.phase_turns,
                    "stall_after_no_progress_turns": chosen.stall_after_no_progress_turns,
                }
    except Exception as exc:  # noqa: BLE001 - task planning still works with fixed defaults
        logger.warning("Could not derive task budgets (%s)", type(exc).__name__)
    ctx.workspace.write_json_atomic("analysis/agent_plan.json", {
        "schema_version": "1.0", "scan_id": scan_id,
        "stage_id": stage_def.stage_id, "tasks": tasks,
        "task_ledger": "analysis/threat_model_tasks.jsonl",
    })

    task_journal = "analysis/threat_model_tasks.jsonl"
    journal_path = ctx.workspace.resolve_path(task_journal)
    journal_path.touch(exist_ok=True)
    latest_task_states: dict[str, str] = {}
    if journal_path.is_file():
        with journal_path.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row.get("scan_id") == scan_id and row.get("stage_id") == stage_def.stage_id:
                    task_id = str(row.get("task_id") or "")
                    if task_id:
                        latest_task_states[task_id] = str(row.get("state") or "")
    queued_tasks = 0
    current_task_ids: set[str] = set()
    for hypothesis in hypotheses:
        task_material = "\\0".join((
            str(hypothesis.get("category") or ""),
            str(hypothesis.get("endpoint_id") or ""),
            str(hypothesis.get("method") or "GET"),
            str(hypothesis.get("endpoint") or ""),
            str(hypothesis.get("identity_id") or "anonymous"),
        ))
        task_id = hashlib.sha256(task_material.encode("utf-8", errors="replace")).hexdigest()
        current_task_ids.add(task_id)
        prior_state = latest_task_states.get(task_id)
        if prior_state in {"queued", "running", "completed", "excluded"}:
            continue
        ctx.workspace.append_jsonl(task_journal, {
            "schema_version": 1,
            "scan_id": scan_id,
            "stage_id": stage_def.stage_id,
            "task_id": task_id,
            "idempotency_key": task_id,
            "task_type": "threat_hypothesis_verification",
            "endpoint_id": hypothesis.get("endpoint_id"),
            "identity_id": hypothesis.get("identity_id") or "anonymous",
            "target": hypothesis.get("endpoint"),
            "category": hypothesis.get("category"),
            "source": "deterministic_threat_rules",
            "state": "queued",
            "attempt_count": 0,
            "recorded_at": datetime.now(UTC).isoformat(),
        })
        latest_task_states[task_id] = "queued"
        queued_tasks += 1

    coverage_gap_count = 0
    coverage_matrix_error = ""
    try:
        from security_analyzer.intelligence.coverage_matrix import build_coverage_matrix, coverage_gaps

        matrix = build_coverage_matrix(safe_rows, hypotheses)
        gaps = coverage_gaps(matrix)
        coverage_gap_count = len(gaps)
        ctx.workspace.write_json_atomic("agent_runtime/coverage_matrix.json", {
            "rows": [asdict(row) for row in matrix], "gap_count": len(gaps),
            "hypotheses_total": len(hypotheses),
        })
    except Exception as exc:
        coverage_matrix_error = type(exc).__name__
        logger.exception("Could not persist threat-model coverage matrix")
        ctx.workspace.write_json_atomic("agent_runtime/coverage_matrix.json", {
            "schema_version": "1.0",
            "scan_id": scan_id,
            "stage_id": stage_def.stage_id,
            "rows": [],
            "gap_count": 0,
            "hypotheses_total": len(hypotheses),
            "complete": False,
            "error": coverage_matrix_error,
        })
    coverage_ingestion = {
        "hypotheses_total": len(hypotheses),
        "hypotheses_mapped": 0,
        "hypotheses_unmapped": 0,
        "planned_tasks_created": 0,
    }
    registry = getattr(ctx, "endpoint_coverage", None)
    if registry is not None:
        try:
            coverage_ingestion = registry.ingest_hypotheses(hypotheses)
        except Exception as exc:
            logger.exception("Could not register threat-model hypotheses in endpoint coverage")
            try:
                registry.record_stage(
                    "threat_model_coverage_ingest",
                    status="FAILED",
                    reason=f"Hypothesis coverage ingestion failed ({type(exc).__name__})",
                )
            except Exception:
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
    coverage_payload = {
        "schema_version": "1.0",
        "scan_id": scan_id,
        "stage_id": stage_def.stage_id,
        "status": "accounted",
        "endpoints_seen": len(endpoint_rows),
        "endpoints_eligible": len(safe_rows),
        "endpoints_rejected_invalid": rejected_invalid,
        "endpoints_rejected_out_of_scope": rejected_out_of_scope,
        "hypotheses_generated": len(hypotheses),
        "hypotheses_queued": sum(
            1 for task_id in current_task_ids if latest_task_states.get(task_id) == "queued"
        ),
        "hypothesis_tasks_newly_queued": queued_tasks,
        "planned_agent_tasks": len(tasks),
        "coverage_gaps": coverage_gap_count,
        "coverage_ingestion": coverage_ingestion,
        "task_ledger": task_journal,
    }
    ingestion_incomplete = (
        registry is not None
        and (
            int(coverage_ingestion.get("hypotheses_unmapped", 0) or 0) > 0
            or int(coverage_ingestion.get("hypotheses_mapped", 0) or 0) < len(hypotheses)
        )
    )
    coverage_payload["status"] = (
        "partial" if ingestion_incomplete or coverage_matrix_error else "accounted"
    )
    coverage_payload["coverage_matrix_error"] = coverage_matrix_error or None
    ctx.workspace.write_json_atomic("analysis/threat_model_coverage.json", coverage_payload)
    status = (
        StageStatus.PARTIAL
        if not hypotheses or ingestion_incomplete or coverage_matrix_error
        else StageStatus.SUCCESS
    )
    return StageResult(
        stage_def.stage_id, status,
        f"{len(hypotheses)} hypothesis(es), {len(tasks)} planned task(s)",
        artifacts=["analysis/threat_model.json", "analysis/agent_plan.json",
                   "analysis/threat_model_coverage.json", task_journal,
                   "agent_runtime/coverage_matrix.json"],
        metrics={
            "hypotheses": len(hypotheses), "tasks": len(tasks),
            "hypothesis_tasks_newly_queued": queued_tasks,
            "coverage_tasks_created": coverage_ingestion.get("planned_tasks_created", 0),
            "coverage_gaps": coverage_gap_count,
            "coverage_hypotheses_mapped": coverage_ingestion.get("hypotheses_mapped", 0),
            "coverage_hypotheses_unmapped": coverage_ingestion.get("hypotheses_unmapped", 0),
            "endpoints_seen": len(endpoint_rows),
            "endpoints_rejected_invalid": rejected_invalid,
            "endpoints_rejected_out_of_scope": rejected_out_of_scope,
        },
    )
