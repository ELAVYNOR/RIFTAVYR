"""Independent SQLMap assessment stage.

Candidate discovery consumes the repository's canonical Stage 8 and API-intelligence
contracts. Execution is delegated to StageToolClient/ScannerToolGateway; this module
never constructs subprocess commands or bypasses scope, egress, budget, or audit policy.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from security_analyzer.agent_runtime.contracts import AgentRole
from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.models.asset import make_asset_id
from security_analyzer.models.finding import FindingRecord, Severity, Verdict
from security_analyzer.runtime.stage_task_journal import append_task_state, latest_task_states, read_jsonl_rows
from security_analyzer.runtime.stage_tool_client import StageToolClient
from security_analyzer.tools.adapters.base import StageAdapter
from security_analyzer.utils.redaction import scrub_text

_SENSITIVE_NAMES = {
    "authorization", "auth", "token", "access_token", "refresh_token",
    "api_key", "apikey", "client_secret", "secret", "password", "passwd",
    "session", "sessionid", "sid", "jwt", "email", "phone", "mobile",
}
_ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
_PARAMETER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_STRATEGY = "sqlmap_assessment/sqlmap/parameter_candidate_triage/initial"


def _is_sensitive_parameter(name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9_]", "", name.lower())
    return normalized in _SENSITIVE_NAMES or normalized.endswith(
        ("token", "secret", "password", "passwd", "sessionid", "apikey")
    )


def _redact_url_query(url: str) -> str:
    try:
        parts = urlsplit(url)
        query = urlencode([(name, "[REDACTED]") for name, _ in parse_qsl(parts.query, keep_blank_values=True)])
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
    except ValueError:
        return "[REDACTED_URL]"


def _redact_output(output: str) -> str:
    cleaned = scrub_text(output or "")
    return re.sub(r"https?://[^\s\]\)\}]+", lambda match: _redact_url_query(match.group(0)), cleaned)


def _candidate_id(url: str, method: str, parameter: str, location: str = "query") -> str:
    material = f"{method.upper()}|{url}|{location}|{parameter}".encode()
    return "sqlmap_" + hashlib.sha256(material).hexdigest()[:20]


def _add_candidate(
    candidates: dict[str, dict[str, Any]],
    *,
    url: Any,
    method: Any,
    parameters: Any,
    source_stage: str,
    evidence_ref: str,
    auth_contexts: Any = None,
    parameter_location: str = "query",
    request_data: str | None = None,
    content_type: str | None = None,
    scope_engine: Any,
    check_dns: bool,
) -> None:
    if not isinstance(url, str) or not url:
        return
    try:
        parsed = urlsplit(url)
        normalized_method = str(method or "GET").upper()
        if (
            parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username or parsed.password
            or normalized_method not in _ALLOWED_METHODS
        ):
            return
        decision = scope_engine.evaluate_url(url, check_dns=check_dns)
    except Exception:  # noqa: BLE001
        return
    if not getattr(decision, "allowed", False):
        return
    normalized_url = str(getattr(decision, "normalized_url", "") or url)
    normalized_parts = urlsplit(normalized_url)
    normalized_url = urlunsplit((
        normalized_parts.scheme, normalized_parts.netloc,
        normalized_parts.path, normalized_parts.query, "",
    ))
    query_names = {name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)}
    if not isinstance(parameters, (list, tuple, set)):
        parameters = []
    contexts = [
        str(item) for item in (auth_contexts or [])
        if isinstance(item, (str, int)) and str(item).strip()
    ] if isinstance(auth_contexts, (list, tuple, set)) else []
    for raw_name in parameters:
        name = raw_name.get("name") or raw_name.get("parameter") if isinstance(raw_name, dict) else raw_name
        if not isinstance(name, str):
            continue
        name = name.strip()
        if (parameter_location == "query" and name not in query_names) or not _PARAMETER_RE.fullmatch(name) or _is_sensitive_parameter(name):
            continue
        if parameter_location not in {"query", "form", "json"}:
            continue
        identity = _candidate_id(normalized_url, normalized_method, name, parameter_location)
        row = candidates.get(identity)
        if row is None:
            candidates[identity] = {
                "candidate_id": identity,
                "url": normalized_url,
                "method": normalized_method,
                "parameter": name,
                "parameter_location": parameter_location,
                "content_type": content_type or "",
                "_request_data": request_data if parameter_location in {"form", "json"} else None,
                "source_stages": [source_stage],
                "evidence_refs": [evidence_ref],
                "auth_context_refs": contexts,
                "status": "PENDING",
                "reason": "",
            }
        else:
            if source_stage not in row["source_stages"]:
                row["source_stages"].append(source_stage)
            if evidence_ref not in row["evidence_refs"]:
                row["evidence_refs"].append(evidence_ref)
            row["auth_context_refs"] = sorted(set(row["auth_context_refs"]) | set(contexts))
            if request_data and not row.get("_request_data"):
                row["_request_data"] = request_data
                row["content_type"] = content_type or ""


def _body_parameter_names(body_text: str, content_type: str) -> tuple[list[str], str]:
    """Extract replayable form/JSON parameter names from an already-sanitized HAR body."""
    lowered = (content_type or "").lower()
    if not body_text or body_text.startswith("[REDACTED"):
        return [], ""
    if "application/json" in lowered or body_text.lstrip().startswith(("{", "[")):
        try:
            value = json.loads(body_text)
        except (TypeError, ValueError):
            return [], ""
        names: list[str] = []

        def visit(item: Any) -> None:
            if isinstance(item, dict):
                for key, child in item.items():
                    key = str(key)
                    if isinstance(child, (dict, list)):
                        visit(child)
                    elif (
                        child is not None
                        and not (isinstance(child, str) and child.startswith("[REDACTED"))
                        and not _is_sensitive_parameter(key)
                    ):
                        names.append(key)
            elif isinstance(item, list):
                for child in item:
                    visit(child)

        visit(value)
        return sorted(set(names)), "json"
    if "application/x-www-form-urlencoded" in lowered:
        try:
            pairs = parse_qsl(body_text, keep_blank_values=True, strict_parsing=False)
        except ValueError:
            return [], ""
        names = sorted({
            name for name, value in pairs
            if value and not value.startswith("[REDACTED") and not _is_sensitive_parameter(name)
        })
        return names, "form"
    return [], ""


def _browser_har_requests(ctx) -> list[dict[str, Any]]:
    """Read only the sanitized HAR files referenced by the Stage 8 artifact."""
    browser = ctx.upstream_artifacts.get("browser_capture", {})
    crawl = browser.get("browser/crawl_routes.json", {}) if isinstance(browser, dict) else {}
    captures = crawl.get("identity_captures", []) if isinstance(crawl, dict) else []
    requests: list[dict[str, Any]] = []
    if not isinstance(captures, list):
        return requests
    for capture in captures:
        if not isinstance(capture, dict):
            continue
        artifacts = capture.get("artifacts", {})
        har_ref = artifacts.get("har") if isinstance(artifacts, dict) else None
        if not isinstance(har_ref, str) or not har_ref:
            continue
        try:
            har = ctx.workspace.read_json(har_ref)
        except Exception:  # noqa: BLE001,S112
            continue
        entries = (har.get("log", {}) or {}).get("entries", []) if isinstance(har, dict) else []
        if not isinstance(entries, list):
            continue
        for entry in entries:
            request = entry.get("request", {}) if isinstance(entry, dict) else {}
            post_data = request.get("postData", {}) if isinstance(request, dict) else {}
            if not isinstance(post_data, dict):
                continue
            url = request.get("url")
            method = str(request.get("method", "GET")).upper()
            content_type = str(post_data.get("mimeType") or "")
            body = post_data.get("text")
            if method not in _BODY_METHODS or not isinstance(url, str) or not isinstance(body, str):
                continue
            names, location = _body_parameter_names(body, content_type)
            if not names or not location:
                continue
            requests.append({
                "url": url, "method": method, "body": body,
                "content_type": content_type.split(";", 1)[0].strip().lower(),
                "parameter_names": names, "location": location,
                "identity_id": str(capture.get("identity_id") or "anonymous"),
                "evidence_ref": har_ref,
            })
    return requests


def discover_sqlmap_candidates(ctx) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """Return unique, scope-checked query candidates, unsupported rows, and rejected count."""
    candidates: dict[str, dict[str, Any]] = {}
    unsupported: list[dict[str, Any]] = []
    rejected = 0
    check_dns = bool((ctx.config.get("scope") or {}).get("check_dns", True))
    upstream_artifacts = getattr(ctx, "upstream_artifacts", {})
    if not isinstance(upstream_artifacts, dict) or not hasattr(ctx, "scope_engine"):
        return [], [], 0

    browser = upstream_artifacts.get("browser_capture", {})
    crawl = browser.get("browser/crawl_routes.json", {}) if isinstance(browser, dict) else {}
    endpoints = crawl.get("endpoints", []) if isinstance(crawl, dict) else []
    if isinstance(endpoints, list):
        for endpoint in endpoints:
            if not isinstance(endpoint, dict) or endpoint.get("excluded") is True:
                continue
            if str(endpoint.get("scope_status", "in_scope")).lower() != "in_scope":
                rejected += 1
                continue
            url = endpoint.get("canonical_url") or endpoint.get("url")
            query_names = endpoint.get("query_param_names", [])
            _add_candidate(
                candidates, url=url, method=endpoint.get("method", "GET"),
                parameters=query_names, source_stage="browser_capture",
                evidence_ref="browser/crawl_routes.json",
                auth_contexts=endpoint.get("auth_contexts"),
                scope_engine=ctx.scope_engine, check_dns=check_dns,
            )

    api = upstream_artifacts.get("api_js_intelligence", {})
    catalog = api.get("analysis/api_catalog.json", {}) if isinstance(api, dict) else {}
    operations = catalog.get("operations", []) if isinstance(catalog, dict) else []
    if isinstance(operations, list):
        for operation in operations:
            if not isinstance(operation, dict):
                continue
            url = operation.get("url")
            _add_candidate(
                candidates, url=url, method=operation.get("method", "GET"),
                parameters=operation.get("query_params", []),
                source_stage="api_js_intelligence",
                evidence_ref="analysis/api_catalog.json",
                auth_contexts=operation.get("security_schemes"),
                scope_engine=ctx.scope_engine, check_dns=check_dns,
            )
            path_values = operation.get("path_params", [])
            if isinstance(path_values, list) and path_values:
                unsupported.append({
                    "url_sha256": hashlib.sha256(str(url).encode()).hexdigest(),
                    "method": str(operation.get("method", "GET")).upper(),
                    "parameter_location": "path",
                    "status": "UNSUPPORTED",
                    "reason": "SQLMAP_PATH_PARAMETER_REPLAY_NOT_SUPPORTED",
                    "source_stage": "api_js_intelligence",
                    "evidence_ref": "analysis/api_catalog.json",
                })

    api_operations = [op for op in operations if isinstance(op, dict)] if isinstance(operations, list) else []
    for request in _browser_har_requests(ctx):
        matching_operations = [
            op for op in api_operations
            if str(op.get("url") or "") == request["url"]
            and str(op.get("method") or "GET").upper() == request["method"]
        ]
        for name in request["parameter_names"]:
            _add_candidate(
                candidates, url=request["url"], method=request["method"],
                parameters=[name], source_stage="browser_capture",
                evidence_ref=request["evidence_ref"],
                auth_contexts=[request["identity_id"]],
                parameter_location=request["location"], request_data=request["body"],
                content_type=request["content_type"],
                scope_engine=ctx.scope_engine, check_dns=check_dns,
            )
            if matching_operations:
                identity = _candidate_id(request["url"], request["method"], name, request["location"])
                row = candidates.get(identity)
                if row and "api_js_intelligence" not in row["source_stages"]:
                    row["source_stages"].append("api_js_intelligence")
                    row["evidence_refs"].append("analysis/api_catalog.json")

    # Body schemas without a corresponding sanitized request sample remain explicitly unsupported.
    for operation in api_operations:
        body_fields = operation.get("body_fields", [])
        if not isinstance(body_fields, list) or not body_fields:
            continue
        url = str(operation.get("url") or "")
        method = str(operation.get("method") or "GET").upper()
        supported_names = {
            row["parameter"] for row in candidates.values()
            if row["url"] == url and row["method"] == method
            and row["parameter_location"] in {"form", "json"}
        }
        for field_name in body_fields:
            name = str(field_name.get("name") or field_name.get("parameter") or "") if isinstance(field_name, dict) else str(field_name)
            if name and name not in supported_names:
                unsupported.append({
                    "url_sha256": hashlib.sha256(url.encode()).hexdigest(),
                    "method": method, "parameter_location": "body", "parameter": name,
                    "status": "UNSUPPORTED",
                    "reason": "SANITIZED_HAR_REQUEST_BODY_NOT_AVAILABLE",
                    "source_stage": "api_js_intelligence",
                    "evidence_ref": "analysis/api_catalog.json",
                })

    ordered = sorted(
        candidates.values(),
        key=lambda item: (
            0 if "api_js_intelligence" in item["source_stages"] else 1,
            0 if item["method"] == "GET" else 1,
            item["url"], item["parameter"],
        ),
    )
    for row in ordered:
        row["source_stages"].sort()
        row["evidence_refs"].sort()
        row["auth_context_refs"] = sorted(set(row["auth_context_refs"]))
        if row["auth_context_refs"]:
            row["auth_context_status"] = "REFERENCE_ONLY_NOT_REPLAYED"
        else:
            row["auth_context_status"] = "ANONYMOUS"
    return ordered, unsupported, rejected


def _finding_from_sqlmap_item(item, candidate: dict[str, Any], invocation_id: str | None):
    data = dict(getattr(item, "data", {}) or {})
    url = _redact_url_query(str(data.get("target") or candidate["url"]))
    host = urlsplit(url).hostname or "target"
    parameter = str(data.get("parameter") or candidate["parameter"])
    record = FindingRecord(
        title=str(data.get("title") or "SQL injection candidate"),
        category="sql_injection",
        severity=Severity.HIGH,
        verdict=Verdict.LIKELY,
        confidence=0.85,
        asset_id=make_asset_id(host),
        endpoint_id="ep_" + hashlib.sha256(
            f"{candidate['method']}|{url}".encode()
        ).hexdigest()[:16],
        identity_id="anonymous",
        description="SQLMap reported an injectable parameter; deterministic evidence verification is required.",
        remediation="Use parameterized queries and server-side input validation; review database account privileges.",
        scanner_source="sqlmap",
        metadata={
            "url": url,
            "parameter": parameter,
            "method": str(data.get("method") or candidate["method"]),
            "technique": data.get("technique"),
            "source_artifact": "analysis/sqlmap_assessment.json",
            "source_stage": "sqlmap_assessment",
            "candidate_id": candidate["candidate_id"],
            "evidence_refs": list(candidate["evidence_refs"]),
            "source_stages": list(candidate["source_stages"]),
        },
        stage_id="sqlmap_assessment",
        tool="sqlmap",
        invocation_id=invocation_id,
    )
    return record.to_dict()


def run_sqlmap_assessment(ctx, stage_def) -> StageResult:
    scan_id = str(ctx.workspace.scan_id)
    if ctx.config.get("sqlmap_enabled") is not True:
        disabled_candidates, disabled_unsupported, disabled_rejected = discover_sqlmap_candidates(ctx)
        tasks_rel = "analysis/sqlmap_tasks.jsonl"
        for candidate in disabled_candidates:
            candidate["status"] = "EXCLUDED"
            candidate["reason"] = "SQLMap disabled by configuration (sqlmap_enabled=false)"
            append_task_state(
                ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
                task_id=candidate["candidate_id"], task_type="sqlmap_parameter_candidate",
                target=_redact_url_query(candidate["url"]), state="excluded",
                source_refs=list(candidate["evidence_refs"]), reason=candidate["reason"],
                metadata={"method": candidate["method"], "parameter": candidate["parameter"]},
            )
            candidate["url"] = _redact_url_query(candidate["url"])
            candidate.pop("_request_data", None)
        payload = {
            "schema_version": "1.0", "scan_id": scan_id,
            "stage_id": stage_def.stage_id, "status": "SKIPPED",
            "reason": "SQLMap is disabled by config/settings.yaml (sqlmap_enabled=false).",
            "candidates": disabled_candidates, "unsupported_candidates": disabled_unsupported,
            "executions": [], "findings": [], "duplicates": [], "correlations": [],
            "task_ledger": tasks_rel,
            "summary": {"candidates": len(disabled_candidates), "executed": 0,
                        "findings": 0, "excluded": len(disabled_candidates) + len(disabled_unsupported),
                        "rejected_out_of_scope": disabled_rejected},
        }
        ctx.workspace.write_json_atomic("analysis/sqlmap_assessment.json", payload)
        ctx.workspace.write_json_atomic("analysis/sqlmap_findings.json", {
            "schema_version": "1.0", "scan_id": scan_id,
            "stage_id": stage_def.stage_id, "findings": [],
        })
        return StageResult(stage_def.stage_id, StageStatus.SKIPPED, payload["reason"],
                           artifacts=["analysis/sqlmap_assessment.json", "analysis/sqlmap_findings.json", tasks_rel])

    candidates, unsupported, rejected = discover_sqlmap_candidates(ctx)
    executions: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []
    seen_successful: set[str] = set()
    tasks_rel = "analysis/sqlmap_tasks.jsonl"
    executions_rel = "analysis/sqlmap_executions.jsonl"
    findings_rel = "analysis/sqlmap_findings.jsonl"
    latest_tasks = latest_task_states(ctx.workspace, tasks_rel, scan_id)
    prior_findings = read_jsonl_rows(ctx.workspace, findings_rel)
    prior_executions = read_jsonl_rows(ctx.workspace, executions_rel)
    prior_execution_by_id = {
        str(row.get("candidate_id")): row.get("execution", {})
        for row in prior_executions
        if row.get("scan_id") == scan_id and row.get("stage_id") == stage_def.stage_id
    }
    failures = 0
    unavailable = 0
    timeouts = 0
    excluded = 0
    client = StageToolClient.from_context(ctx, stage_def.stage_id, role=AgentRole.API_SECURITY)
    scanner = ctx.config.get("scanner_tools", {})
    scanner = scanner if isinstance(scanner, dict) else {}
    settings = scanner.get("tool_settings", {})
    settings = settings if isinstance(settings, dict) else {}
    sqlmap_settings = settings.get("sqlmap", {})
    sqlmap_settings = sqlmap_settings if isinstance(sqlmap_settings, dict) else {}
    timeouts_cfg = ctx.config.get("timeouts", {})
    timeouts_cfg = timeouts_cfg if isinstance(timeouts_cfg, dict) else {}
    timeout_sec = int(timeouts_cfg.get("sqlmap_sec", sqlmap_settings.get("default_timeout_sec", 30)))
    if timeout_sec < 3:
        raise ValueError("timeouts.sqlmap_sec must be at least 3 seconds")
    risk = int(sqlmap_settings.get("default_risk", 1))
    level = int(sqlmap_settings.get("default_level", 1))
    threads = int(sqlmap_settings.get("default_threads", 1))
    if not 1 <= risk <= 3 or not 1 <= level <= 5 or threads < 1:
        raise ValueError("SQLMap risk, level, or thread configuration is invalid")
    allow_time_based = scanner.get("allow_time_based_sqlmap") is True

    for candidate in candidates:
        identity = candidate["candidate_id"]
        prior = latest_tasks.get(identity, {})
        prior_state = str(prior.get("state") or "")
        if prior_state == "completed":
            candidate["status"] = "SUCCESS"
            if identity in prior_execution_by_id:
                executions.append(prior_execution_by_id[identity])
            findings.extend(
                row["finding"] for row in prior_findings
                if row.get("scan_id") == scan_id and row.get("task_id") == identity
                and isinstance(row.get("finding"), dict)
            )
            continue
        if prior_state == "excluded":
            candidate["status"] = "EXCLUDED"
            candidate["reason"] = str(prior.get("reason") or "Previously excluded")
            excluded += 1
            continue
        attempt = int(prior.get("attempt") or 0) + 1
        append_task_state(
            ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
            task_id=identity, task_type="sqlmap_parameter_candidate", target=_redact_url_query(candidate["url"]),
            state="running", attempt=attempt, source_refs=list(candidate["evidence_refs"]),
            metadata={"method": candidate["method"], "parameter": candidate["parameter"],
                      "parameter_location": candidate["parameter_location"],
                      "source_stages": candidate["source_stages"]},
        )
        options = {
            "parameter": candidate["parameter"],
            "techniques": ["B", "E", "U", "T"] if allow_time_based else ["B", "E", "U"],
            "risk": risk, "level": level, "threads": threads,
            "timeout_sec": timeout_sec, "execution_timeout_sec": timeout_sec,
            "method": candidate["method"],
        }
        if candidate.get("_request_data"):
            options["data"] = candidate["_request_data"]
            options["content_type"] = candidate.get("content_type", "")
        result = client.run(
            "sqlmap", candidate["url"], options,
            strategy_id=_STRATEGY,
        )
        status = (
            "SUCCESS" if result.ok and not result.output_truncated else
            "TIMEOUT" if result.category == "timeout" else
            "BUDGET_EXHAUSTED" if result.category == "budget" else
            "UNAVAILABLE" if result.category == "not_installed" else
            "BLOCKED_BY_POLICY" if result.category == "denied" else
            "PARTIAL_OUTPUT" if result.category == "partial" else
            "FAILED"
        )
        failures += int(status in {"FAILED", "BLOCKED_BY_POLICY"})
        unavailable += int(status == "UNAVAILABLE")
        timeouts += int(status == "TIMEOUT")
        output_refs = list(result.output_refs)
        stream_ref = next((ref for ref in output_refs if str(ref).endswith("/stdout_stream.txt")), None)
        if stream_ref:
            try:
                output = ctx.workspace.resolve_path(stream_ref).read_text(encoding="utf-8", errors="replace")
            except OSError:
                output = result.stdout or ""
        else:
            output = result.stdout or ""
        output = _redact_output(output)
        raw_ref = stream_ref
        if output and not raw_ref:
            raw_ref = f"logs/sqlmap/{identity}.txt"
            ctx.workspace.write_text_atomic(raw_ref, output)
        from security_analyzer.runtime.result_merge import parse_sqlmap
        parsed = parse_sqlmap(output, target=candidate["url"])
        candidate_findings = [
            _finding_from_sqlmap_item(item, candidate, result.invocation_id)
            for item in parsed.items
        ]
        findings.extend(candidate_findings)
        for finding in candidate_findings:
            ctx.workspace.append_jsonl(findings_rel, {
                "scan_id": scan_id, "stage_id": stage_def.stage_id,
                "task_id": identity, "finding": finding,
            })
        candidate["status"] = status
        candidate["reason"] = scrub_text(result.reason or "")[:500]
        gateway = getattr(client, "_gateway", None)
        proxy_configured = bool(getattr(gateway, "proxy_url", None))
        require_proxy = bool(scanner.get("require_egress_proxy", True))
        execution = {
            "candidate_id": identity, "invocation_id": result.invocation_id,
            "tool": result.executed_tool or "sqlmap", "status": status,
            "exit_code": result.exit_code, "duration_sec": result.duration_sec,
            "output_refs": output_refs, "raw_evidence_ref": raw_ref,
            "finding_count": len(candidate_findings),
            "reason": scrub_text(result.reason or "")[:500],
            "execution_environment": "gateway_subprocess",
            "egress_mode": "proxy" if proxy_configured else (
                "direct_authorized" if not require_proxy else "proxy_required"
            ),
            "proxy_configured": proxy_configured,
        }
        executions.append(execution)
        ctx.workspace.append_jsonl(executions_rel, {
            "scan_id": scan_id, "stage_id": stage_def.stage_id,
            "candidate_id": identity, "execution": execution,
        })
        task_state = (
            "completed" if status == "SUCCESS" else
            "excluded" if status in {"UNAVAILABLE", "BLOCKED_BY_POLICY"} else
            "pending_resume" if status in {"TIMEOUT", "BUDGET_EXHAUSTED", "PARTIAL_OUTPUT"} else "failed"
        )
        append_task_state(
            ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
            task_id=identity, task_type="sqlmap_parameter_candidate", target=_redact_url_query(candidate["url"]),
            state=task_state, attempt=attempt, source_refs=list(candidate["evidence_refs"]),
            reason=candidate.get("reason", ""), error_class=result.category,
            artifact_refs=([raw_ref] if raw_ref else []) + output_refs,
            metadata={"method": candidate["method"], "parameter": candidate["parameter"],
                      "parameter_location": candidate["parameter_location"]},
        )
        if status == "SUCCESS":
            seen_successful.add(identity)
        elif task_state == "excluded":
            excluded += 1

    for row in unsupported:
        task_id = "sqlmap_unsupported_" + hashlib.sha256(
            json.dumps(row, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:24]
        if latest_tasks.get(task_id, {}).get("state") != "excluded":
            append_task_state(
                ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
                task_id=task_id, task_type="sqlmap_unsupported_candidate",
                target=str(row.get("url_sha256") or "unknown"), state="excluded",
                reason=str(row.get("reason") or "Unsupported SQLMap candidate"),
                source_refs=[str(row.get("evidence_ref") or "")], metadata=row,
            )

    correlations = [
        {
            "candidate_id": row.get("metadata", {}).get("candidate_id"),
            "finding_id": row.get("finding_id"),
            "source_stages": row.get("metadata", {}).get("source_stages", []),
            "evidence_refs": row.get("metadata", {}).get("evidence_refs", []),
            "correlated_across_sources": len(row.get("metadata", {}).get("source_stages", [])) > 1,
        }
        for row in findings
    ]
    completed = len(executions)
    all_count = len(candidates)
    if all_count == 0:
        status = StageStatus.PARTIAL if unsupported or rejected else StageStatus.SKIPPED
    elif failures or unavailable or timeouts or unsupported or rejected or excluded:
        status = StageStatus.PARTIAL
    else:
        status = StageStatus.SUCCESS
    for candidate in candidates:
        candidate["url"] = _redact_url_query(str(candidate.get("url") or ""))
        candidate.pop("_request_data", None)

    payload = {
        "schema_version": "1.0", "scan_id": scan_id, "stage_id": stage_def.stage_id,
        "status": status.value, "candidates": candidates,
        "unsupported_candidates": unsupported, "executions": executions,
        "findings": list({str(row.get("finding_id") or json.dumps(row, sort_keys=True)): row for row in findings}.values()),
        "duplicates": duplicates, "correlations": correlations,
        "task_ledger": tasks_rel, "execution_journal": executions_rel,
        "finding_journal": findings_rel,
        "summary": {
            "candidates": all_count, "executed": completed,
            "findings": len(findings), "unsupported": len(unsupported),
            "rejected_out_of_scope": rejected, "failures": failures,
            "unavailable": unavailable, "timeouts": timeouts,
            "excluded": excluded, "correlations": len(correlations),
        },
    }
    from security_analyzer.core.stage_quality import attach_quality, build_sqlmap_quality
    attach_quality(payload, build_sqlmap_quality)
    ctx.workspace.write_json_atomic("analysis/sqlmap_assessment.json", payload)
    ctx.workspace.write_json_atomic("analysis/sqlmap_findings.json", {
        "schema_version": "1.0", "scan_id": scan_id, "stage_id": stage_def.stage_id,
        "findings": payload["findings"], "finding_journal": findings_rel,
    })
    return StageResult(
        stage_def.stage_id, status,
        f"SQLMap assessed {completed}/{all_count} eligible request-parameter candidate(s); "
        f"{len(findings)} likely SQL injection finding(s), {len(unsupported)} unsupported candidate(s).",
        artifacts=["analysis/sqlmap_assessment.json", "analysis/sqlmap_findings.json",
                   tasks_rel, executions_rel, findings_rel],
        metrics=payload["summary"],
    )


class SqlmapAdapter(StageAdapter):
    stage_id = "sqlmap_assessment"
    count_keys = {"analysis/sqlmap_assessment.json": "candidates"}

    def __init__(self):
        super().__init__(run_sqlmap_assessment)
