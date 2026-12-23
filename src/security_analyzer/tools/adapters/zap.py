"""Independent OWASP ZAP assessment stage.

Consumes Stage 8/API/SQLMap artifacts and runs ZAP through the existing
ScannerToolGateway. Crawling remains owned by browser_capture; this stage
uses the known origins as assessment targets and never registers a crawler.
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

_SECRET = re.compile(r"(?i)(authorization|cookie|token|secret|password)\s*[:=]\s*([^\r\n,;]+)")
_SEVERITY = {
    "informational": Severity.INFO, "info": Severity.INFO,
    "low": Severity.LOW, "medium": Severity.MEDIUM,
    "high": Severity.HIGH, "critical": Severity.CRITICAL,
}
_STRATEGY_BASELINE = "zap_assessment/zap-baseline.py/passive_baseline/initial"
_STRATEGY_ACTIVE = "zap_assessment/zap-full-scan.py/authorized_active/initial"


def _safe_text(value: Any, limit: int | None = None) -> str:
    cleaned = _SECRET.sub(r"\1=[REDACTED]", scrub_text(str(value or "")))
    return cleaned if limit is None else cleaned[:limit]


def _safe_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    safe: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        name = str(raw_name)
        value = _safe_text(raw_value)
        if name.casefold() in {"location", "referer"}:
            value = _redact_url(value)
        else:
            value = re.sub(
                r"https?://[^\s<>\]\[\}\{\"']+",
                lambda match: _redact_url(match.group(0)),
                value,
            )
        safe[name] = value
    return safe


def _origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    authority = f"[{host}]" if ":" in host else host
    if parsed.port:
        authority += f":{parsed.port}"
    return f"{parsed.scheme.lower()}://{authority}/"


def _collect_candidates(ctx) -> tuple[list[dict[str, Any]], int, int, list[dict[str, Any]], str]:
    raw_rows: list[tuple[str, str, str, str]] = []
    burp_history_count = 0
    burp_evidence: list[dict[str, Any]] = []
    upstream = ctx.upstream_artifacts if isinstance(ctx.upstream_artifacts, dict) else {}
    browser = upstream.get("browser_capture", {})
    crawl = browser.get("browser/crawl_routes.json", {}) if isinstance(browser, dict) else {}
    for row in crawl.get("endpoints", []) if isinstance(crawl, dict) else []:
        if not isinstance(row, dict) or row.get("excluded") is True:
            continue
        raw_rows.append((
            str(row.get("canonical_url") or row.get("url") or ""),
            str(row.get("method") or "GET").upper(), "browser_capture",
            "browser/crawl_routes.json",
        ))
    api = upstream.get("api_js_intelligence", {})
    catalog = api.get("analysis/api_catalog.json", {}) if isinstance(api, dict) else {}
    for row in catalog.get("operations", []) if isinstance(catalog, dict) else []:
        if isinstance(row, dict):
            raw_rows.append((
                str(row.get("url") or ""), str(row.get("method") or "GET").upper(),
                "api_js_intelligence", "analysis/api_catalog.json",
            ))

    # Import sanitized request/response metadata from the existing Burp bridge.
    # The raw exchange is inspected only after revalidating its target against scope.
    burp_status = "not_configured"
    try:
        from security_analyzer.integrations.proxy.burp_client import BurpBackend
        from security_analyzer.integrations.proxy.intelligence import inspect_exchange
        from security_analyzer.runtime.async_bridge import run_coro_sync

        backend = BurpBackend(timeout=8)
        try:
            run_coro_sync(backend.connect())
            history_cfg = ctx.config.get("proxy_intelligence", {})
            history_cfg = history_cfg if isinstance(history_cfg, dict) else {}
            page_size = min(100, max(1, int(history_cfg.get("history_page_size", 100))))
            page_method = getattr(backend, "list_requests_page", None)
            history_rows = []
            if callable(page_method):
                offset, cursor, seen_cursors = 0, None, set()
                while True:
                    page = run_coro_sync(page_method(limit=page_size, offset=offset, cursor=cursor))
                    rows = page.get("requests", []) if isinstance(page, dict) else []
                    if not isinstance(rows, list):
                        raise ValueError("Burp history page is invalid")
                    history_rows.extend(rows)
                    if not page.get("has_more"):
                        break
                    next_cursor = page.get("next_cursor")
                    if next_cursor:
                        if next_cursor in seen_cursors:
                            burp_status = "partial:pagination_stalled"
                            break
                        seen_cursors.add(next_cursor)
                        cursor = next_cursor
                    else:
                        offset += len(rows)
                    if not rows:
                        burp_status = "partial:empty_page_with_more"
                        break
                else:
                    burp_status = "partial:pagination_incomplete"
                if burp_status == "not_configured":
                    burp_status = "connected_paginated"
            else:
                history_rows = run_coro_sync(backend.list_requests(limit=page_size))
                burp_status = (
                    "partial:legacy_bridge_single_page" if len(history_rows) >= page_size
                    else "connected"
                )
            for row in history_rows:
                if not isinstance(row, dict):
                    continue
                url = str(row.get("url") or "")
                method = str(row.get("method") or "GET").upper()
                request_id = str(row.get("id") or "")
                if not request_id or not url:
                    continue
                raw_rows.append((url, method, "burp_proxy", "burp/http_history_metadata"))
                burp_history_count += 1
                try:
                    exchange = run_coro_sync(inspect_exchange(
                        backend, request_id, ctx.scope_engine, max_body_chars=0,
                    ))
                    request = exchange.get("request") if isinstance(exchange, dict) else {}
                    response = exchange.get("response") if isinstance(exchange, dict) else {}
                    request = request if isinstance(request, dict) else {}
                    response = response if isinstance(response, dict) else {}
                    safe_exchange_url = _redact_url(str(exchange.get("url") or url))
                    safe_parsed = urlsplit(safe_exchange_url)
                    request_parameters = request.get("parameters")
                    safe_parameters = []
                    if isinstance(request_parameters, dict):
                        for location, items in request_parameters.items():
                            if not isinstance(items, list):
                                continue
                            for item in items:
                                if isinstance(item, dict) and item.get("name"):
                                    safe_parameters.append({
                                        "name": str(item["name"]),
                                        "location": str(location),
                                        "value_present": bool(item.get("value")),
                                    })
                    elif isinstance(request_parameters, list):
                        for item in request_parameters:
                            if isinstance(item, dict) and item.get("name"):
                                safe_parameters.append({
                                    "name": str(item["name"]),
                                    "location": str(item.get("location") or "unknown"),
                                    "value_present": bool(item.get("value")),
                                })
                    request_line = (
                        f"{str(request.get('method') or method).upper()} "
                        f"{safe_parsed.path or '/'}{('?' + safe_parsed.query) if safe_parsed.query else ''} HTTP/1.1"
                    )
                    burp_evidence.append({
                        "request_id": request_id,
                        "url": safe_exchange_url,
                        "captured_at": exchange.get("captured_at"),
                        "method": str(request.get("method") or method).upper(),
                        "request": {
                            "start_line": request_line,
                            "headers": _safe_headers(request.get("headers")),
                            "content_type": str(request.get("content_type") or ""),
                            "parameters": safe_parameters,
                        },
                        "response": {
                            "status_code": response.get("status_code"),
                            "headers": _safe_headers(response.get("headers")),
                            "content_type": str(response.get("content_type") or ""),
                            "response_bytes": response.get("response_bytes"),
                            "is_redirect": bool(response.get("is_redirect")),
                            "redirect_location": response.get("redirect_location"),
                        } if response else None,
                        "response_available": bool(exchange.get("response_available")),
                        "evidence_status": "inspected",
                    })
                except Exception as exc:  # noqa: BLE001
                    burp_evidence.append({
                        "request_id": request_id,
                        "url": _redact_url(url),
                        "method": method,
                        "evidence_status": "metadata_only",
                        "reason_code": type(exc).__name__,
                    })
        finally:
            run_coro_sync(backend.close())
    except Exception as exc:  # noqa: BLE001
        burp_status = f"unavailable:{type(exc).__name__}"

    sqlmap = upstream.get("sqlmap_assessment", {})
    sqlmap_art = sqlmap.get("analysis/sqlmap_findings.json", {}) if isinstance(sqlmap, dict) else {}
    for row in sqlmap_art.get("findings", []) if isinstance(sqlmap_art, dict) else []:
        meta = row.get("metadata", {}) if isinstance(row, dict) else {}
        if isinstance(meta, dict):
            raw_rows.append((
                str(meta.get("url") or meta.get("target_url") or ""),
                str(meta.get("method") or "GET").upper(),
                "sqlmap_assessment", "analysis/sqlmap_findings.json",
            ))

    candidates: dict[str, dict[str, Any]] = {}
    rejected = 0
    check_dns = bool((ctx.config.get("scope") or {}).get("check_dns", True))
    for url, method, source, artifact in raw_rows:
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            continue
        try:
            decision = ctx.scope_engine.evaluate_url(url, check_dns=check_dns)
        except Exception:  # noqa: BLE001
            rejected += 1
            continue
        if not getattr(decision, "allowed", False):
            rejected += 1
            continue
        normalized = _redact_url(str(getattr(decision, "normalized_url", "") or url))
        origin = _origin(normalized)
        if not origin:
            rejected += 1
            continue
        key = hashlib.sha256(f"{method}|{normalized}".encode()).hexdigest()[:20]
        row = candidates.setdefault(key, {
            "candidate_id": "zap_" + key, "url": normalized, "origin": origin,
            "method": method, "source_stages": [], "evidence_refs": [],
            "status": "DISCOVERED",
        })
        if source not in row["source_stages"]:
            row["source_stages"].append(source)
        if artifact not in row["evidence_refs"]:
            row["evidence_refs"].append(artifact)
    for exchange in burp_evidence:
        exchange_url = str(exchange.get("url") or "")
        exchange_method = str(exchange.get("method") or "GET").upper()
        exchange_parsed = urlsplit(exchange_url)
        exchange_key = (
            exchange_method, exchange_parsed.scheme, exchange_parsed.netloc,
            exchange_parsed.path or "/",
        )
        for candidate in candidates.values():
            candidate_parsed = urlsplit(candidate["url"])
            candidate_key = (
                candidate["method"], candidate_parsed.scheme, candidate_parsed.netloc,
                candidate_parsed.path or "/",
            )
            if candidate_key == exchange_key:
                candidate.setdefault("burp_request_refs", []).append(exchange["request_id"])
    for candidate in candidates.values():
        if "burp_request_refs" in candidate:
            candidate["burp_request_refs"] = sorted(set(candidate["burp_request_refs"]))
    ordered = sorted(candidates.values(), key=lambda row: (row["origin"], row["url"], row["method"]))
    for row in ordered:
        row["source_stages"].sort()
        row["evidence_refs"].sort()
    return ordered, rejected, burp_history_count, burp_evidence, burp_status


def _redact_url(raw_url: str) -> str:
    try:
        parsed = urlsplit(raw_url)
        query = urlencode([(key, "[REDACTED]") for key, _ in parse_qsl(parsed.query, keep_blank_values=True)])
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))
    except ValueError:
        return "[REDACTED_URL]"


def _sanitize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    sanitized = {}
    for key in (
        "pluginId", "pluginid", "alertRef", "name", "alert", "risk", "riskdesc",
        "riskcode", "confidence", "cweid", "cwe", "param", "method", "attack",
        "description", "desc", "solution", "reference", "evidence", "other",
    ):
        if key in alert:
            sanitized[key] = _safe_text(alert.get(key))
    if alert.get("url") or alert.get("uri"):
        sanitized["url"] = _redact_url(str(alert.get("url") or alert.get("uri")))
    return sanitized


def _report_alerts(stdout: str) -> list[dict[str, Any]]:
    """Parse ZAP JSON reports and expand each alert instance into its own finding."""
    text = (stdout or "").strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        payload = None

    alerts: list[dict[str, Any]] = []

    def add_alert(row: dict[str, Any]) -> None:
        instances = row.get("instances")
        if isinstance(instances, list) and instances:
            for instance in instances:
                if not isinstance(instance, dict):
                    continue
                merged = dict(row)
                merged.pop("instances", None)
                for source_key, target_key in (
                    ("uri", "url"), ("method", "method"), ("param", "param"),
                    ("attack", "attack"), ("evidence", "evidence"), ("other", "other"),
                ):
                    if instance.get(source_key) is not None:
                        merged[target_key] = instance[source_key]
                alerts.append(merged)
        else:
            alerts.append(dict(row))

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if any(key in value for key in ("pluginId", "pluginid", "alertRef")) and (
                "name" in value or "alert" in value
            ):
                add_alert(value)
            else:
                for child in value.values():
                    walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    if payload is not None:
        walk(payload)
    else:
        for line in text.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            walk(row)

    unique: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for alert in alerts:
        key = (
            str(alert.get("pluginId") or alert.get("pluginid") or alert.get("alertRef") or ""),
            str(alert.get("url") or alert.get("uri") or ""),
            str(alert.get("method") or ""),
            str(alert.get("param") or ""),
            str(alert.get("name") or alert.get("alert") or ""),
        )
        unique[key] = alert
    return list(unique.values())


def _zap_report_present(stdout: str) -> bool:
    try:
        payload = json.loads((stdout or "").strip())
    except (TypeError, ValueError):
        return False
    return isinstance(payload, dict) and (
        isinstance(payload.get("site"), list)
        or isinstance(payload.get("alerts"), list)
        or "generated" in payload
    )


def _zap_execution_status(result: Any) -> str:
    if getattr(result, "category", "") == "timeout" or getattr(result, "timed_out", False):
        return "TIMEOUT"
    if getattr(result, "category", "") == "not_installed":
        return "UNAVAILABLE"
    if getattr(result, "category", "") == "denied":
        return "BLOCKED_BY_POLICY"
    exit_code = getattr(result, "exit_code", None)
    # ZAP's report scripts use 1/2 for threshold findings/warnings; 3 is an error.
    if exit_code in {0, 1, 2} and _zap_report_present(getattr(result, "stdout", "")):
        return "SUCCESS"
    if getattr(result, "ok", False):
        return "SUCCESS"
    return "FAILED"


def _finding(
    alert: dict[str, Any], candidate: dict[str, Any], invocation_id: str | None,
    *, tool_name: str = "zap-baseline.py",
) -> dict[str, Any]:
    url = _redact_url(str(alert.get("url") or alert.get("uri") or candidate["url"]))
    host = urlsplit(url).hostname or urlsplit(candidate["url"]).hostname or "target"
    risk_value = str(alert.get("risk") or alert.get("riskdesc") or "").strip()
    if not risk_value:
        risk_code = str(alert.get("riskcode") or "").strip()
        risk_value = {"0": "info", "1": "low", "2": "medium", "3": "high"}.get(risk_code, "info")
    risk = risk_value.split()[0].lower()
    severity = _SEVERITY.get(risk, Severity.INFO)
    confidence_value = str(alert.get("confidence") or "").strip().casefold()
    confidence = {
        "high": 0.90, "3": 0.90,
        "medium": 0.75, "2": 0.75,
        "low": 0.50, "1": 0.50,
        "false positive": 0.10, "0": 0.10,
    }.get(confidence_value, 0.75)
    plugin = str(alert.get("pluginId") or alert.get("pluginid") or alert.get("alertRef") or "unknown")
    name = str(alert.get("name") or alert.get("alert") or "OWASP ZAP alert")
    parameter = str(alert.get("param") or "")
    identity = hashlib.sha256(
        f"{plugin}|{url}|{str(alert.get('method') or '').upper()}|{parameter}|{name}".encode()
    ).hexdigest()[:20]
    record = FindingRecord(
        title=name, category="web_application_vulnerability",
        severity=severity, verdict=Verdict.LIKELY, confidence=confidence,
        asset_id=make_asset_id(host),
        endpoint_id="ep_" + hashlib.sha256(url.encode()).hexdigest()[:16],
        identity_id="anonymous",
        description=_safe_text(alert.get("description") or alert.get("desc") or alert.get("other") or ""),
        remediation=_safe_text(alert.get("solution") or ""),
        scanner_source="owasp_zap",
        metadata={
            "alert_id": identity, "plugin_id": plugin, "url": url,
            "method": str(alert.get("method") or candidate.get("method") or "GET").upper(),
            "parameter": parameter, "cwe": alert.get("cweid") or alert.get("cwe"),
            "risk_code": alert.get("riskcode"), "confidence": confidence,
            "evidence": _safe_text(alert.get("evidence") or ""),
            "description": _safe_text(alert.get("description") or alert.get("desc") or ""),
            "solution": _safe_text(alert.get("solution") or ""),
            "reference": _safe_text(alert.get("reference") or ""),
            "source_artifact": "analysis/zap_assessment.json",
            "source_stage": "zap_assessment",
            "source_stages": list(candidate.get("source_stages") or []),
            "evidence_refs": list(candidate.get("evidence_refs") or []),
            "candidate_id": candidate["candidate_id"],
        },
        stage_id="zap_assessment", tool=tool_name, invocation_id=invocation_id,
    )
    return record.to_dict()


def run_zap_assessment(ctx, stage_def) -> StageResult:
    scan_id = str(ctx.workspace.scan_id)
    cfg = ctx.config.get("zap_assessment", {})
    cfg = cfg if isinstance(cfg, dict) else {}
    empty = {
        "schema_version": "1.0", "scan_id": scan_id, "stage_id": stage_def.stage_id,
        "status": "SKIPPED", "candidates": [], "executions": [], "raw_alerts": [],
        "findings": [], "correlations": [],
        "summary": {"candidates": 0, "executed": 0, "findings": 0, "rejected_out_of_scope": 0},
    }
    if cfg.get("enabled") is not True:
        candidates, rejected, _burp_count, _burp_evidence, burp_status = _collect_candidates(ctx)
        tasks_rel = "analysis/zap_tasks.jsonl"
        origins = {row["origin"]: row for row in candidates}
        for origin, candidate in origins.items():
            for mode_name, tool_name in (("baseline", "zap-baseline.py"), ("active", "zap-full-scan.py")):
                task_id = hashlib.sha256(f"{tool_name}\0{origin}".encode()).hexdigest()
                append_task_state(
                    ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
                    task_id=task_id, task_type=f"zap_{mode_name}_origin", target=_redact_url(origin),
                    state="excluded", reason="ZAP assessment disabled by configuration",
                    source_refs=list(candidate.get("evidence_refs") or []),
                    metadata={"tool": tool_name, "candidate_id": candidate["candidate_id"]},
                )
        empty["reason"] = "ZAP assessment disabled by config/settings.yaml."
        empty["candidates"] = [
            {**row, "url": _redact_url(str(row.get("url") or "")),
             "origin": _redact_url(str(row.get("origin") or ""))}
            for row in candidates
        ]
        empty["task_ledger"] = tasks_rel
        empty["burp"] = {"bridge_status": burp_status, "history_metadata_count": _burp_count}
        empty["summary"].update({"candidates": len(candidates), "origins": len(origins),
                                 "excluded": len(origins) * 2, "rejected_out_of_scope": rejected})
        _write_outputs(ctx, empty)
        return StageResult(stage_def.stage_id, StageStatus.SKIPPED, empty["reason"],
                           artifacts=["analysis/zap_assessment.json", "analysis/zap_findings.json", tasks_rel])
    candidates, rejected, burp_history_count, burp_evidence, burp_status = _collect_candidates(ctx)
    if not candidates:
        empty["status"] = "PARTIAL" if rejected else "SKIPPED"
        empty["reason"] = "No eligible in-scope upstream endpoints were available for ZAP assessment."
        empty["summary"]["rejected_out_of_scope"] = rejected
        _write_outputs(ctx, empty)
        status = StageStatus.PARTIAL if rejected else StageStatus.SKIPPED
        return StageResult(stage_def.stage_id, status, empty["reason"],
                           artifacts=["analysis/zap_assessment.json", "analysis/zap_findings.json",
                   tasks_rel, executions_rel, alerts_rel, findings_rel],  # noqa: F821
                           metrics=empty["summary"])

    origins: dict[str, dict[str, Any]] = {}
    for row in candidates:
        origins.setdefault(row["origin"], row)
    skipped_by_limit = 0  # retained in the artifact schema for older report readers; always zero.
    client = StageToolClient.from_context(ctx, stage_def.stage_id, role=AgentRole.API_SECURITY)
    executions: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    failures = unavailable = timeouts = blocked = 0
    timeout_cfg = ctx.config.get("timeouts", {})
    timeout_sec = int(timeout_cfg.get("zap_assessment_sec", 1800)) if isinstance(timeout_cfg, dict) else 1800
    max_duration = max(1, (timeout_sec + 59) // 60)
    baseline_enabled = cfg.get("baseline_enabled", True) is True
    active_enabled = cfg.get("active_scan_enabled", False) is True
    active_authorized = cfg.get("active_scan_authorized", False) is True
    run_baseline = baseline_enabled

    tasks_rel = "analysis/zap_tasks.jsonl"
    executions_rel = "analysis/zap_executions.jsonl"
    alerts_rel = "analysis/zap_alerts.jsonl"
    findings_rel = "analysis/zap_findings.jsonl"
    latest_tasks = latest_task_states(ctx.workspace, tasks_rel, scan_id)
    prior_exec_rows = read_jsonl_rows(ctx.workspace, executions_rel)
    prior_alert_rows = read_jsonl_rows(ctx.workspace, alerts_rel)
    prior_finding_rows = read_jsonl_rows(ctx.workspace, findings_rel)

    def execute_zap_task(origin: str, representative: dict[str, Any], tool_name: str,
                          strategy_id: str, mode_name: str) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        nonlocal failures, unavailable, timeouts, blocked
        task_id = hashlib.sha256(f"{tool_name}\0{origin}".encode()).hexdigest()
        previous = latest_tasks.get(task_id, {})
        if previous.get("state") == "completed":
            prior_execution = next((row.get("execution") for row in reversed(prior_exec_rows)
                                    if row.get("scan_id") == scan_id and row.get("task_id") == task_id), None)
            prior_alerts = [row["alert"] for row in prior_alert_rows
                            if row.get("scan_id") == scan_id and row.get("task_id") == task_id
                            and isinstance(row.get("alert"), dict)]
            prior_findings = [row["finding"] for row in prior_finding_rows
                              if row.get("scan_id") == scan_id and row.get("task_id") == task_id
                              and isinstance(row.get("finding"), dict)]
            return prior_execution or {
                "candidate_id": representative["candidate_id"], "tool": tool_name,
                "status": "SUCCESS", "task_id": task_id, "resumed": True,
            }, prior_alerts, prior_findings

        attempt = int(previous.get("attempt") or 0) + 1
        report_rel = f"analysis/zap_reports/{hashlib.sha256(origin.encode()).hexdigest()[:24]}-{mode_name}.json"
        try:
            report_path = ctx.workspace.resolve_path(report_rel)
            report_path.parent.mkdir(parents=True, exist_ok=True)
        except (AttributeError, TypeError):
            report_path = None
        append_task_state(
            ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
            task_id=task_id, task_type=f"zap_{mode_name}_origin", target=_redact_url(origin),
            state="running", attempt=attempt,
            source_refs=list(representative.get("evidence_refs") or []),
            metadata={"tool": tool_name, "candidate_id": representative["candidate_id"]},
        )
        result = client.run(
            tool_name, origin,
            {"max_duration_min": max_duration, "report_path": report_rel},
            strategy_id=strategy_id,
        )
        report_exists = bool(report_path and report_path.is_file())
        status_value = _zap_execution_status(result) if mode_name == "baseline" else (
            "SUCCESS" if result.ok and not getattr(result, "output_truncated", False) else
            "TIMEOUT" if result.category == "timeout" else
            "UNAVAILABLE" if result.category == "not_installed" else
            "BLOCKED_BY_POLICY" if result.category == "denied" else
            "PARTIAL_OUTPUT" if getattr(result, "output_truncated", False) or result.category == "partial" else "FAILED"
        )
        if report_exists and result.exit_code in {0, 1, 2} and result.category not in {"timeout", "denied", "not_installed"}:
            status_value = "SUCCESS"
        try:
            report_text = report_path.read_text(encoding="utf-8", errors="replace") if report_path else result.stdout or ""
        except OSError:
            report_text = result.stdout or ""
        origin_alerts = _report_alerts(report_text)
        safe_alerts = [_sanitize_alert(row) for row in origin_alerts]
        origin_findings = [
            _finding(row, representative, result.invocation_id, tool_name=tool_name)
            for row in origin_alerts
        ]
        execution = {
            "task_id": task_id, "candidate_id": representative["candidate_id"],
            "tool": tool_name, "invocation_id": result.invocation_id,
            "status": status_value, "exit_code": result.exit_code,
            "duration_sec": result.duration_sec,
            "output_refs": list(result.output_refs) + ([report_rel] if report_path and report_path.is_file() else []),
            "report_ref": report_rel if report_path and report_path.is_file() else None,
            "finding_count": len(origin_findings),
            "egress_mode": "gateway_proxy" if getattr(client._gateway, "proxy_url", None) else "proxy_required",
            "reason": _safe_text(result.reason or ""),
        }
        ctx.workspace.append_jsonl(executions_rel, {
            "scan_id": scan_id, "stage_id": stage_def.stage_id,
            "task_id": task_id, "execution": execution,
        })
        for alert in safe_alerts:
            ctx.workspace.append_jsonl(alerts_rel, {
                "scan_id": scan_id, "stage_id": stage_def.stage_id,
                "task_id": task_id, "alert": alert,
            })
        for finding in origin_findings:
            ctx.workspace.append_jsonl(findings_rel, {
                "scan_id": scan_id, "stage_id": stage_def.stage_id,
                "task_id": task_id, "finding": finding,
            })
        if status_value == "SUCCESS":
            state = "completed"
        elif status_value in {"UNAVAILABLE", "BLOCKED_BY_POLICY"}:
            state = "excluded"
        elif status_value in {"TIMEOUT", "PARTIAL_OUTPUT"}:
            state = "pending_resume"
        else:
            state = "failed"
        append_task_state(
            ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
            task_id=task_id, task_type=f"zap_{mode_name}_origin", target=_redact_url(origin),
            state=state, attempt=attempt, reason=execution["reason"],
            error_class=result.category,
            source_refs=list(representative.get("evidence_refs") or []),
            artifact_refs=execution["output_refs"],
            metadata={"tool": tool_name, "candidate_id": representative["candidate_id"]},
        )
        latest_tasks[task_id] = {"state": state, "attempt": attempt}
        failures += int(status_value in {"FAILED", "BLOCKED_BY_POLICY"})
        unavailable += int(status_value == "UNAVAILABLE")
        timeouts += int(status_value == "TIMEOUT")
        blocked += int(status_value == "BLOCKED_BY_POLICY")
        return execution, safe_alerts, origin_findings

    for origin, representative in sorted(origins.items()):
        if not baseline_enabled and not (active_enabled and active_authorized):
            baseline_task_id = hashlib.sha256(f"zap-baseline.py\0{origin}".encode()).hexdigest()
            append_task_state(
                ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
                task_id=baseline_task_id, task_type="zap_baseline_origin", target=_redact_url(origin),
                state="excluded", reason="baseline scanning disabled by configuration",
                metadata={"tool": "zap-baseline.py", "candidate_id": representative["candidate_id"]},
            )
            disabled_baseline = {
                "task_id": baseline_task_id, "candidate_id": representative["candidate_id"],
                "tool": "zap-baseline.py", "status": "DISABLED_BY_CONFIG",
                "reason": "baseline scanning disabled by configuration",
            }
            ctx.workspace.append_jsonl(executions_rel, {
                "scan_id": scan_id, "stage_id": stage_def.stage_id,
                "task_id": baseline_task_id, "execution": disabled_baseline,
            })
            latest_tasks[baseline_task_id] = {"state": "excluded", "attempt": 0}
        if run_baseline:
            execution, origin_alerts, origin_findings = execute_zap_task(
                origin, representative, "zap-baseline.py", _STRATEGY_BASELINE, "baseline"
            )
            executions.append(execution)
            alerts.extend(origin_alerts)
            findings.extend(origin_findings)
            representative["status"] = execution.get("status", "UNKNOWN")
        if active_enabled:
            if not active_authorized:
                task_id = hashlib.sha256(f"zap-full-scan.py\0{origin}".encode()).hexdigest()
                append_task_state(
                    ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
                    task_id=task_id, task_type="zap_active_origin", target=_redact_url(origin),
                    state="excluded", reason="active_scan_authorized is not true",
                    metadata={"tool": "zap-full-scan.py", "candidate_id": representative["candidate_id"]},
                )
                blocked += 1
                blocked_execution = {
                    "task_id": task_id, "candidate_id": representative["candidate_id"],
                    "tool": "zap-full-scan.py", "status": "BLOCKED_BY_POLICY",
                    "reason": "active_scan_authorized is not true",
                }
                ctx.workspace.append_jsonl(executions_rel, {
                    "scan_id": scan_id, "stage_id": stage_def.stage_id,
                    "task_id": task_id, "execution": blocked_execution,
                })
                latest_tasks[task_id] = {"state": "excluded", "attempt": 0}
                executions.append(blocked_execution)
            else:
                execution, origin_alerts, origin_findings = execute_zap_task(
                    origin, representative, "zap-full-scan.py", _STRATEGY_ACTIVE, "active"
                )
                executions.append(execution)
                alerts.extend(origin_alerts)
                findings.extend(origin_findings)
        else:
            task_id = hashlib.sha256(f"zap-full-scan.py\0{origin}".encode()).hexdigest()
            if latest_tasks.get(task_id, {}).get("state") != "excluded":
                append_task_state(
                    ctx.workspace, tasks_rel, scan_id=scan_id, stage_id=stage_def.stage_id,
                    task_id=task_id, task_type="zap_active_origin", target=_redact_url(origin),
                    state="excluded", reason="active scanning disabled by configuration",
                    metadata={"tool": "zap-full-scan.py", "candidate_id": representative["candidate_id"]},
                )
                disabled_execution = {
                    "task_id": task_id, "candidate_id": representative["candidate_id"],
                    "tool": "zap-full-scan.py", "status": "DISABLED_BY_CONFIG",
                    "reason": "active scanning disabled by configuration",
                }
                ctx.workspace.append_jsonl(executions_rel, {
                    "scan_id": scan_id, "stage_id": stage_def.stage_id,
                    "task_id": task_id, "execution": disabled_execution,
                })
                latest_tasks[task_id] = {"state": "excluded", "attempt": 0}

    # Reconcile findings and alerts from durable journals, including earlier attempts.
    alerts = [row["alert"] for row in read_jsonl_rows(ctx.workspace, alerts_rel)
              if row.get("scan_id") == scan_id and isinstance(row.get("alert"), dict)]
    findings = [row["finding"] for row in read_jsonl_rows(ctx.workspace, findings_rel)
                if row.get("scan_id") == scan_id and isinstance(row.get("finding"), dict)]
    executions = [row["execution"] for row in read_jsonl_rows(ctx.workspace, executions_rel)
                  if row.get("scan_id") == scan_id and isinstance(row.get("execution"), dict)]

    correlations = []
    sqlmap_findings = []
    sqlmap_art = ctx.upstream_artifacts.get("sqlmap_assessment", {})
    sqlmap_payload = sqlmap_art.get("analysis/sqlmap_findings.json", {}) if isinstance(sqlmap_art, dict) else {}
    if isinstance(sqlmap_payload, dict) and isinstance(sqlmap_payload.get("findings"), list):
        sqlmap_findings = sqlmap_payload["findings"]
    for finding in findings:
        meta = finding.get("metadata", {}) if isinstance(finding, dict) else {}
        url = str(meta.get("url") or "")
        matches = []
        for source in sqlmap_findings:
            source_meta = source.get("metadata", {}) if isinstance(source, dict) else {}
            if isinstance(source_meta, dict) and str(source_meta.get("url") or "") == url:
                matches.append(source.get("finding_id"))
        correlations.append({
            "zap_finding_id": finding.get("finding_id"),
            "correlated_finding_ids": [item for item in matches if item],
            "correlation_method": "exact_normalized_url",
        })

    status = StageStatus.SUCCESS
    if (failures or unavailable or timeouts or blocked or rejected or skipped_by_limit
            or not active_enabled or burp_status.startswith("partial:")):
        status = StageStatus.PARTIAL
    if not executions and not findings:
        status = StageStatus.SKIPPED
    payload = {
        "schema_version": "1.0", "scan_id": scan_id, "stage_id": stage_def.stage_id,
        "status": status.value, "candidates": candidates, "executions": executions,
        "raw_alerts": alerts, "findings": findings, "correlations": correlations,
        "task_ledger": tasks_rel, "execution_journal": executions_rel,
        "alert_journal": alerts_rel, "finding_journal": findings_rel,
        "authentication": {
            "upstream_auth_contexts_available": bool(getattr(ctx, "auth_manager", None)),
            "credential_material_persisted": False,
            "mode": "captured_identity_references_only",
        },
        "burp": {
            "history_summary_ref": "browser/proxy_history_summary.json",
            "bridge_status": burp_status,
            "history_metadata_count": burp_history_count,
            "traffic_evidence_inspected": sum(
                row.get("evidence_status") == "inspected" for row in burp_evidence
            ),
            "traffic_evidence_metadata_only": sum(
                row.get("evidence_status") == "metadata_only" for row in burp_evidence
            ),
            "raw_requests_persisted": False,
            "status": (
                "traffic_evidence_inspected"
                if any(row.get("evidence_status") == "inspected" for row in burp_evidence)
                else "metadata_only_or_unavailable"
            ),
            "traffic_evidence": burp_evidence,
        },
        "summary": {
            "candidates": len(candidates), "origins": len(origins), "executed": len(executions),
            "findings": len(findings), "failures": failures, "unavailable": unavailable,
            "timeouts": timeouts, "blocked_by_policy": blocked,
            "rejected_out_of_scope": rejected, "skipped_by_target_limit": skipped_by_limit,
            "active_scan_disabled_by_config": not active_enabled,
            "correlations": len(correlations),
        },
    }
    _write_outputs(ctx, payload)
    return StageResult(
        stage_def.stage_id, status,
        f"OWASP ZAP assessed {len(origins)} authorized origin(s), produced {len(findings)} normalized finding(s).",
        artifacts=["analysis/zap_assessment.json", "analysis/zap_findings.json",
                   tasks_rel, executions_rel, alerts_rel, findings_rel],
        metrics=payload["summary"],
    )


def _write_outputs(ctx, payload: dict[str, Any]) -> None:
    ctx.workspace.write_json_atomic("analysis/zap_assessment.json", payload)
    ctx.workspace.write_json_atomic("analysis/zap_findings.json", {
        "schema_version": "1.0", "scan_id": payload["scan_id"],
        "stage_id": "zap_assessment", "findings": payload.get("findings", []),
    })


class ZapAssessmentAdapter(StageAdapter):
    stage_id = "zap_assessment"
    count_keys = {"analysis/zap_assessment.json": "candidates"}

    def __init__(self):
        super().__init__(run_zap_assessment)
