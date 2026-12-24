# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Additional read-only proxy analysis and mutation-preview agent tools."""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from security_analyzer.agent_engine.core.scope_guard import current_scope_engine
from security_analyzer.agent_engine.tools.proxy.tools import _backend, repeat_request
from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.integrations.proxy.http_models import HTTPRequest, HTTPResponse
from security_analyzer.integrations.proxy.request_mutator import RequestMutator
from security_analyzer.integrations.proxy.response_analyzer import ResponseAnalyzer


def _raw_message(value: Any) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except Exception:
        return None


def _parse_response(item: dict) -> HTTPResponse | None:
    raw = _raw_message(item.get("response_raw_b64"))
    if not raw:
        return None
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return None
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    parts = lines[0].split(" ", 2) if lines else []
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()
    return HTTPResponse(int(parts[1]), headers, body[:1024 * 1024], truncated=len(body) > 1024 * 1024)


@function_tool(strict_mode=False)
async def analyze_burp_exchange(
    ctx: RunContextWrapper,
    request_id: str,
    baseline_request_id: str | None = None,
) -> str:
    """Analyze one approved, in-scope Burp exchange for redirects, WAF and rate-limit behavior."""
    try:
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise ValueError("Invalid request_id")
        backend = await _backend(ctx)
        scope = current_scope_engine()
        item = await backend.get_request(request_id)
        url = str(item.get("url") or "")
        scope.enforce_url(url, check_dns=True)
        response = _parse_response(item)
        if response is None:
            raise ValueError("Raw response is unavailable for this proxy entry")
        method = "GET"
        raw_req = _raw_message(item.get("request_raw_b64"))
        if raw_req:
            first = raw_req.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
            method = first.split(" ", 1)[0].upper()
        request = HTTPRequest(method=method, url=url, source="burp", request_id=request_id)
        analysis = ResponseAnalyzer().analyze(
            request, response, scope_check=lambda target: scope.enforce_url(target, check_dns=True)
        ).to_dict()
        from security_analyzer.integrations.proxy.intelligence import inspect_exchange
        from security_analyzer.integrations.proxy.parameter_analysis import ParameterAnalyzer
        inspected = await inspect_exchange(backend, request_id, scope, max_body_chars=256)
        parameter_analysis = ParameterAnalyzer().analyze(
            inspected.get("request", {}).get("parameters", {})
        )
        comparison = None
        if baseline_request_id:
            if not isinstance(baseline_request_id, str) or len(baseline_request_id) > 128:
                raise ValueError("Invalid baseline_request_id")
            baseline_item = await backend.get_request(baseline_request_id)
            baseline_url = str(baseline_item.get("url") or "")
            scope.enforce_url(baseline_url, check_dns=True)
            baseline_response = _parse_response(baseline_item)
            if baseline_response is None:
                raise ValueError("Baseline raw response is unavailable")
            comparison = ResponseAnalyzer().compare(baseline_response, response)
        return json.dumps({
            "request_id": request_id, "url": request.to_dict()["url"],
            "analysis": analysis, "parameter_analysis": parameter_analysis,
            "comparison": comparison,
            "finding_status": "observation_only",
        }, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@function_tool(strict_mode=False)
async def preview_proxy_mutation(
    ctx: RunContextWrapper,
    request: dict[str, Any],
    changes: dict[str, Any],
) -> str:
    """Preview a bounded request mutation; this tool never sends the mutated request."""
    try:
        if not isinstance(request, dict) or not isinstance(changes, dict):
            raise ValueError("request and changes must be objects")
        runtime_context = ctx.context if isinstance(ctx.context, dict) else {}
        if isinstance(runtime_context.get("assessment_mode"), str):
            mode = get_assessment_mode({"assessment": {"mode": runtime_context["assessment_mode"]}})
        else:
            settings = runtime_context.get("config") or runtime_context.get("settings") or {}
            mode = get_assessment_mode(settings)
            workspace = runtime_context.get("workspace")
            root = getattr(workspace, "project_root", None)
            settings_path = Path(root) / "config" / "settings.yaml" if root else None
            if settings_path is not None and settings_path.is_file():
                from security_analyzer.core.config_validation import load_assessment_mode
                mode = load_assessment_mode(settings_path if settings_path.is_file() else None)
        parsed = RequestMutator(assessment_mode=mode).preview(
            HTTPRequest(
                method=request.get("method", "GET"),
                url=request.get("url", ""),
                headers={str(k): str(v) for k, v in (request.get("headers") or {}).items()},
                body=(request.get("body", "").encode() if isinstance(request.get("body", ""), str)
                      else request.get("body", b"")),
                source="agent_mutation_preview",
            ),
            changes,
        )
        current_scope_engine().enforce_url(parsed.url, check_dns=True)
        return json.dumps({
            "status": "preview_only", "request": parsed.to_dict(),
            "network_request_sent": False,
        }, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}",
                           "network_request_sent": False})


@function_tool(strict_mode=False)
async def correlate_proxy_traffic(
    ctx: RunContextWrapper,
    browser_exchanges: list[dict[str, Any]] | None = None,
    proxy_exchanges: list[dict[str, Any]] | None = None,
    api_endpoints: list[dict[str, Any]] | None = None,
    source_references: list[dict[str, Any]] | None = None,
) -> str:
    """Correlate bounded browser, proxy, API and source references; links are hypotheses only."""
    try:
        inputs = [browser_exchanges or [], proxy_exchanges or [],
                  api_endpoints or [], source_references or []]
        if any(not isinstance(rows, list) or len(rows) > 1000 for rows in inputs):
            raise ValueError("Each correlation source must contain at most 1000 records")
        from security_analyzer.integrations.proxy.traffic_correlator import TrafficCorrelator
        scope = current_scope_engine()
        filtered = []
        for rows in inputs:
            accepted = []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                url = str(row.get("url") or row.get("canonical_url") or row.get("endpoint") or "")
                if url.startswith(("http://", "https://")):
                    try:
                        scope.enforce_url(url, check_dns=True)
                    except Exception:
                        continue
                accepted.append(row)
            filtered.append(accepted)
        result = TrafficCorrelator().correlate(
            browser_exchanges=filtered[0], proxy_exchanges=filtered[1],
            api_endpoints=filtered[2], source_references=filtered[3],
        )
        result["status"] = "correlation_hypotheses_only"
        result["verified_findings_created"] = 0
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@function_tool(strict_mode=False)
async def plan_openapi_requests(
    ctx: RunContextWrapper,
    schema: dict[str, Any],
    base_url: str,
) -> str:
    """Generate bounded, scope-checked OpenAPI request templates; no requests are sent."""
    try:
        if not isinstance(schema, dict) or len(json.dumps(schema)) > 2_000_000:
            raise ValueError("OpenAPI schema must be an object no larger than 2 MiB")
        scope = current_scope_engine()
        scope.enforce_url(base_url, check_dns=True)
        from security_analyzer.integrations.proxy.api_schema import OpenAPIRequestPlanner
        templates = OpenAPIRequestPlanner().build_templates(schema, base_url)
        for template in templates:
            scope.enforce_url(template["request"]["url"], check_dns=True)
        return json.dumps({
            "status": "templates_only", "count": len(templates),
            "requests_sent": 0, "templates": templates,
        }, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}", "requests_sent": 0})


@function_tool(strict_mode=False)
async def analyze_http_methods(
    ctx: RunContextWrapper,
    status_code: int,
    headers: dict[str, str],
) -> str:
    """Interpret Allow/CORS method headers from an existing response; sends no probes."""
    try:
        from security_analyzer.integrations.proxy.method_discovery import analyze_allowed_methods
        return json.dumps(analyze_allowed_methods(status_code, headers), ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}", "probe_sent": False})


@function_tool(strict_mode=False)
async def proxy_health(ctx: RunContextWrapper) -> str:
    """Report configured Burp/native proxy connection health without sending target traffic."""
    try:
        context = ctx.context if isinstance(ctx.context, dict) else {}
        handle = context.get("proxy_backend")
        if handle is None:
            return json.dumps({"state": "UNAVAILABLE", "reason": "proxy backend not configured"})
        health_method = getattr(handle, "health", None)
        if callable(health_method):
            health = health_method()
        else:
            status_method = getattr(handle, "status", None)
            health = status_method() if callable(status_method) else {"state": "UNKNOWN"}
        if not isinstance(health, dict):
            health = {"state": "UNKNOWN"}
        safe = {
            "state": str(health.get("state") or "UNKNOWN")[:32],
            "provider": str(health.get("provider") or "unknown")[:32],
            "attempts": health.get("attempts") if type(health.get("attempts")) is int else 0,
            "error": str(health.get("error") or "")[:128] or None,
        }
        return json.dumps(safe, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"state": "ERROR", "error": type(exc).__name__})


@function_tool(strict_mode=False)
async def execute_proxy_sequence(
    ctx: RunContextWrapper,
    request_ids: list[str],
    modifications: list[dict[str, Any]] | None = None,
    identity_id: str | None = None,
    stop_on_error: bool = True,
) -> str:
    """Replay a bounded multi-step workflow using existing governed request replay.

    Each step calls repeat_request independently, so scope, egress, duplicate
    suppression, rate limiting, configured identity refresh and approval gates
    are re-evaluated for every request. Only Burp entries with raw request data
    can be replayed; native metadata-only history is not reconstructed.
    """
    try:
        if not isinstance(request_ids, list) or not 1 <= len(request_ids) <= 10:
            raise ValueError("request_ids must contain 1..10 captured requests")
        if any(not isinstance(item, str) or not item or len(item) > 128 for item in request_ids):
            raise ValueError("invalid request_id in sequence")
        if len(set(request_ids)) != len(request_ids):
            raise ValueError("duplicate request IDs are not allowed in one sequence")
        mods = modifications or [{} for _ in request_ids]
        if not isinstance(mods, list) or len(mods) != len(request_ids):
            raise ValueError("modifications must be omitted or contain one object per request")
        if any(not isinstance(item, dict) for item in mods):
            raise ValueError("each modification entry must be an object")
        results = []
        for index, (request_id, change) in enumerate(zip(request_ids, mods, strict=False)):
            raw_result = await repeat_request.on_invoke_tool(
                ctx,
                json.dumps({"request_id": request_id, "modifications": change,
                            "identity_id": identity_id}),
            )
            try:
                parsed = json.loads(raw_result)
            except (TypeError, ValueError):
                parsed = {"error": "replay returned a non-JSON result"}
            status = parsed.get("status") if isinstance(parsed, dict) else None
            error = parsed.get("error") if isinstance(parsed, dict) else "invalid replay result"
            step = {
                "index": index, "request_id": request_id,
                "status": status, "error": str(error)[:256] if error else None,
                "evidence": parsed.get("evidence") if isinstance(parsed, dict) else None,
                "analysis": parsed.get("analysis") if isinstance(parsed, dict) else None,
            }
            results.append(step)
            if stop_on_error and (error or type(status) is not int or status >= 400):
                break
        return json.dumps({
            "status": "completed" if len(results) == len(request_ids) else "stopped",
            "steps_requested": len(request_ids), "steps_executed": len(results),
            "results": results,
            "approval_checked_per_step": True,
            "scope_rechecked_per_step": True,
            "verified_finding_created": False,
        }, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}",
                           "network_requests_sent": 0})
