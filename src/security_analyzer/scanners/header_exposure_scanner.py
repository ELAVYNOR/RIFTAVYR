from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

from security_analyzer.agent_runtime.contracts import AgentRole
from security_analyzer.core.exceptions import ScopeViolationError
from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.utils.http_client import ScopedHttpClient
from security_analyzer.utils.request_safety import is_destructive_request

RECOMMENDED_HEADERS: tuple[tuple[str, str, str], ...] = (
    ("strict-transport-security", "MEDIUM", "Missing Strict-Transport-Security (HSTS) header"),
    ("content-security-policy", "MEDIUM", "Missing Content-Security-Policy (CSP) header"),
    ("x-content-type-options", "LOW", "Missing X-Content-Type-Options: nosniff header"),
    ("referrer-policy", "INFO", "Missing Referrer-Policy header"),
)

PROMETHEUS_HELP_RE = re.compile(r"(?m)^#\s*HELP\s+([a-zA-Z_:][a-zA-Z0-9_:]*)\b")
PROMETHEUS_TYPE_RE = re.compile(r"(?m)^#\s*TYPE\s+([a-zA-Z_:][a-zA-Z0-9_:]*)\s+(counter|gauge|histogram|summary|untyped)\b")


def _detect_prometheus_metrics(response: requests.Response) -> list[str]:
    """Return matched metric names if the HTTP 200 response exposes Prometheus metrics."""
    if response.status_code != 200:
        return []
    ctype = (response.headers.get("Content-Type") or "").lower()
    if ctype and not any(
        token in ctype
        for token in ("text/plain", "openmetrics", "text/", "application/octet-stream")
    ):
        return []

    body = response.text or ""
    help_matches = PROMETHEUS_HELP_RE.findall(body)
    type_matches = [name for name, _metric_type in PROMETHEUS_TYPE_RE.findall(body)]
    if not help_matches or not type_matches:
        return []

    ordered_unique: list[str] = []
    for name in [*help_matches, *type_matches]:
        if name not in ordered_unique:
            ordered_unique.append(name)
    return ordered_unique


VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


def _origin_key(ep) -> tuple[str, str, int | None]:
    return (ep.scheme, ep.hostname, getattr(ep, "port", None))


def _redirect_request_key(value: str) -> str:
    """Canonicalize the request URL; fragments are not transmitted over HTTP."""
    parts = urlsplit(str(value).strip())
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower().rstrip(".")
    if not scheme or not hostname:
        return urlunsplit((scheme, parts.netloc, parts.path, parts.query, ""))
    try:
        port = parts.port
    except ValueError:
        return urlunsplit((scheme, parts.netloc, parts.path, parts.query, ""))
    if port == {"http": 80, "https": 443}.get(scheme):
        port = None
    host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _select_endpoints(reachable: list, limit: int | None = None) -> list:
    """Order all eligible endpoints without applying a coverage quota.

    ``limit`` is accepted for compatibility with older callers but is deliberately
    ignored. Metrics endpoints remain first, followed by HTML-first origin groups.
    """
    def is_metrics(ep) -> bool:
        return (urlsplit(ep.canonical_url or ep.url).path or "").rstrip("/").endswith("/metrics")

    def priority(ep) -> int:
        ctype = (getattr(ep, "content_type", "") or "").lower()
        return 0 if "html" in ctype else 1

    metrics = [ep for ep in reachable if is_metrics(ep)]
    groups: dict[tuple, list] = {}
    for ep in sorted((e for e in reachable if not is_metrics(e)), key=priority):
        groups.setdefault(_origin_key(ep), []).append(ep)
    queues = list(groups.values())
    selected = list(metrics)
    while any(queues):
        for queue in queues:
            if queue:
                selected.append(queue.pop(0))
    return selected


def _add_grouped_finding(groups: dict, finding: dict[str, Any]) -> None:
    """Aggregate display metadata while the complete raw record is journaled."""
    try:
        host = (urlsplit(str(finding.get("url", ""))).hostname or "").lower()
    except ValueError:
        host = ""
    key = (finding.get("category"), host, finding.get("severity"))
    group = groups.setdefault(
        key, {**finding, "host": host, "affected_urls": [], "affected_count": 0}
    )
    group["affected_count"] += 1
    url = finding.get("url")
    if url and url not in group["affected_urls"]:
        group["affected_urls"].append(url)


_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


def _redacted_location(url: str) -> str:
    """scheme://host/path only - OAuth redirects carry client_id/state/redirect_uri in the query."""
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}{parts.path}"[:300]
    except ValueError:
        return ""


def _fetch_for_review(ctx: ExecutionContext, client: ScopedHttpClient, url: str, stage_id: str,
                      headers: dict[str, str]) -> tuple[requests.Response, dict[str, Any] | None]:
    """GET one target and follow only redirects that stay inside scope.

    A redirect that leaves the authorized scope (for example an SSO/OAuth login hosted on
    amazoncognito.com) is NOT a failed target: the in-scope host answered, and that answer
    (the 3xx response and its headers) is exactly what a header/CORS review must look at.
    The out-of-scope hop is never requested; it is returned as an `external_redirect` record.
    """
    current = url
    visited: set[str] = set()
    last_response: requests.Response | None = None
    while True:
        request_key = _redirect_request_key(current)
        if request_key in visited:
            if last_response is None:
                raise requests.TooManyRedirects("Redirect loop detected before the first request")
            return last_response, None
        visited.add(request_key)
        response = client.get(
            current,
            stage_id=stage_id,
            headers=headers,
            allow_redirects=False,
            # Stage 12 performs a bounded GET-only posture review. In inactive
            # assessment mode, explicitly authorize this passive probe even when
            # a route token (for example "invite") is conservatively classified
            # as state-changing. ScopedHttpClient still enforces scope, DNS/IP
            # pinning, egress, redirects, and active-mode restrictions.
            allow_state_changing=(
                get_assessment_mode(ctx.config) == "inactive"
                and is_destructive_request(current, method="GET")
            ),
        )
        last_response = response
        location = response.headers.get("Location")
        if response.status_code not in _REDIRECT_CODES or not location:
            return response, None
        next_url = urljoin(current, location)
        decision = ctx.scope_engine.evaluate_url(next_url, check_dns=False)
        if not decision.allowed:
            return response, {
                "url": url,
                "status_code": response.status_code,
                "location": _redacted_location(next_url),
                "location_host": (urlsplit(next_url).hostname or "").lower(),
                "reason": "redirect target is outside the authorized scope; not requested",
            }
        current = next_url


def run_security_review(
    ctx: ExecutionContext,
    stage_def: StageDefinition,
) -> StageResult:
    """Audit every eligible endpoint for response headers, CORS, and exposed metrics."""
    inventory = UnifiedEndpointInventory(ctx.workspace)
    timeouts = ctx.config.get("timeouts", {})
    limits = ctx.config.get("limits", {})
    nikto_request_timeout = int(timeouts.get("nikto_sec", 120))
    nikto_execution_timeout = int(timeouts.get("nikto_execution_sec", 3600))
    wpscan_request_timeout = int(timeouts.get("wpscan_sec", 120))
    wpscan_execution_timeout = int(timeouts.get("wpscan_execution_sec", 3600))
    client = ScopedHttpClient(
        ctx.scope_engine,
        coverage=ctx.coverage,
        connect_timeout=float(timeouts.get("http_connect_sec", 10)),
        read_timeout=float(timeouts.get("http_read_sec", 20)),
        max_redirects=int(timeouts.get("max_redirects", 5)),
        check_dns=bool(ctx.config.get("scope", {}).get("check_dns", True)),
        governor=ctx.resource_governor,
        max_response_bytes=None,
        assessment_mode=get_assessment_mode(ctx.config),
    )

    reachable = inventory.get_endpoints(
        reachable_only=True,
        include_excluded=False,
    )
    if not reachable:
        reachable = inventory.get_endpoints(
            include_excluded=False,
        )

    selected = _select_endpoints(reachable)
    oversize = 0
    budget_stopped = False

    finding_groups: dict[tuple[Any, str, Any], dict[str, Any]] = {}
    findings_raw_count = 0
    findings_journal = "analysis/security_header_findings.jsonl"
    task_journal = "analysis/security_review_tasks.jsonl"
    latest_tasks: dict[str, dict[str, Any]] = {}
    task_path = ctx.workspace.resolve_path(task_journal)
    findings_path = ctx.workspace.resolve_path(findings_journal)
    task_path.touch(exist_ok=True)
    findings_path.touch(exist_ok=True)
    if task_path.is_file():
        with task_path.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row.get("scan_id") == ctx.workspace.scan_id and row.get("stage_id") == stage_def.stage_id:
                    task_id = str(row.get("task_id") or "")
                    if task_id:
                        latest_tasks[task_id] = row

    wordpress_evidence = False

    def record_task(endpoint, state: str, *, reason: str = "", error_class: str = "") -> None:
        url = str(endpoint.canonical_url or endpoint.url)
        task_id = hashlib.sha256(
            f"{stage_def.stage_id}\\0{endpoint.endpoint_id}\\0{url}".encode("utf-8", errors="replace")
        ).hexdigest()
        previous = latest_tasks.get(task_id, {})
        attempt_count = int(previous.get("attempt_count", 0) or 0)
        if state == "running":
            attempt_count += 1
        row = {
            "schema_version": 1, "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "task_id": task_id,
            "idempotency_key": task_id, "target": url,
            "endpoint_id": endpoint.endpoint_id, "state": state,
            "attempt_count": attempt_count,
            "error_class": error_class, "reason": reason[:500],
            "recorded_at": datetime.now(UTC).isoformat(),
        }
        ctx.workspace.append_jsonl(task_journal, row)
        latest_tasks[task_id] = row

    if findings_path := ctx.workspace.resolve_path(findings_journal):
        if findings_path.is_file():
            with findings_path.open("r", encoding="utf-8") as stream:
                for line in stream:
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if row.get("scan_id") == ctx.workspace.scan_id and row.get("stage_id") == stage_def.stage_id:
                        finding = row.get("finding")
                        if isinstance(finding, dict):
                            findings_raw_count += 1
                            _add_grouped_finding(finding_groups, finding)
                            evidence = str(finding.get("evidence") or "").lower()
                            wordpress_evidence = wordpress_evidence or "wp-content" in evidence or "wp-includes" in evidence

    def record_finding(finding: dict[str, Any]) -> None:
        nonlocal findings_raw_count, wordpress_evidence
        findings_raw_count += 1
        _add_grouped_finding(finding_groups, finding)
        ctx.workspace.append_jsonl(findings_journal, {
            "schema_version": 1, "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "finding": finding,
        })
        evidence = str(finding.get("evidence") or "").lower()
        wordpress_evidence = wordpress_evidence or "wp-content" in evidence or "wp-includes" in evidence

    tested = 0
    request_failures = 0
    authorization_skipped = 0
    notes: list[str] = []
    unreachable: list[dict[str, str]] = []
    authorization_skips: list[dict[str, str]] = []
    external_redirects: list[dict[str, Any]] = []
    for endpoint_index, endpoint in enumerate(selected):
        task_id = hashlib.sha256(
            f"{stage_def.stage_id}\\0{endpoint.endpoint_id}\\0{endpoint.canonical_url or endpoint.url}".encode(
                "utf-8", errors="replace"
            )
        ).hexdigest()
        prior_state = str(latest_tasks.get(task_id, {}).get("state") or "")
        if prior_state in {"completed", "excluded"}:
            if prior_state == "completed":
                tested += 1
                ctx.coverage.record_target_tested(stage_def.stage_id, endpoint.url, status_code=200)
            else:
                authorization_skipped += 1
            continue
        record_task(endpoint, "running")
        try:
            response = None
            external = None
            for attempt in (1, 2):
                try:
                    response, external = _fetch_for_review(
                        ctx, client, endpoint.canonical_url or endpoint.url, stage_def.stage_id,
                        {"Origin": "https://untrusted-origin.example"},
                    )
                    break
                except (requests.ConnectionError, requests.Timeout):
                    if attempt == 2:
                        raise
                    time.sleep(1.0)  # one retry: a single transient network blip must not hide a target
            if external:
                external_redirects.append(external)
        except PermissionError as exc:
            # In inactive mode, the shared HTTP client can still reject a URL whose
            # path looks state-changing (for example /invite).  This is an explicit
            # request-policy decision, not a filesystem failure.  Do not bypass the
            # policy here: record the endpoint as skipped and continue reviewing the
            # remaining passive endpoints.
            authorization_skipped += 1
            reason = str(exc)[:240]
            authorization_skips.append({
                "url": endpoint.url,
                "reason": reason,
            })
            record_task(endpoint, "excluded", reason=reason, error_class="request_policy")
            notes.append(
                f"Skipped {endpoint.url}: HTTP request authorization policy: {reason}"
            )
            ctx.coverage.record_skipped_check(
                stage_def.stage_id,
                "http_request_authorization",
                f"{endpoint.url}: {reason}",
            )
            continue
        except ResourceLimitExceeded as exc:
            # Same exception type for one oversized body and for the scan-wide budget.
            if "Response body" in str(exc):
                oversize += 1
                ctx.coverage.record_request_failure(stage_def.stage_id, endpoint.url, "ResponseTooLarge")
                record_task(endpoint, "failed", reason=str(exc), error_class="response_too_large")
                continue
            budget_stopped = True
            notes.append(f"Header review paused by resource admission; remaining endpoints are resumable: {exc}")
            ctx.coverage.record_skipped_check(
                stage_def.stage_id,
                "http_resource_budget",
                str(exc),
            )
            for pending_endpoint in selected[endpoint_index:]:
                record_task(
                    pending_endpoint, "pending_resume",
                    reason="Resource admission prevented this endpoint from completing",
                    error_class="resource_admission",
                )
            break
        except ScopeViolationError as exc:
            authorization_skipped += 1
            reason = str(exc)[:240]
            authorization_skips.append({"url": endpoint.url, "reason": reason})
            ctx.coverage.record_skipped_check(stage_def.stage_id, "header_exposure_target", reason)
            record_task(endpoint, "excluded", reason=reason, error_class="scope")
            continue
        except requests.RequestException as exc:
            request_failures += 1
            unreachable.append({"url": endpoint.url, "error": type(exc).__name__})
            ctx.coverage.record_request_failure(
                stage_def.stage_id,
                endpoint.url,
                type(exc).__name__,
            )
            record_task(endpoint, "failed", reason=str(exc), error_class=type(exc).__name__)
            continue

        tested += 1
        ctx.coverage.record_target_tested(
            stage_def.stage_id,
            endpoint.url,
            status_code=response.status_code,
        )
        record_task(endpoint, "completed")
        lower_headers = {
            key.lower(): value
            for key, value in response.headers.items()
        }

        is_html = "html" in (response.headers.get("Content-Type") or "").lower()
        html_only = {"content-security-policy", "referrer-policy"}

        for header_name, severity, title in RECOMMENDED_HEADERS:
            if (
                header_name == "strict-transport-security"
                and endpoint.scheme != "https"
            ):
                continue
            if header_name in html_only and not is_html:
                continue  # CSP/Referrer-Policy matter for documents, not JSON/images/assets
            if header_name not in lower_headers:
                record_finding({
                    "category": f"missing_{header_name.replace('-', '_')}",
                    "severity": severity,
                    "url": endpoint.url,
                    "endpoint_id": endpoint.endpoint_id,
                    "title": title,
                    "evidence": (
                        f"HTTP {response.status_code} response lacked "
                        f"{header_name}"
                    ),
                })

        # Clickjacking protection can be supplied by either header.
        csp = lower_headers.get(
            "content-security-policy",
            "",
        ).lower()
        if (
            is_html
            and "x-frame-options" not in lower_headers
            and "frame-ancestors" not in csp
        ):
            record_finding({
                "category": "missing_clickjacking_protection",
                "severity": "LOW",
                "url": endpoint.url,
                "endpoint_id": endpoint.endpoint_id,
                "title": (
                    "Missing clickjacking protection "
                    "(X-Frame-Options or CSP frame-ancestors)"
                ),
                "evidence": (
                    f"HTTP {response.status_code} response defined neither "
                    "X-Frame-Options nor frame-ancestors"
                ),
            })

        # Reflection of a supplied, unrelated origin is stronger evidence
        # than wildcard ACAO. Browsers reject wildcard ACAO with credentials,
        # so that combination is not reported as a working credentialed CORS
        # bypass by this passive check.
        allow_origin = lower_headers.get(
            "access-control-allow-origin",
            "",
        ).strip()
        allow_credentials = lower_headers.get(
            "access-control-allow-credentials",
            "",
        ).strip().lower()

        if allow_origin == "https://untrusted-origin.example":
            record_finding({
                "category": "cors_origin_reflection",
                "severity": (
                    "HIGH" if allow_credentials == "true" else "MEDIUM"
                ),
                "url": endpoint.url,
                "endpoint_id": endpoint.endpoint_id,
                "title": "CORS reflects an unrelated Origin header",
                "evidence": (
                    f"Access-Control-Allow-Origin: {allow_origin}; "
                    "Access-Control-Allow-Credentials: "
                    f"{allow_credentials or 'unset'}"
                ),
            })

        for header_name in (
            "server",
            "x-powered-by",
            "x-aspnet-version",
        ):
            value = (response.headers.get(header_name) or "").strip()
            if value and VERSION_RE.search(value):
                record_finding({
                    "category": "technology_version_disclosure",
                    "severity": "INFO",
                    "url": endpoint.url,
                    "endpoint_id": endpoint.endpoint_id,
                    "title": (
                        f"Server/framework version disclosed via {header_name}"
                    ),
                    "evidence": f"{header_name}: {value[:120]}",
                })

        exposed_metrics = _detect_prometheus_metrics(response)
        if exposed_metrics:
            record_finding({
                "category": "exposed_prometheus_metrics",
                "severity": "MEDIUM",
                "url": endpoint.url,
                "endpoint_id": endpoint.endpoint_id,
                "title": "Unauthenticated Prometheus metrics endpoint exposed",
                "evidence": (
                    f"HTTP 200 response exposed Prometheus exposition metrics "
                    f"({', '.join(exposed_metrics)})"
                ),
            })

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "endpoints_reviewed": tested,
        "oversize_skipped": oversize,
        "unreachable_targets": unreachable,
        "authorization_skipped": authorization_skips,
        "external_redirects": external_redirects,
        "findings": list(finding_groups.values()),
        "findings_raw_count": findings_raw_count,
        "findings_journal": findings_journal,
        "task_ledger": task_journal,
        "notes": notes,
    }
    from security_analyzer.core.stage_quality import attach_quality, build_security_review_quality  # stage-quality hook
    attach_quality(payload, build_security_review_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic(
        "analysis/security_headers.json",
        payload,
    )

    cms_tool_outcomes: dict[str, Any] = {}
    if not selected:
        cms_tool_outcomes["nikto"] = {
            "status": "SKIPPED",
            "reason_code": "NO_REACHABLE_HTTP_ENDPOINT",
            "reason": "No reachable in-scope HTTP endpoint was available for Nikto.",
            "why": "no reachable HTTP endpoint",
        }
        cms_tool_outcomes["wpscan"] = {
            "status": "SKIPPED",
            "reason_code": "NO_WORDPRESS_EVIDENCE",
            "reason": "No reachable in-scope HTTP endpoint was available for WordPress detection.",
            "why": "no WordPress evidence",
        }
    else:
        try:
            from security_analyzer.runtime.stage_tool_client import StageToolClient

            cms_client = StageToolClient.from_context(
                ctx, stage_def.stage_id, role=AgentRole.API_SECURITY,
            )
            selected_hosts = {str(endpoint.hostname).lower() for endpoint in selected}
            origins = {}
            for endpoint in selected:
                parsed = urlsplit(endpoint.canonical_url or endpoint.url)
                origin = f"{parsed.scheme}://{parsed.netloc}/"
                origins.setdefault(origin, endpoint.hostname.lower())

            for origin_url, host in origins.items():
                nikto_result = cms_client.run(
                    "nikto", origin_url, {
                        "timeout_sec": nikto_request_timeout,
                        "execution_timeout_sec": nikto_execution_timeout,
                        "tuning": "x6",
                    },
                    strategy_id="security_review/nikto/server_exposure/initial",
                    require_human_approval=get_assessment_mode(ctx.config) == "active",
                )
                nikto_pending = "approval_required:" in nikto_result.reason
                cms_tool_outcomes[f"nikto:{host}"] = {
                    "status": (
                        "SUCCESS" if nikto_result.ok
                        else "WAITING_APPROVAL" if nikto_pending
                        else "SKIPPED" if nikto_result.category == "not_installed"
                        else "FAILED"
                    ),
                    "target": origin_url,
                    "invocation_id": nikto_result.invocation_id,
                    "output_refs": list(nikto_result.output_refs),
                    "reason": str(nikto_result.reason)[:300],
                    "why": ("ran and finished" if nikto_result.ok
                            else "needs approval" if nikto_pending
                            else "binary missing" if nikto_result.category == "not_installed"
                            else "failed: see reason"),
                }

            wordpress_hosts = {
                asset.hostname.lower()
                for asset in inventory.all_assets()
                if asset.hostname.lower() in selected_hosts
                and any("wordpress" in str(technology).lower()
                        for technology in (asset.technologies or []))
            }
            if wordpress_evidence:
                wordpress_hosts.update(selected_hosts)
            for origin_url, host in origins.items():
                if host not in wordpress_hosts:
                    continue
                wpscan_result = cms_client.run(
                    "wpscan", origin_url, {
                        "timeout_sec": wpscan_request_timeout,
                        "execution_timeout_sec": wpscan_execution_timeout,
                    },
                    strategy_id="security_review/wpscan/wordpress_assessment/initial",
                    require_human_approval=get_assessment_mode(ctx.config) == "active",
                )
                wpscan_pending = "approval_required:" in wpscan_result.reason
                cms_tool_outcomes[f"wpscan:{host}"] = {
                    "status": (
                        "SUCCESS" if wpscan_result.ok
                        else "WAITING_APPROVAL" if wpscan_pending
                        else "SKIPPED" if wpscan_result.category == "not_installed"
                        else "FAILED"
                    ),
                    "target": origin_url,
                    "invocation_id": wpscan_result.invocation_id,
                    "output_refs": list(wpscan_result.output_refs),
                    "reason": str(wpscan_result.reason)[:300],
                    "why": ("ran and finished" if wpscan_result.ok
                            else "needs approval" if wpscan_pending
                            else "binary missing" if wpscan_result.category == "not_installed"
                            else "failed: see reason"),
                }
            if not wordpress_hosts:
                cms_tool_outcomes["wpscan"] = {
                    "status": "SKIPPED", "reason_code": "NOT_WORDPRESS",
                    "reason": "No WordPress technology or path evidence was found.",
                    "why": "not identified as WordPress",
                }
        except Exception as exc:  # noqa: BLE001 - CMS/server scan is additive, never blocks header review
            cms_tool_outcomes["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"

    approval_pending = any(
        isinstance(value, dict) and value.get("status") == "WAITING_APPROVAL"
        for value in cms_tool_outcomes.values()
    )
    # CMS/server tools are additive enrichment. Their failures are retained in
    # cms_server_scan.json and surfaced as a watcher NOTE; they do not invalidate
    # a completed core header/CORS review.
    cms_optional_failures = int("error" in cms_tool_outcomes) + sum(
        1 for value in cms_tool_outcomes.values()
        if isinstance(value, dict) and value.get("status") == "FAILED"
    )
    cms_failed = cms_optional_failures > 0
    cms_completed = any(
        isinstance(value, dict) and value.get("status") == "SUCCESS"
        for value in cms_tool_outcomes.values()
    )
    cms_status = (
        "WAITING_APPROVAL" if approval_pending
        else "PARTIAL" if cms_failed and cms_completed
        else "FAILED" if cms_failed
        else "SUCCESS" if cms_completed
        else "SKIPPED"
    )
    ctx.workspace.write_json_atomic("analysis/cms_server_scan.json", {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "status": cms_status,
        "tools": cms_tool_outcomes,
    })

    # Every eligible endpoint is attempted. Unreachable, oversized, and policy-blocked
    # requests retain explicit dispositions and never count as completed reviews.
    attempted = tested + request_failures
    fail_ratio = (request_failures / attempted) if attempted else 0.0
    max_fail_ratio = float(limits.get("header_review_max_failure_ratio", 0.5))
    testable_total = max(0, len(selected) - len(unreachable) - oversize - authorization_skipped)
    unfinished = max(0, testable_total - tested)  # only non-zero when resource admission paused the queue
    status = (
        StageStatus.PARTIAL
        if not selected or tested == 0 or budget_stopped or authorization_skipped or fail_ratio > max_fail_ratio
        else StageStatus.SUCCESS
    )
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"Reviewed {tested}/{len(selected)} selected endpoint(s); "
            f"{len(unreachable)} unreachable (listed in security_headers.json); "
            f"{len(external_redirects)} out-of-scope redirect(s) were not followed; "
            f"recorded {findings_raw_count} header/CORS/metrics observation(s)"
            + (f"; {authorization_skipped} request(s) excluded by HTTP authorization" if authorization_skipped else "")
            + ("; scanner execution is waiting for explicit human approval" if approval_pending else "")
            + (f"; {'; '.join(notes)}" if notes else "")
        ),
        artifacts=["analysis/security_headers.json", "analysis/security_header_findings.jsonl",
                   task_journal, "analysis/cms_server_scan.json"],
        metrics={
            "targets_total": testable_total,
            "targets_tested": tested,
            "targets_skipped": unfinished + authorization_skipped,
            "targets_authorization_skipped": authorization_skipped,
            "targets_unreachable": len(unreachable),
            "external_redirects": len(external_redirects),
            "cms_optional_failures": cms_optional_failures,
            "endpoint_candidates_total": len(reachable),
            "endpoint_candidates_reviewed": len(selected),
            "endpoint_review_limit_applied": False,
            "findings_raw_count": findings_raw_count,
        },
    )
