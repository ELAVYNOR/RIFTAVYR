from __future__ import annotations

from security_analyzer.runtime.binary_resolver import scanner_binary

import ipaddress
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

from security_analyzer.core.egress import is_trusted_scope_proxy
from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.exceptions import ScopeViolationError
from security_analyzer.core.finding_classifier import classify_all
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.utils.http_client import ScopedHttpClient
from security_analyzer.runtime.result_merge import make_item

CATCHALL_PROBE_WORDS: tuple[str, ...] = (
    "zzz-notreal-probe-1-xyzabc",
    "zzz-notreal-probe-2-xyzabc",
    "zzz-notreal-probe-3-xyzabc",
)


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.strip().lower() == "localhost"


def _is_local_scope_proxy(proxy_url: str) -> bool:
    """Compatibility wrapper for the shared trusted-proxy policy."""
    return is_trusted_scope_proxy(proxy_url)


def _redirect_visit_key(value: str) -> str:
    """Canonical request identity; URL fragments are never sent to the server."""
    parts = urlsplit(str(value).strip())
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower().rstrip(".")
    if not scheme or not hostname:
        return urlunsplit((scheme, parts.netloc, parts.path, parts.query, ""))
    port = parts.port
    if port == (443 if scheme == "https" else 80):
        port = None
    host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _detect_catchall_origins_ffuf(
    origins: list[str],
    *,
    proxy_url: str,
    scope_engine,
    check_dns: bool,
    timeout_sec: int,
    governor,
    per_origin_timeout_sec: int = 120,
) -> tuple[list[str], str]:
    binary = scanner_binary("ffuf")
    if not binary:
        return [], "ffuf is not installed"
    if not origins:
        return [], "No origins available for ffuf catch-all calibration"

    catchall: list[str] = []
    err = ""
    # Respect the scan-wide operator-configured request budget.
    rate = max(1, int(getattr(governor, "requests_per_host_per_sec", 5)))

    with tempfile.TemporaryDirectory(prefix="security-analyzer-ffuf-catchall-") as tmp_dir:
        wl_path = Path(tmp_dir) / "probe_words.txt"
        wl_path.write_text("\n".join(CATCHALL_PROBE_WORDS) + "\n", encoding="utf-8")

        for idx, origin in enumerate(origins):
            decision = scope_engine.evaluate_url(origin.rstrip("/") + "/", check_dns=check_dns)
            if not decision.allowed:
                continue
            out_json = Path(tmp_dir) / f"ffuf_{idx}.json"
            cmd = [
                binary,
                "-u", origin.rstrip("/") + "/FUZZ",
                "-w", str(wl_path),
                "-x", proxy_url,
                "-mc", "200-299",
                "-t", "3",
                "-rate", str(rate),
                "-of", "json",
                "-o", str(out_json),
                "-s",
                "-noninteractive",
            ]
            try:
                proc = governor.run_process(
                    cmd, timeout_sec=min(timeout_sec, max(1, int(per_origin_timeout_sec)))
                )
            except (ResourceLimitExceeded, OSError) as exc:
                err = f"ffuf catch-all calibration stopped ({type(exc).__name__})"
                break
            if proc.timed_out or not out_json.is_file():
                continue
            try:
                parsed = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
                hits = parsed.get("results") or []
                if len(hits) >= 2:
                    catchall.append(origin)
            except json.JSONDecodeError:
                continue

    return sorted(catchall), err


def _safe_url(raw_url: str, normalizer: EndpointNormalizer, stage_id: str) -> str:
    endpoint = normalizer.normalize(raw_url, stage_id=stage_id)
    if endpoint is not None:
        return endpoint.url
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme and parsed.hostname:
            host = parsed.hostname.lower()
            authority = f"[{host}]" if ":" in host else host
            if parsed.port:
                authority += f":{parsed.port}"
            return f"{parsed.scheme.lower()}://{authority}{parsed.path or '/'}"
    except ValueError:
        pass
    return "[INVALID_OR_OUT_OF_SCOPE_URL]"


def _load_redirect_checkpoints(
    ctx: ExecutionContext, scope_fingerprint: str,
) -> dict[str, dict[str, Any]]:
    """Load the latest durable disposition for each redirect-chain task."""
    path = ctx.workspace.resolve_path("discovery/redirect_chains.jsonl")
    if not path.is_file():
        return {}
    latest: dict[str, dict[str, Any]] = {}
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (
                isinstance(row, dict)
                and row.get("scan_id") == ctx.workspace.scan_id
                and row.get("stage_id") == "redirect_analysis"
                and row.get("scope_fingerprint") == scope_fingerprint
                and isinstance(row.get("task_id"), str)
            ):
                latest[row["task_id"]] = row
    return latest


def run_redirect_analysis(ctx: ExecutionContext, stage_def: StageDefinition) -> StageResult:
    """Trace complete redirect chains, enforce scope at every hop, and checkpoint each chain."""
    probes_art = ctx.upstream_artifacts["http_probing"]["discovery/http_probes.json"]
    probes = probes_art.get("probes", [])

    inventory = UnifiedEndpointInventory(ctx.workspace)
    check_dns = bool(ctx.config.get("scope", {}).get("check_dns", False))
    normalizer = EndpointNormalizer(
        ctx.scope_engine,
        ctx.coverage,
        check_dns=check_dns,
    )
    timeouts = ctx.config.get("timeouts", {})

    client = ScopedHttpClient(
        ctx.scope_engine,
        coverage=ctx.coverage,
        connect_timeout=float(timeouts.get("http_connect_sec", 10)),
        read_timeout=float(timeouts.get("http_read_sec", 20)),
        max_redirects=0,  # Step manually so every hop is recorded and scope-checked
        check_dns=check_dns,
        governor=ctx.resource_governor,
        assessment_mode=get_assessment_mode(ctx.config),
    )

    redirect_probes = [
        p for p in probes if p.get("reachable") and int(p.get("status_code", 0)) in {301, 302, 303, 307, 308}
    ]

    chains: list[dict[str, Any]] = []
    tested = 0
    blocked_hops = 0
    request_failures = 0
    oversize = 0
    unprocessed = 0
    completed_chains = 0
    excluded_chains = 0
    failed_chains = 0
    pending_chains = 0
    budget_exhausted = False
    hop_cache: dict[str, tuple[int, str, str]] = {}  # chains share hops (http->https->/login)
    checkpoint_path = "discovery/redirect_chains.jsonl"
    scope_policy = getattr(ctx.scope_engine, "policy", None)
    fingerprint_fn = getattr(scope_policy, "fingerprint", None)
    scope_fingerprint = str(fingerprint_fn()) if callable(fingerprint_fn) else ""
    checkpoints = _load_redirect_checkpoints(ctx, scope_fingerprint)
    for item in redirect_probes:
        start_url = str(item["url"])
        task_id = hashlib.sha256(
            f"{scope_fingerprint}\0{start_url}".encode("utf-8", errors="replace")
        ).hexdigest()
        previous = checkpoints.get(task_id, {})
        if previous.get("state") in {"completed", "excluded"} and isinstance(previous.get("chain"), dict):
            chains.append(previous["chain"])
            tested += int(previous.get("tested_requests", 0) or 0)
            blocked_hops += int(previous.get("blocked_hops", 0) or 0)
            request_failures += int(previous.get("request_failures", 0) or 0)
            oversize += int(previous.get("oversize", 0) or 0)
            if previous["state"] == "completed":
                completed_chains += 1
            else:
                excluded_chains += 1
            continue
        if budget_exhausted:
            unprocessed += 1
            pending_chains += 1
            ctx.workspace.append_jsonl(checkpoint_path, {
                "schema_version": 1, "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id, "task_id": task_id,
                "scope_fingerprint": scope_fingerprint,
                "start_url": start_url, "state": "pending_resume",
                "attempt": int(previous.get("attempt", 0) or 0),
                "reason": "HTTP resource admission was exhausted before this chain started",
            })
            continue
        resume_row = previous if previous.get("state") in {"running", "pending_resume", "failed"} else {}
        current_url = str(resume_row.get("current_url") or start_url)
        hops: list[dict[str, Any]] = list(resume_row.get("hops") or [])
        terminated_reason = "completed"
        visited: set[str] = {
            _redirect_visit_key(value)
            for value in (resume_row.get("visited") or [])
            if isinstance(value, str) and value.strip()
        }
        chain_tested = int(resume_row.get("tested_requests", 0) or 0)
        chain_blocked = int(resume_row.get("blocked_hops", 0) or 0)
        chain_failures = int(resume_row.get("request_failures", 0) or 0)
        chain_oversize = int(resume_row.get("oversize", 0) or 0)
        tested += chain_tested
        blocked_hops += chain_blocked
        request_failures += chain_failures
        oversize += chain_oversize

        ctx.workspace.append_jsonl(checkpoint_path, {
            "schema_version": 1, "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "task_id": task_id,
            "scope_fingerprint": scope_fingerprint,
            "start_url": start_url, "state": "running",
            "attempt": int(previous.get("attempt", 0) or 0) + 1,
            "current_url": current_url,
            "visited": sorted(visited),
            "hops": hops,
            "tested_requests": chain_tested,
            "blocked_hops": chain_blocked,
            "request_failures": chain_failures,
            "oversize": chain_oversize,
        })

        hop_idx = len(hops)
        while True:
            visit_key = _redirect_visit_key(current_url)
            if visit_key in visited:
                terminated_reason = "redirect_loop"
                break
            visited.add(visit_key)

            decision = ctx.scope_engine.evaluate_url(current_url, check_dns=check_dns)
            if not decision.allowed:
                terminated_reason = f"blocked_out_of_scope: {decision.reason}"
                blocked_hops += 1
                chain_blocked += 1
                ctx.coverage.record_skipped_check(stage_def.stage_id, "redirect_target", decision.reason)
                hops.append({
                    "hop": hop_idx,
                    "url": _safe_url(current_url, normalizer, stage_def.stage_id),
                    "in_scope": False,
                    "blocked": True,
                })
                break

            cache_key = decision.normalized_url
            cached = hop_cache.get(cache_key)
            if cached is None:
                try:
                    resp = client.get(
                        decision.normalized_url,
                        stage_id=stage_def.stage_id,
                        allow_redirects=False,
                    )
                except ResourceLimitExceeded as exc:
                    # Same exception type for one oversized body and for the scan-wide budget.
                    if "Response body" in str(exc):
                        oversize += 1
                        chain_oversize += 1
                        terminated_reason = "response_too_large"
                    else:
                        budget_exhausted = True
                        terminated_reason = "resource_budget_exhausted"
                        ctx.coverage.record_skipped_check(stage_def.stage_id, "http_resource_budget", str(exc))
                    break
                except (ScopeViolationError, requests.RequestException) as exc:
                    request_failures += 1
                    chain_failures += 1
                    terminated_reason = f"request_error: {type(exc).__name__}"
                    ctx.coverage.record_request_failure(stage_def.stage_id, decision.normalized_url, type(exc).__name__)
                    break

                tested += 1
                chain_tested += 1
                ctx.coverage.record_target_tested(stage_def.stage_id, decision.normalized_url, status_code=resp.status_code)
                cached = (
                    int(resp.status_code),
                    resp.headers.get("Location", "").strip(),
                    resp.headers.get("Content-Type", ""),
                )
                hop_cache[cache_key] = cached
            status_code, location, content_type = cached
            safe_location = (
                _safe_url(urljoin(decision.normalized_url, location), normalizer, stage_def.stage_id)
                if location
                else ""
            )
            hops.append(
                {
                    "hop": hop_idx,
                    "url": _safe_url(decision.normalized_url, normalizer, stage_def.stage_id),
                    "status_code": status_code,
                    "location": safe_location,
                    "in_scope": True,
                }
            )

            if status_code not in {301, 302, 303, 307, 308} or not location:
                landing_ep = normalizer.normalize(
                    decision.normalized_url,
                    method="GET",
                    source="redirect_analysis",
                    stage_id=stage_def.stage_id,
                    status_code=status_code,
                    content_type=content_type,
                    reachable=True,
                    evidence_ref="discovery/redirects.json",
                )
                if landing_ep is not None:
                    inventory.upsert_endpoint(landing_ep)
                break

            current_url = urljoin(decision.normalized_url, location)
            hop_idx += 1
            ctx.workspace.append_jsonl(checkpoint_path, {
                "schema_version": 1, "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id, "task_id": task_id,
                "scope_fingerprint": scope_fingerprint,
                "start_url": start_url, "state": "running",
                "attempt": int(previous.get("attempt", 0) or 0) + 1,
                "current_url": current_url,
                "visited": sorted(visited), "hops": hops,
                "tested_requests": chain_tested,
                "blocked_hops": chain_blocked,
                "request_failures": chain_failures,
                "oversize": chain_oversize,
            })

        start_host = (urlsplit(start_url).hostname or "").lower()
        # On an aborted chain the real destination is the unreached target, not the last source hop.
        if terminated_reason == "completed" and hops:
            final_url = hops[-1]["url"]
        else:
            final_url = _safe_url(current_url, normalizer, stage_def.stage_id)
        final_host = (urlsplit(final_url).hostname or "").lower()
        scheme_downgrade = (
            urlsplit(start_url).scheme == "https" and final_url.lower().startswith("http://")
        )

        chain_record = {
                "start_url": start_url,
                "final_url": final_url,
                "cross_host": start_host != final_host,
                "scheme_downgrade": scheme_downgrade,
                "hop_count": len(hops),
                "terminated_reason": terminated_reason,
                "hops": hops,
            }
        chains.append(chain_record)
        task_state = (
            "excluded" if terminated_reason.startswith("blocked_out_of_scope")
            else "pending_resume" if terminated_reason == "resource_budget_exhausted"
            else "failed" if terminated_reason in {"response_too_large"} or terminated_reason.startswith("request_error:")
            else "completed"
        )
        if task_state == "completed":
            completed_chains += 1
        elif task_state == "excluded":
            excluded_chains += 1
        elif task_state == "pending_resume":
            pending_chains += 1
            unprocessed += 1
        else:
            failed_chains += 1
        ctx.workspace.append_jsonl(checkpoint_path, {
            "schema_version": 1, "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "task_id": task_id,
            "scope_fingerprint": scope_fingerprint,
            "start_url": start_url, "state": task_state,
            "attempt": int(previous.get("attempt", 0) or 0) + 1,
            "chain": chain_record, "tested_requests": chain_tested,
            "blocked_hops": chain_blocked, "request_failures": chain_failures,
            "oversize": chain_oversize, "reason": terminated_reason,
            "current_url": current_url, "visited": sorted(visited), "hops": hops,
        })
        checkpoints[task_id] = {"state": task_state, "chain": chain_record}

    catchall_hosts: list[str] = []
    proxy_url = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
    egress_enforced = (
        os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1"
        and _is_local_scope_proxy(proxy_url)
    )
    info_notes: list[str] = []
    if not egress_enforced:
        # Optional calibration only; the redirect tracing itself is complete without it.
        info_notes.append("ffuf catch-all calibration not run: scoped egress proxy is not enforced")
    if egress_enforced and ctx.resource_governor is not None:
        candidate_origins = sorted({
            f"{urlsplit(str(p['url'])).scheme}://{urlsplit(str(p['url'])).netloc}"
            for p in probes
            if p.get("reachable")
            and urlsplit(str(p.get("url", ""))).scheme in {"http", "https"}
            and urlsplit(str(p.get("url", ""))).hostname
            and not _is_loopback_host(urlsplit(str(p.get("url", ""))).hostname or "")
        })
        catchall_hosts, ffuf_err = _detect_catchall_origins_ffuf(
            candidate_origins,
            proxy_url=proxy_url,
            scope_engine=ctx.scope_engine,
            check_dns=check_dns,
            timeout_sec=int(timeouts.get("directory_scan_sec", 180)),
            governor=ctx.resource_governor,
            per_origin_timeout_sec=int(timeouts.get("redirect_calibration_per_origin_sec", 120)),
        )
        if ffuf_err:
            ctx.coverage.record_skipped_check(stage_def.stage_id, "ffuf_catchall", ffuf_err)

    baseline = []
    for chain_record in chains:
        chain_urls = [str(hop.get("url")) for hop in chain_record.get("hops", [])
                      if hop.get("in_scope") and hop.get("url")]
        if len(chain_urls) < 2:
            continue
        item = make_item("redirect_chain", {
            "chain": chain_urls, "start_url": chain_record.get("start_url"),
            "final_url": chain_record.get("final_url"),
            "cross_host": chain_record.get("cross_host"),
            "scheme_downgrade": chain_record.get("scheme_downgrade"),
        })
        if item is not None:
            baseline.append(("redirect_analysis", item))
    redirect_attempted = tested + request_failures
    redirect_failure_ratio = (request_failures / redirect_attempted) if redirect_attempted else 0.0
    redirect_max_fail_ratio = float(ctx.config.get("limits", {}).get("redirect_max_failure_ratio", 0.5))
    initial_failure = "" if not (budget_exhausted or unprocessed or redirect_failure_ratio > redirect_max_fail_ratio) else (
        "initial redirect analysis was partial, failed, or stopped by its execution budget"
    )
    convergence, cumulative = ctx.run_stage_convergence(
        stage=stage_def.stage_id, kind="redirect_chain", baseline=baseline,
        baseline_failure=initial_failure,
    )
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "catchall_hosts": catchall_hosts,
        "info_notes": info_notes,
        "out_of_scope_hops": blocked_hops,
        "unprocessed_chains": unprocessed,
        "oversize_skipped": oversize,
        "chains": chains,
        "canonical_findings": classify_all(cumulative.snapshot()["items"], "redirect_analysis"),
        "convergence": convergence.to_dict(),
    }
    from security_analyzer.core.stage_quality import attach_quality, build_redirect_quality  # stage-quality hook
    attach_quality(payload, build_redirect_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("discovery/redirects.json", payload)
    inv_payload = inventory.save(stage_id=stage_def.stage_id)

    if unprocessed:
        ctx.coverage.record_skipped_check(
            stage_def.stage_id, "redirect_stage_budget",
            f"{unprocessed} redirect chain(s) not traced (stage time budget or resource budget reached)",
        )
    attempted = tested + request_failures
    fail_ratio = (request_failures / attempted) if attempted else 0.0
    max_fail_ratio = float(ctx.config.get("limits", {}).get("redirect_max_failure_ratio", 0.5))
    status = (
        StageStatus.PARTIAL
        if not probes
        or budget_exhausted
        or unprocessed
        or oversize
        or (redirect_probes and tested == 0 and blocked_hops == 0)
        or fail_ratio > max_fail_ratio
        or convergence.state != "converged"
        else StageStatus.SUCCESS
    )
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"Analyzed {len(chains)} redirect chain(s) ({blocked_hops} out-of-scope hop(s) not followed, "
            f"{request_failures} request error(s)"
            + (f", {unprocessed} not traced" if unprocessed else "")
            + f"); unified inventory has "
            f"{inv_payload['summary']['total_endpoints']} endpoint(s)"
        ),
        artifacts=["discovery/redirects.json", checkpoint_path, "inventory/unified_endpoints.json", "inventory/contributions/redirect_analysis.json"],
        metrics={
            "targets_total": len(redirect_probes),
            "targets_tested": completed_chains,
            "targets_skipped": excluded_chains + failed_chains + pending_chains,
            "targets_completed": completed_chains,
            "targets_excluded": excluded_chains,
            "targets_failed": failed_chains,
            "targets_pending": pending_chains,
            "requests_tested": tested,
            "request_failures": request_failures,
            "out_of_scope_hops": blocked_hops,
            "unprocessed_chains": unprocessed,
        },
    )
