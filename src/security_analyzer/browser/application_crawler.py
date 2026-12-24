from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

import yaml

from security_analyzer.authentication.session_storage_bridge import SessionStorageBridge
from security_analyzer.browser.browser_manager import (
    ScopedBrowserManager,
    is_playwright_installed,
)
from security_analyzer.browser.console_monitor import ConsoleMonitor
from security_analyzer.browser.har_recorder import HarRecorder
from security_analyzer.browser.network_capture import NetworkCapture, redact_url_query
from security_analyzer.browser.route_discovery import RouteDiscovery
from security_analyzer.browser.screenshot_capture import ScreenshotCapture
from security_analyzer.core.egress import resolve_browser_egress
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.runtime.binary_resolver import scanner_binary
from security_analyzer.utils.redaction import scrub_text


def _identity_artifact_key(identity_id: str) -> str:
    """Produce a stable, path-safe artifact component without exposing arbitrary IDs."""
    raw = str(identity_id or "anonymous")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")[:40] or "identity"
    suffix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    return f"{slug}-{suffix}"


def _origin(url: str) -> str:
    parsed = urlsplit(str(url or "").strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    rendered_host = f"[{host}]" if ":" in host else host
    try:
        port = parsed.port
    except ValueError:
        return ""
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    netloc = rendered_host if port in (None, default_port) else f"{rendered_host}:{port}"
    return f"{parsed.scheme.lower()}://{netloc}"



def _filter_browser_seeds_by_http_probes(
    seed_urls: list[str],
    http_probe_artifact: dict[str, Any] | None,
) -> tuple[list[str], dict[str, Any]]:
    """Prepare `http_probing` origins as browser candidates without treating probes as gates.

    HTTP status codes (including 3xx, 4xx and 5xx) prove reachability. A failed
    probe is retained as an unverified candidate because Playwright may use a
    different transport/proxy path. ScopeEngine remains authoritative for every
    navigation, redirect, and request. A missing/invalid probe artifact still
    fails closed because there is no trustworthy upstream seed inventory.
    """
    probes = http_probe_artifact.get("probes") if isinstance(http_probe_artifact, dict) else None
    if not isinstance(probes, list):
        return [], {
            "source_stage": "http_probing",
            "source_artifact": "discovery/http_probes.json",
            "input_available": False,
            "eligible_urls": [],
            "excluded_origins": [],
            "reason": "HTTP probe artifact missing or invalid; browser seeds fail closed",
        }

    by_origin: dict[str, list[dict[str, Any]]] = {}
    for probe in probes:
        if not isinstance(probe, dict):
            continue
        origin = _origin(str(probe.get("url") or ""))
        if origin:
            by_origin.setdefault(origin, []).append(probe)

    eligible: list[str] = []
    unverified: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_url in seed_urls:
        origin = _origin(raw_url)
        if not origin or raw_url in seen:
            continue
        seen.add(raw_url)
        origin_probes = by_origin.get(origin, [])
        reachable = [
            item for item in origin_probes
            if item.get("reachable") is True and item.get("status_code") is not None
        ]
        # HTTP probing is a discovery signal, not an authorization gate.
        # A timeout/TLS/proxy error from its HTTP client must not suppress a
        # scope-validated Playwright attempt using a different transport path.
        # Every candidate is revalidated by ScopeEngine immediately before
        # browser navigation and on every redirect/request.
        eligible.append(raw_url)
        if not reachable:
            unverified.append({
                "origin": origin,
                "seed_url": raw_url,
                "reason": "no_reachable_http_probe" if origin_probes else "origin_not_probed",
                "probe_status_codes": sorted({
                    str(item.get("status_code"))
                    for item in origin_probes
                    if item.get("status_code") is not None
                }),
                "probe_errors": sorted({
                    str(item.get("error") or "unknown")
                    for item in origin_probes
                    if item.get("reachable") is False
                }),
            })

    return eligible, {
        "source_stage": "http_probing",
        "source_artifact": "discovery/http_probes.json",
        "input_available": True,
        "eligible_urls": eligible,
        "excluded_origins": [],
        "probe_unverified_origins": unverified,
        "status_code_policy": (
            "HTTP probe results annotate candidate confidence; failed probes do not suppress "
            "scope-validated browser attempts"
        ),
    }


def classify_navigation_failure(error: str) -> dict[str, str]:
    """Classify a browser navigation failure without hiding it."""
    message = error.lower()
    if "err_name_not_resolved" in message:
        category = "DNS_FAILURE"
        action = "Check DNS resolution and target hostname."
    elif (
        any(term in message for term in (
            "err_connection_timed_out",
            "err_address_unreachable",
            "timed out",
            "timeouterror",
        ))
        or re.search(r"\btimeout\b.*\bexceeded\b", message) is not None
    ):
        category = "CONNECTIVITY_OR_NAVIGATION_TIMEOUT"
        action = "Check target connectivity and navigation timing."
    elif "err_network_changed" in message:
        category = "NETWORK_CHANGED"
        action = "The local network or route changed during navigation; retry with a fresh page."
    elif "err_connection_refused" in message:
        category = "CONNECTION_REFUSED"
        action = "Check target service availability and firewall."
    elif "err_connection_closed" in message or "err_connection_reset" in message \
            or "err_connection_aborted" in message:
        category = "CONNECTION_CLOSED"
        action = "The origin closed the connection; check that it is served to this vantage point."
    elif "err_ssl_" in message or "err_cert_" in message and "err_cert_authority_invalid" not in message \
            and "err_cert_common_name_invalid" not in message:
        category = "TLS_HANDSHAKE_FAILURE"
        action = "Inspect the origin's TLS configuration."
    elif "err_cert_authority_invalid" in message:
        category = "TLS_CA_FAILURE"
        action = "Verify the certificate authority trust chain."
    elif "err_cert_common_name_invalid" in message:
        category = "TLS_HOSTNAME_MISMATCH"
        action = "Verify the target certificate SAN."
    elif "err_tunnel_connection_failed" in message:
        category = "PROXY_TUNNEL_FAILURE"
        action = "Check proxy listener and upstream connectivity."
    elif "err_empty_response" in message:
        category = "EMPTY_RESPONSE"
        action = "Investigate target server and upstream response."
    else:
        category = "BROWSER_NAVIGATION_FAILURE"
        action = "Inspect the original browser exception."
    return {
        "category": category,
        "action": action,
    }


# Host-level failures: the origin could not be reached or negotiated at all. When no
# page of that origin was ever captured these are coverage gaps (reported, never
# hidden), not a failure of the capture itself.
UNREACHABLE_ORIGIN_CATEGORIES = frozenset({
    "DNS_FAILURE",
    "CONNECTIVITY_OR_NAVIGATION_TIMEOUT",
    "CONNECTION_REFUSED",
    "CONNECTION_CLOSED",
    "TLS_CA_FAILURE",
    "TLS_HOSTNAME_MISMATCH",
    "TLS_HANDSHAKE_FAILURE",
    "PROXY_TUNNEL_FAILURE",
    "EMPTY_RESPONSE",
})


def _unreachable_origins(
    navigation_errors: list[dict[str, Any]], visited_pages: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Origins that failed at host level and produced no captured page at all."""
    visited = {_origin(str(page.get("url", ""))) for page in visited_pages}
    found: dict[str, dict[str, str]] = {}
    for error in navigation_errors:
        category = str(error.get("failure_class") or "")
        origin = _origin(str(error.get("url", "")))
        if category in UNREACHABLE_ORIGIN_CATEGORIES and origin and origin not in visited:
            found.setdefault(origin, {
                "origin": origin,
                "failure_class": category,
                "error": str(error.get("error", ""))[:300],
            })
    return sorted(found.values(), key=lambda item: item["origin"])


def _run_katana(
    ctx: ExecutionContext,
    stage_id: str,
    seed_urls: list[str],
    browser_cfg: dict[str, Any],
    *,
    max_depth: int,
    max_pages: int | None = None,  # legacy compatibility only; never enforced
    check_dns: bool,
    proxy_url: str | None = None,
) -> tuple[str, list[dict[str, Any]], str]:
    """Run Katana over the browser seeds and retain only validated in-scope URLs."""
    binary = scanner_binary("katana")
    if not binary:
        return "failed", [], "Katana executable was not found"

    seed_file_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix="security-analyzer-katana-",
            suffix=".txt", delete=False,
        ) as seed_file:
            seed_file_path = seed_file.name
            seed_file.write("\n".join(seed_urls))
            seed_file.write("\n")

        scope_hosts = sorted({
            parsed.hostname.lower().rstrip(".")
            for parsed in (urlsplit(url) for url in seed_urls)
            if parsed.hostname
        })
        command = [
            binary, "-list", seed_file_path, "-jsonl", "-silent",
            "-duc", "-or", "-ob", "-depth", "0",
            "-c", str(max(1, int(browser_cfg.get("katana_concurrency", 3)))),
            "-rl", str(max(1, int(browser_cfg.get("katana_rate_limit", 3)))),
            "-timeout", str(max(1, int(browser_cfg.get("katana_request_timeout_sec", 10)))),
        ]
        if scope_hosts:
            command.extend(["-cs", ",".join(scope_hosts)])
        # Katana is a network client too: route it through the same RIFTAVYR
        # scope-aware proxy as Playwright. Do not let its supplemental crawl
        # become a direct-network bypass.
        if proxy_url:
            command.extend(["-proxy", proxy_url])
        records: list[dict[str, Any]] = []

        def consume_record(line: str) -> None:
            if not line.strip():
                return
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return
            if not isinstance(record, dict):
                return
            request_data = record.get("request", {})
            raw_url = request_data.get("endpoint", "") if isinstance(request_data, dict) else ""
            if not raw_url:
                raw_url = record.get("url", "")
            if not raw_url:
                return
            decision = ctx.scope_engine.evaluate_url(str(raw_url), check_dns=True)
            if decision.allowed:
                ctx.coverage.record_target_tested(stage_id, decision.normalized_url)
                response_data = record.get("response", {})
                response_data = response_data if isinstance(response_data, dict) else {}
                response_headers = response_data.get("header", {})
                response_headers = response_headers if isinstance(response_headers, dict) else {}
                status_code = response_data.get("status_code")
                safe_record = {
                    "request": {
                        "endpoint": decision.normalized_url,
                        "method": str(request_data.get("method", "GET"))[:16],
                    },
                    "response": {
                        "status_code": status_code if isinstance(status_code, int) else None,
                        "header": {
                            "content-type": str(response_headers.get("content-type", ""))[:256],
                        },
                    },
                }
                records.append(safe_record)
                ctx.workspace.append_jsonl(
                    "browser/katana_discoveries.jsonl",
                    {"stage_id": stage_id, "url": decision.normalized_url,
                     "source": "katana", "record": safe_record},
                )
            else:
                ctx.coverage.record_skipped_check(
                    stage_id, "browser_url", getattr(decision, "reason", "URL rejected by target policy")
                )

        result = ctx.resource_governor.run_process(
            command,
            timeout_sec=max(1, int(browser_cfg.get("katana_timeout_sec", 300))),
            cwd=ctx.workspace.project_root,
            stdout_line_callback=consume_record,
            capture_stdout=False,
        )
        if result.timed_out:
            return "failed", [], "Katana exceeded its configured timeout"
        if result.output_truncated:
            return "failed", [], "Katana output exceeded the configured process-output limit"
        if result.returncode != 0:
            detail = (result.stderr or "").strip()[:300] or f"exit code {result.returncode}"
            return "failed", [], f"Katana exited unsuccessfully: {detail}"

        return "success", records, ""
    except ResourceLimitExceeded as exc:
        return "failed", [], f"ResourceGovernor blocked Katana: {str(exc)[:200]}"
    except OSError as exc:
        return "failed", [], f"Katana execution error: {type(exc).__name__}"
    finally:
        if seed_file_path:
            with contextlib.suppress(OSError):
                os.unlink(seed_file_path)


def _zap_api_request(
    session: Any,
    api_base: str,
    api_key: str,
    component: str,
    operation: str,
    name: str,
    params: dict[str, Any] | None = None,
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Call one local ZAP API endpoint without inheriting ambient proxy settings."""
    query = dict(params or {})
    query["apikey"] = api_key
    response = session.get(
        f"{api_base}/JSON/{component}/{operation}/{name}/",
        params=query,
        timeout=timeout,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("ZAP API returned a non-object response")
    if "code" in payload and "message" in payload:
        raise RuntimeError(f"ZAP API rejected {component}.{name}: {payload.get('code')}")
    return payload


def _zap_crawl_policy(browser_cfg: dict[str, Any], config: dict[str, Any]) -> tuple[bool, str]:
    """Return whether Stage 8 may crawl with ZAP, avoiding Stage 17 duplicate spidering."""
    zap_cfg = config.get("zap_assessment", {})
    zap_cfg = zap_cfg if isinstance(zap_cfg, dict) else {}
    assessment_enabled = zap_cfg.get("enabled") is True
    baseline_owns_crawl = assessment_enabled and zap_cfg.get("baseline_enabled", True) is True
    active_owns_crawl = (
        assessment_enabled and zap_cfg.get("active_scan_enabled") is True
        and zap_cfg.get("active_scan_authorized") is True
    )
    assessment_owns_crawl = baseline_owns_crawl or active_owns_crawl
    configured = bool(browser_cfg.get("zap_crawl_enabled", False))
    if configured and assessment_owns_crawl:
        return False, "delegated_to_zap_assessment"
    return configured, "not_needed" if configured else "disabled"


def _zap_proxy_authority(proxy_url: str | None) -> tuple[str, int] | None:
    """Accept only RIFTAVYR's fixed scope proxy or a loopback Burp listener."""
    if not proxy_url:
        return None
    from security_analyzer.core.egress import scope_proxy_parts

    trusted = scope_proxy_parts(proxy_url)
    if trusted:
        return trusted
    parsed = urlsplit(proxy_url)
    try:
        port = parsed.port
    except ValueError:
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if (
        parsed.scheme.lower() != "http"
        or parsed.username or parsed.password
        or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
        or not host or port is None or not 1 <= port <= 65535
    ):
        return None
    try:
        import ipaddress
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if loopback:
        return host, port
    if (
        host == "egress-proxy" and port == 3128
        and os.environ.get("SECURITY_ANALYZER_PROXY_TRANSPORT") == "docker"
    ):
        return host, port
    return None


def _run_zap_crawlers(
    ctx: ExecutionContext,
    stage_id: str,
    seed_urls: list[str],
    browser_cfg: dict[str, Any],
    *,
    max_depth: int,
    max_children: int,
    timeout_sec: int,
    proxy_url: str | None,
    proxy_mode: str,
    check_dns: bool,
) -> tuple[str, list[dict[str, Any]], str, dict[str, Any]]:
    """Run ZAP Spider and Client Spider (AJAX fallback) in an isolated daemon.

    ZAP's outbound proxy is pinned to RIFTAVYR's scope-aware proxy, or to the
    validated Burp listener whose upstream is RIFTAVYR's scope-aware proxy. An
    isolated ZAP context constrains crawling to the supplied origins, and every
    returned URL is revalidated by ScopeEngine before inventory insertion.
    """
    from security_analyzer.runtime.binary_resolver import resolve_binary

    binary, binary_error = resolve_binary("zap.sh")
    metadata: dict[str, Any] = {
        "enabled": True, "status": "unavailable", "spider": "not_started",
        "client_spider": "not_started", "ajax_spider": "not_started",
        "proxy_mode": "none", "seeds": len(seed_urls), "urls_received": 0,
        "urls_accepted": 0, "urls_rejected": 0,
    }
    if not binary:
        return "unavailable", [], binary_error, metadata
    if not seed_urls:
        metadata["status"] = "skipped_no_seeds"
        return "skipped", [], "No eligible seed URLs were available to ZAP", metadata

    proxy_authority = _zap_proxy_authority(proxy_url)
    if proxy_url and not proxy_authority:
        metadata["status"] = "blocked_invalid_proxy"
        return "failed", [], "ZAP refused an untrusted outbound proxy endpoint", metadata
    if proxy_authority:
        metadata["proxy_mode"] = proxy_mode
    elif not bool(browser_cfg.get("lab_mode", False)):
        metadata["status"] = "blocked_no_scope_proxy"
        return "failed", [], "ZAP requires RIFTAVYR's scope-aware proxy outside private lab mode", metadata
    else:
        metadata["proxy_mode"] = "private_lab_direct"

    unique_seeds: list[str] = []
    seen_origins: set[str] = set()
    for seed in seed_urls:
        origin = _origin(seed)
        if origin and origin not in seen_origins:
            seen_origins.add(origin)
            unique_seeds.append(seed)
    if not unique_seeds:
        return "skipped", [], "No valid HTTP(S) ZAP seeds were available", metadata

    from security_analyzer.core.egress import pick_free_loopback_port

    api_port = pick_free_loopback_port()
    api_key = uuid.uuid4().hex
    api_base = f"http://127.0.0.1:{api_port}"
    command = [
        binary, "-daemon", "-host", "127.0.0.1", "-port", str(api_port),
        "-config", f"api.key={api_key}",
        "-config", "api.addrs.addr.name=127.0.0.1",
        "-config", "api.addrs.addr.regex=false",
    ]
    if proxy_authority:
        proxy_host, proxy_port = proxy_authority
        command.extend([
            "-config", f"connection.proxyChain.host={proxy_host}",
            "-config", f"connection.proxyChain.port={proxy_port}",
        ])

    log_handle = tempfile.TemporaryFile(mode="w+b")  # noqa: SIM115
    process = None
    session = None
    records: list[dict[str, Any]] = []
    context_name = f"riftavyr-stage8-{uuid.uuid4().hex[:12]}"
    deadline = time.monotonic() + max(1, int(timeout_sec))
    status = "failed"
    message = ""
    try:
        process = subprocess.Popen(
            command, cwd=ctx.workspace.project_root, stdin=subprocess.DEVNULL,
            stdout=log_handle, stderr=subprocess.STDOUT, start_new_session=True,
        )
        import requests
        session = requests.Session()
        session.trust_env = False
        startup_deadline = min(
            deadline,
            time.monotonic() + max(5, int(browser_cfg.get("zap_api_startup_timeout_sec", 45))),
        )
        while time.monotonic() < startup_deadline:
            if process.poll() is not None:
                raise RuntimeError("ZAP daemon exited during startup")
            try:
                _zap_api_request(
                    session, api_base, api_key, "core", "view", "version", timeout=2.0
                )
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.5)
        else:
            raise TimeoutError("ZAP API did not become ready before its startup deadline")

        created = _zap_api_request(
            session, api_base, api_key, "context", "action", "newContext",
            {"contextName": context_name},
        )
        if not created.get("contextId"):
            raise RuntimeError("ZAP did not create an isolated crawl context")

        for seed in unique_seeds:
            parsed = urlsplit(seed)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
                continue
            include_regex = rf"^{re.escape(parsed.scheme.lower())}://{re.escape(parsed.netloc)}/.*$"
            _zap_api_request(
                session, api_base, api_key, "context", "action", "includeInContext",
                {"contextName": context_name, "regex": include_regex},
            )

        for seed in unique_seeds:
            if time.monotonic() >= deadline:
                raise TimeoutError("ZAP Spider exceeded the Stage 8 execution budget")
            scan = _zap_api_request(
                session, api_base, api_key, "spider", "action", "scan",
                {"url": seed, "contextName": context_name, "subtreeOnly": "true",
                 "recurse": "true", "maxDepth": str(max_depth),
                 "maxChildren": str(max_children)},
            )
            scan_id = str(scan.get("scan") or scan.get("scanId") or "")
            if not scan_id:
                raise RuntimeError("ZAP Spider did not return a scan identifier")
            while time.monotonic() < deadline:
                progress = _zap_api_request(
                    session, api_base, api_key, "spider", "view", "status",
                    {"scanId": scan_id},
                )
                if int(progress.get("status", 0)) >= 100:
                    break
                time.sleep(0.5)
            else:
                _zap_api_request(
                    session, api_base, api_key, "spider", "action", "stop",
                    {"scanId": scan_id},
                )
                raise TimeoutError("ZAP Spider exceeded the Stage 8 execution budget")
        metadata["spider"] = "success"

        client_supported = bool(browser_cfg.get("zap_client_spider_enabled", True))
        if client_supported:
            for seed in unique_seeds:
                if time.monotonic() >= deadline:
                    raise TimeoutError("ZAP Client Spider exceeded the Stage 8 execution budget")
                try:
                    scan = _zap_api_request(
                        session, api_base, api_key, "clientSpider", "action", "scan",
                        {"url": seed, "contextName": context_name,
                         "browser": str(browser_cfg.get("zap_client_browser", "firefox-headless")),
                         "maxCrawlDepth": str(max_depth), "numberOfBrowsers": "1",
                         "scopeCheck": "STRICT"},
                    )
                except Exception as exc:
                    if "no_implementor" in str(exc).lower():
                        client_supported = False
                        break
                    raise
                scan_id = str(scan.get("scanId") or scan.get("scan") or "")
                if not scan_id:
                    raise RuntimeError("ZAP Client Spider did not return a scan identifier")
                while time.monotonic() < deadline:
                    progress = _zap_api_request(
                        session, api_base, api_key, "clientSpider", "view", "status",
                        {"scanId": scan_id},
                    )
                    if int(progress.get("status", 0)) >= 100:
                        break
                    time.sleep(0.5)
                else:
                    _zap_api_request(
                        session, api_base, api_key, "clientSpider", "action", "stop",
                        {"scanId": scan_id},
                    )
                    raise TimeoutError("ZAP Client Spider exceeded the Stage 8 execution budget")
            metadata["client_spider"] = "success" if client_supported else "unavailable"

        if not client_supported and bool(browser_cfg.get("zap_ajax_spider_fallback", True)):
            ajax_supported = True
            for seed in unique_seeds:
                if time.monotonic() >= deadline:
                    raise TimeoutError("ZAP AJAX Spider exceeded the Stage 8 execution budget")
                try:
                    _zap_api_request(
                        session, api_base, api_key, "ajaxSpider", "action", "scan",
                        {"url": seed, "contextName": context_name,
                         "inScope": "true", "subtreeOnly": "true"},
                    )
                except Exception as exc:
                    if "no_implementor" in str(exc).lower():
                        ajax_supported = False
                        break
                    raise
                while time.monotonic() < deadline:
                    progress = _zap_api_request(
                        session, api_base, api_key, "ajaxSpider", "view", "status"
                    )
                    if str(progress.get("status", "")).lower() not in {"running", "true"}:
                        break
                    time.sleep(1.0)
                else:
                    _zap_api_request(
                        session, api_base, api_key, "ajaxSpider", "action", "stop"
                    )
                    raise TimeoutError("ZAP AJAX Spider exceeded the Stage 8 execution budget")
            metadata["ajax_spider"] = "success" if ajax_supported else "unavailable"

        for seed in unique_seeds:
            origin = _origin(seed)
            payload = _zap_api_request(
                session, api_base, api_key, "core", "view", "urls", {"baseurl": origin}
            )
            urls = payload.get("urls", [])
            if not isinstance(urls, list):
                continue
            for raw_url in urls:
                if not isinstance(raw_url, str) or not raw_url:
                    continue
                metadata["urls_received"] += 1
                decision = ctx.scope_engine.evaluate_url(raw_url, check_dns=check_dns)
                if decision.allowed:
                    ctx.coverage.record_target_tested(stage_id, decision.normalized_url)
                    records.append({"url": decision.normalized_url, "source": "zap_spider"})
                else:
                    metadata["urls_rejected"] += 1
                    ctx.coverage.record_skipped_check(
                        stage_id, "browser_url", getattr(decision, "reason", "URL rejected by target policy")
                    )
        records = list({item["url"]: item for item in records}.values())
        metadata["urls_accepted"] = len(records)
        metadata["status"] = "success"
        status = "success"
    except Exception as exc:  # noqa: BLE001
        message = f"{type(exc).__name__}: {str(exc)[:240]}"
        metadata["status"] = "failed"
        status = "failed"
    finally:
        if session is not None:
            with contextlib.suppress(Exception):
                _zap_api_request(
                    session, api_base, api_key, "context", "action", "removeContext",
                    {"contextName": context_name}, timeout=3.0,
                )
            session.close()
        if process is not None:
            try:
                if process.poll() is None:
                    if os.name == "posix" and getattr(process, "pid", None):
                        os.killpg(process.pid, signal.SIGTERM)
                    else:
                        process.terminate()
                    process.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    if os.name == "posix" and getattr(process, "pid", None):
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                    process.wait(timeout=3)
                except Exception:  # noqa: BLE001,S110
                    pass
        log_handle.close()
    return status, records, message, metadata


def _browser_identity_contexts(ctx: ExecutionContext) -> list[tuple[str, Any, Any]]:
    """Return (identity_id, context, profile) in deterministic configured order."""
    manager = ctx.auth_manager
    if manager is None:
        return [("anonymous", None, None)]

    identities = manager.list_identities()
    if not identities:
        identities = ["anonymous"]

    results: list[tuple[str, Any, Any]] = []
    for identity_id in identities:
        identity_context = manager.get_context(identity_id)
        profile = manager.profiles.get(identity_id)
        results.append((identity_id, identity_context, profile))
    return results


def _identity_browser_settings(
    ctx: ExecutionContext,
    identity_id: str,
    identity_context: Any,
    profile: Any,
    *,
    check_dns: bool,
) -> tuple[dict[str, str], set[str], dict[str, dict[str, str]], dict[str, Any] | None]:
    """Build origin-restricted browser credentials and storage for one identity."""
    if identity_context is None or identity_id == "anonymous":
        return {}, set(), {}, None

    if not identity_context.authenticated or not identity_context.session_valid:
        return {}, set(), {}, None

    raw_origins = (
        list(getattr(profile, "browser_auth_origins", []) or [])
        if profile is not None
        else []
    )
    if not raw_origins:
        raw_origins = [ctx.target]

    allowed_origins: set[str] = set()
    for raw_origin in raw_origins:
        normalized_origin = _origin(raw_origin)
        if not normalized_origin:
            continue
        decision = ctx.scope_engine.evaluate_url(
            normalized_origin + "/",
            check_dns=check_dns,
        )
        if decision.allowed:
            allowed_origins.add(_origin(decision.normalized_url))

    # A profile with no in-scope browser origin must not load credentials or
    # browser storage into any page.
    if not allowed_origins:
        return {}, set(), {}, None

    headers = dict(identity_context.headers)

    session_storage: dict[str, dict[str, str]] = {}
    for raw_origin, values in (
        getattr(identity_context, "session_storage_by_origin", {}) or {}
    ).items():
        normalized_origin = _origin(raw_origin)
        if normalized_origin not in allowed_origins:
            continue
        session_storage[normalized_origin] = {
            str(key): str(value)
            for key, value in (values or {}).items()
        }

    storage_state: dict[str, Any] | None = None
    to_storage_state = getattr(
        identity_context,
        "to_playwright_storage_state",
        None,
    )
    if callable(to_storage_state):
        raw_state = to_storage_state(ctx.target)
        allowed_hosts = {
            urlsplit(origin).hostname.lower().rstrip(".")
            for origin in allowed_origins
        }
        safe_cookies = []
        for cookie in raw_state.get("cookies", []):
            domain = str(cookie.get("domain", "")).lower().lstrip(".").rstrip(".")
            if not domain:
                continue
            if any(
                host == domain or host.endswith("." + domain)
                for host in allowed_hosts
            ):
                safe_cookies.append(cookie)

        safe_origins = []
        for origin_entry in raw_state.get("origins", []):
            origin = _origin(str(origin_entry.get("origin", "")))
            if origin in allowed_origins:
                safe_origins.append(
                    {
                        "origin": origin,
                        "localStorage": list(
                            origin_entry.get("localStorage", [])
                        ),
                    }
                )

        storage_state = {
            "cookies": safe_cookies,
            "origins": safe_origins,
        }

    return headers, allowed_origins, session_storage, storage_state


def _browser_settings(ctx) -> dict[str, Any]:
    config = dict(ctx.config.get("browser", {}) or {})
    root = Path(ctx.workspace.project_root)
    assessment = ctx.config.get("assessment", {})
    mode = assessment.get("mode") if isinstance(assessment, dict) else None
    if mode is None:
        from security_analyzer.core.config_validation import load_assessment_mode
        settings_path = root / "config" / "settings.yaml"
        mode = load_assessment_mode(settings_path if settings_path.is_file() else None)
    if mode not in {"active", "inactive"}:
        raise ValueError("assessment.mode must be 'active' or 'inactive'")
    safe_mode = mode == "active"
    # These are derived values, never independent YAML switches.
    config["assessment_mode"] = mode
    config["allow_state_changing_requests"] = not safe_mode
    config["allow_websocket"] = not safe_mode
    config["block_destructive_get"] = safe_mode
    raw: dict = {}
    for candidate in (root / "config" / "settings.yaml",):
        if candidate.is_file():
            try:
                loaded = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
            except (OSError, yaml.YAMLError) as exc:
                raise ValueError("config/settings.yaml is invalid") from exc
            if isinstance(loaded, dict) and isinstance(loaded.get("browser"), dict):
                raw = loaded["browser"]
                break
    if not raw:
        path = root / "config" / "browser.yaml"
        if path.is_file():
            try:
                raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            except (OSError, yaml.YAMLError) as exc:
                raise ValueError("config/browser.yaml is invalid") from exc
            if not isinstance(raw, dict):
                raise ValueError("config/browser.yaml must be a mapping")
    if raw:
        proxy = raw.get("proxy")
        if proxy is not None:
            if not isinstance(proxy, dict):
                raise ValueError("browser proxy configuration must be a mapping")
            config["proxy"] = proxy
    return config


def _run_capture_async(coro):
    import asyncio
    from concurrent.futures import ThreadPoolExecutor
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _port_in_use(host: str, port: int, timeout: float = 0.5) -> bool:
    import socket

    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _tcp_reachable(url: str, timeout: float = 1.5) -> bool:
    """True when something accepts TCP connections at an http(s) URL's host:port."""
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    if not host:
        return False
    return _port_in_use(host, port, timeout)


def _start_native_scope_proxy(ctx: ExecutionContext, browser_cfg: dict[str, Any], *, require_configured_port: bool = False):
    """Reuse or start RIFTAVYR's scoped proxy for native browser runs.

    Docker runs use the Compose-managed proxy supplied through
    SECURITY_ANALYZER_PROXY and never start a host-side proxy process.
    """
    from security_analyzer.core.egress import (
        _scope_proxy_healthcheck,
        externally_managed_proxy,
        pick_free_loopback_port,
        scope_proxy_parts,
    )

    # Docker (Compose proxy) or an operator-supplied loopback proxy: never spawn.
    if externally_managed_proxy():
        return None, None, None, ""

    proxy_cfg = browser_cfg.get("proxy") if isinstance(browser_cfg.get("proxy"), dict) else {}
    # A stage-level wrapper may start the native proxy before the runner so
    # post-stage targeted revalidation can use the same enforced egress path.
    # Reuse only a verified RIFTAVYR proxy; never trust a loopback URL by itself.
    candidates = [
        os.environ.get("SECURITY_ANALYZER_PROXY", "").strip(),
        str(proxy_cfg.get("upstream") or "http://127.0.0.1:3128").strip(),
    ]
    proxy_url = ""
    parts = None
    for candidate in candidates:
        candidate_parts = scope_proxy_parts(candidate)
        if candidate_parts is not None and _scope_proxy_healthcheck(candidate):
            proxy_url, parts = candidate, candidate_parts
            return None, proxy_url, None, ""
    proxy_url = candidates[-1]
    parts = scope_proxy_parts(proxy_url)
    if parts is None:
        return None, None, None, "browser.proxy.upstream is not a trusted local RIFTAVYR proxy URL"

    host, port = parts
    import ipaddress

    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback:
        return None, None, None, "native browser proxy must bind to a loopback address"

    # Host mode: the port may be taken by something that is not RIFTAVYR's proxy
    # (squid, another tool, a stale process). Use a free loopback port instead
    # of failing; any loopback port is an accepted trusted proxy endpoint.
    if _port_in_use(host, port):
        if require_configured_port:
            return (
                None, None, None,
                "configured RIFTAVYR upstream proxy port is occupied by a non-RIFTAVYR service; "
                "refusing to route Burp around the scope-aware proxy",
            )
        try:
            port = pick_free_loopback_port("127.0.0.1" if host == "localhost" else host)
        except OSError as exc:
            return None, None, None, f"no free loopback port for native scope proxy ({type(exc).__name__})"
        proxy_url = f"http://{host}:{port}"

    log_path = ctx.workspace.resolve_path("logs/native_egress_proxy.log")
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_handle = log_path.open("ab")
    except OSError as exc:
        return None, None, None, f"native scope proxy log could not be opened ({type(exc).__name__})"

    command = [
        sys.executable, "-m", "security_analyzer.egress_proxy",
        "--target", str(ctx.target),
        "--host", host,
        "--port", str(port),
        "--disable-dns",
    ]
    env = os.environ.copy()
    # Locate the package that is actually running (editable checkout, venv,
    # build/lib...) instead of assuming <project_root>/src exists.
    import security_analyzer as _pkg

    source_path = str(Path(_pkg.__file__).resolve().parent.parent)
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        source_path + os.pathsep + existing_pythonpath
        if existing_pythonpath else source_path
    )
    try:
        process = subprocess.Popen(
            command,
            cwd=str(ctx.workspace.project_root),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        log_handle.close()
        return None, None, None, f"native scope proxy could not start ({type(exc).__name__})"

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            log_handle.close()
            return None, None, None, "native scope proxy exited during startup; inspect logs/native_egress_proxy.log"
        if _scope_proxy_healthcheck(proxy_url, timeout=0.5):
            return process, proxy_url, log_handle, ""
        time.sleep(0.1)

    try:
        process.terminate()
        process.wait(timeout=2)
    except Exception:  # noqa: BLE001
        try:
            process.kill()
            process.wait(timeout=2)
        except Exception:  # noqa: BLE001,S110
            pass
    log_handle.close()
    return None, None, None, "native scope proxy did not become healthy within 5 seconds"


def _stop_native_scope_proxy(process, log_handle) -> None:
    """Stop only the proxy process started by this browser stage."""
    if process is not None:
        try:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=3)
        except Exception:  # noqa: BLE001
            try:
                process.kill()
                process.wait(timeout=2)
            except Exception:  # noqa: BLE001,S110
                pass
    if log_handle is not None:
        with contextlib.suppress(OSError):
            log_handle.close()


def run_browser_capture(ctx: ExecutionContext, stage_def: StageDefinition) -> StageResult:
    """Optionally chain Playwright through a user-managed Burp listener."""
    configured_browser = ctx.config.get("browser", {}) if isinstance(ctx.config, dict) else {}
    if not is_playwright_installed() and not (
        isinstance(configured_browser, dict)
        and (configured_browser.get("katana_enabled") or configured_browser.get("zap_crawl_enabled"))
    ):
        reason = "Playwright is unavailable and no supplemental crawler is enabled"
        ctx.coverage.record_skipped_check(stage_def.stage_id, "playwright", reason)
        return StageResult(
            stage_id=stage_def.stage_id,
            status=StageStatus.SKIPPED,
            summary=reason,
            metrics={"targets_total": 0, "targets_tested": 0, "targets_skipped": 0},
        )
    proxy_cfg = (_browser_settings(ctx).get("proxy") or {})
    from security_analyzer.integrations.proxy.config import ProxyConfig
    proxy_config = ProxyConfig.from_env()
    requested = bool(proxy_cfg.get("enabled", False)) or proxy_config.use_burp()
    active_server = None
    burp_error = ""
    # Native mode must never be routed through a stale Burp listener in YAML.
    burp_requested = requested and proxy_config.use_burp()
    if burp_requested:
        try:
            server = str(proxy_config.burp_listener or proxy_cfg.get("listener") or "")
            parsed = urlsplit(server)
            if (parsed.scheme != "http" or parsed.hostname not in
                    {"127.0.0.1", "localhost", "::1", "host.docker.internal"}
                    or parsed.username or parsed.password or parsed.query or parsed.fragment):
                raise ValueError("Burp browser proxy must be an HTTP loopback listener")
            if not _tcp_reachable(server):
                # Burp is optional ("auto"): when its listener is down, fall
                # back to the native scope proxy instead of sending the browser
                # into a dead proxy (or skipping the stage).
                raise ConnectionError("burp_listener_unreachable")
            active_server = server
        except Exception as exc:  # noqa: BLE001
            burp_error = type(exc).__name__
            if proxy_config.required and burp_requested:
                ctx.coverage.record_skipped_check(stage_def.stage_id, "burp", burp_error)

    # Proxy-listener availability and Burp bridge availability are separate
    # capabilities. Browser capture may proceed through Burp even when its
    # authenticated history bridge is unavailable; native capture remains valid.
    bridge_available = False
    bridge_error = ""
    if active_server:
        try:
            from security_analyzer.integrations.proxy.burp_client import BurpBackend
            if proxy_config.use_burp():
                _run_capture_async(BurpBackend(
                    base_url=proxy_config.burp_url
                ).connect())
                bridge_available = True
            else:
                bridge_error = "burp_bridge_not_configured"
        except Exception as exc:  # noqa: BLE001
            bridge_error = type(exc).__name__
            if proxy_config.required and burp_requested:
                ctx.coverage.record_skipped_check(stage_def.stage_id, "burp_bridge", bridge_error)

    native_proxy_process = None
    native_proxy_log = None
    egress_override = None
    browser_cfg = _browser_settings(ctx)
    from security_analyzer.core.egress import externally_managed_proxy

    supplemental_enabled = bool(browser_cfg.get("katana_enabled") or browser_cfg.get("zap_crawl_enabled"))
    if (is_playwright_installed() or supplemental_enabled) and not externally_managed_proxy():
        from security_analyzer.core.egress import BrowserEgress

        native_proxy_process, native_proxy_url, native_proxy_log, native_proxy_error = (
            _start_native_scope_proxy(
                ctx, browser_cfg, require_configured_port=bool(active_server)
            )
        )
        if native_proxy_url:
            egress_override = BrowserEgress(
                "proxy", native_proxy_url,
                "using the native RIFTAVYR scope-aware egress proxy",
            )
        elif native_proxy_error:
            egress_override = BrowserEgress("blocked", "", native_proxy_error)
    try:
        result = _run_browser_capture_impl(
            ctx, stage_def, burp_proxy_server=active_server,
            egress_override=egress_override,
        )
    finally:
        _stop_native_scope_proxy(native_proxy_process, native_proxy_log)
    crawl = {}
    try:
        crawl = ctx.workspace.read_json("browser/crawl_routes.json")
    except Exception:
        logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
    exchanges = crawl.get("network_exchanges", []) if isinstance(crawl, dict) else []
    export_error = ""
    feed_summary = {}
    proxy_exchanges_truncated = 0
    from security_analyzer.integrations.factory import build_proxy_service
    service = build_proxy_service(ctx.workspace)
    try:
        _run_capture_async(service.connect())
        for row in exchanges:
            if not isinstance(row, dict):
                continue
            exchange_url = str(row.get("sanitized_url") or row.get("url") or "")
            parsed_url = urlsplit(exchange_url)
            service.record_browser_exchange(
                request_id=str(row.get("exchange_id") or ""),
                host=parsed_url.hostname, status_code=row.get("status_code"),
                url=exchange_url, method=str(row.get("method") or "GET"),
            )
        # Feed everything captured into the inventory + correlation artifact,
        # automatically, with or without Burp.
        from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
        from security_analyzer.integrations.proxy.inventory_feed import feed_inventory_from_history

        feed_summary = feed_inventory_from_history(
            ctx, stage_def.stage_id, inventory=UnifiedEndpointInventory(ctx.workspace),
        )
    except Exception as exc:  # noqa: BLE001
        export_error = type(exc).__name__
        if proxy_config.required and burp_requested:
            ctx.coverage.record_skipped_check(stage_def.stage_id, "burp_history_export", export_error)
    finally:
        _run_capture_async(service.close())

    if result is None:
        result = StageResult(stage_def.stage_id, StageStatus.FAILED,
                             "Browser capture did not return a result",
                             error="browser_runner_missing_result")
    summary_path = "browser/proxy_history_summary.json"
    ctx.workspace.write_json_atomic(summary_path, {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id, "proxy_requested": requested,
        "proxy_enabled": bool(active_server), "requests_seen": len(exchanges),
        "proxy_exchange_rows_recorded": 0 if export_error else len(exchanges),
        "proxy_exchange_rows_cap_skipped": proxy_exchanges_truncated,
        "native_history_recorded": not bool(export_error),
        "native_inventory_feed": feed_summary,
        "proxy_provider": getattr(service, "configured_provider", "unknown"),
        "proxy_health": service.health(),
        "burp_bridge_available": bridge_available,
        "burp_history_available": bridge_available,
        "burp_error": burp_error or bridge_error or export_error or None,
    })
    if summary_path not in result.artifacts:
        result.artifacts.append(summary_path)
    if result.status in {StageStatus.SUCCESS, StageStatus.PARTIAL}:
        detail = burp_error or bridge_error or export_error or "bridge_unavailable"
        if burp_error or export_error or (burp_requested and not bridge_available):
            if proxy_config.required and burp_requested and not bridge_available:
                result.status = StageStatus.FAILED
                result.error = "burp_required_but_unavailable"
                result.summary = f"{result.summary}; required Burp bridge unavailable ({detail})"
            elif proxy_config.required and burp_requested and export_error:
                result.status = StageStatus.PARTIAL
                result.summary = f"{result.summary}; required Burp history export unavailable ({detail})"
            else:
                result.summary = (
                    f"{result.summary}; optional Burp enrichment unavailable ({detail}); "
                    "native capture retained"
                )
    return result



def _browser_frontier_checkpoint_path(ctx: ExecutionContext, identity_key: str) -> Path:
    directory = ctx.workspace.resolve_path("secrets/browser_frontier")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        directory.chmod(0o700)
    return directory / f"{identity_key}.json"


def _write_browser_frontier_checkpoint(path: Path, payload: dict[str, Any]) -> None:
    """Atomically persist resumable raw URLs in a private, scan-local checkpoint."""
    fd, temporary = tempfile.mkstemp(prefix=".frontier-", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        with contextlib.suppress(OSError):
            path.chmod(0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def _run_browser_capture_impl(ctx: ExecutionContext, stage_def: StageDefinition, *,
                              burp_proxy_server: str | None = None,
                              egress_override=None) -> StageResult:
    """Capture in-scope application routes independently for each configured identity."""
    playwright_available = is_playwright_installed()
    if not playwright_available:
        ctx.coverage.record_skipped_check(
            stage_def.stage_id,
            "playwright",
            "Playwright Python package is unavailable; supplemental crawlers may still run",
        )

    browser_cfg = _browser_settings(ctx)
    effective_egress_config = dict(ctx.config)
    effective_egress_config["browser"] = browser_cfg
    egress = egress_override or resolve_browser_egress(
        effective_egress_config, ctx.scope_engine.policy
    )
    if not egress.allowed:
        reason = egress.reason
        ctx.coverage.record_skipped_check(stage_def.stage_id, "browser_egress", reason)
        return StageResult(
            stage_id=stage_def.stage_id,
            status=StageStatus.SKIPPED,
            summary=reason,
            metrics={"targets_total": 0, "targets_tested": 0, "targets_skipped": 0},
        )

    headless = bool(browser_cfg.get("headless", True))
    # The browser frontier is completion-driven; exact-URL deduplication and
    # scope checks terminate cycles without a page/depth quota.
    max_depth = 0  # supplemental spider APIs use zero for no configured depth ceiling
    nav_timeout_ms = int(browser_cfg.get("navigation_timeout_ms", 45000))
    navigation_retries = int(browser_cfg.get("navigation_retries", 1))
    navigation_retry_backoff_ms = int(browser_cfg.get("navigation_retry_backoff_ms", 750))
    settle_wait_ms = int(browser_cfg.get("settle_wait_ms", 1200))
    capture_screenshots = bool(browser_cfg.get("capture_screenshots", True))
    record_har = bool(browser_cfg.get("record_har", True))
    har_mode = str(browser_cfg.get("har_mode", "minimal"))
    user_agent = str(ctx.config.get("limits", {}).get("user_agent", "SecurityAnalyzer/0.1.0"))
    check_dns = bool(ctx.config.get("scope", {}).get("check_dns", True))
    if egress.mode == "lab":
        # Lab mode still pins and validates every browser destination against DNS.
        check_dns = True
    viewport = browser_cfg.get("viewport", {})
    # Circuit breaker for repeated consecutive navigation failures; the remaining frontier is checkpointed.
    max_consecutive_failures = int(browser_cfg.get("max_consecutive_failures", 5))
    block_resource_types = list(browser_cfg.get("block_resource_types", ["media", "font"]))

    if (nav_timeout_ms < 1000 or settle_wait_ms < 0
            or not 0 <= navigation_retries <= 3 or navigation_retry_backoff_ms < 0):
        raise ValueError("Invalid browser operation settings: navigation_timeout_ms or settle_wait_ms")

    subdomains_art = ctx.upstream_artifacts["domain_enumeration"]["discovery/subdomains.json"]
    seed_urls: list[str] = [ctx.target]
    seed_scheme = urlsplit(ctx.target).scheme.lower() or "https"
    for host_entry in subdomains_art.get("hosts", []):
        raw_url = str(host_entry.get("url", "")).strip()
        if not raw_url:
            # Step 1 assets carry "hostname"/"ports", never "url".
            hostname = str(host_entry.get("hostname", "")).strip()
            if hostname:
                ports = host_entry.get("ports") or []
                port = ports[0] if ports else None
                port_part = f":{port}" if port and int(port) not in (80, 443) else ""
                raw_url = f"{seed_scheme}://{hostname}{port_part}/"
        if raw_url and raw_url not in seed_urls:
            seed_urls.append(raw_url)

    http_probe_artifact = (
        ctx.upstream_artifacts.get("http_probing", {}).get("discovery/http_probes.json")
        if isinstance(ctx.upstream_artifacts, dict)
        and isinstance(ctx.upstream_artifacts.get("http_probing", {}), dict)
        else None
    )
    discovered_seed_urls = list(seed_urls)
    seed_urls, browser_input_manifest = _filter_browser_seeds_by_http_probes(
        seed_urls, http_probe_artifact
    )
    ctx.workspace.write_json_atomic(
        "browser/input_manifest.json",
        {
            "schema_version": "1.0",
            "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id,
            "generated_at": datetime.now(UTC).isoformat(),
            **browser_input_manifest,
        },
    )

    unverified_origin_timeout_ms = max(
        3000, int(browser_cfg.get("unverified_origin_timeout_ms", 15000))
    )
    primary_origin = _origin(ctx.target)
    unverified_origins = {
        str(item.get("origin") or "")
        for item in browser_input_manifest.get("probe_unverified_origins", [])
        if isinstance(item, dict) and item.get("origin")
    } - ({primary_origin} if primary_origin else set())

    inventory = UnifiedEndpointInventory(ctx.workspace)
    normalizer = EndpointNormalizer(
        ctx.scope_engine,
        ctx.coverage,
        check_dns=check_dns,
    )
    route_discovery = RouteDiscovery(safe_mode=browser_cfg.get("assessment_mode", "active") == "active")

    all_visited_pages: list[dict[str, Any]] = []
    all_navigation_errors: list[dict[str, str]] = []
    all_unreachable_origins: list[dict[str, str]] = []
    unreachable_policy = str(browser_cfg.get("unreachable_origin_policy", "note")).lower()
    all_network_exchanges: list[dict[str, Any]] = []
    all_websocket_records: list[dict[str, Any]] = []
    all_screenshots: list[dict[str, Any]] = []
    identity_results: list[dict[str, Any]] = []
    har_summaries: dict[str, dict[str, Any]] = {}
    total_blocked = 0
    total_budget_blocked = 0
    total_console_events = 0
    all_out_of_scope_observed: list[dict[str, Any]] = []
    successful_identities = 0
    failed_identities = 0
    skipped_identities = 0

    all_identity_contexts = _browser_identity_contexts(ctx)
    if not all_identity_contexts:
        all_identity_contexts = [("anonymous", None, None)]

    identity_contexts = all_identity_contexts

    for identity_id, identity_context, profile in identity_contexts:
        if not playwright_available:
            skipped_identities += 1
            reason = "Playwright package unavailable; identity delegated to supplemental crawlers"
            identity_results.append({
                "identity_id": identity_id,
                "role": str(getattr(identity_context, "role", "anonymous")),
                "authenticated": bool(getattr(identity_context, "authenticated", False)),
                "status": StageStatus.SKIPPED.value,
                "reason": reason,
                "visited_pages": 0,
                "navigation_errors": 0,
                "stop_reason": "playwright_unavailable",
            })
            continue
        is_anonymous = identity_id == "anonymous"
        authenticated = bool(
            identity_context is not None
            and identity_context.authenticated
            and identity_context.session_valid
            and not is_anonymous
        )

        if (
            identity_context is not None
            and not is_anonymous
            and not authenticated
        ):
            skipped_identities += 1
            reason = "Identity session is not authenticated or not valid; browser context was not started"
            ctx.coverage.record_skipped_check(
                stage_def.stage_id,
                f"identity:{identity_id}",
                reason,
            )
            identity_results.append(
                {
                    "identity_id": identity_id,
                    "role": str(getattr(identity_context, "role", "")),
                    "authenticated": False,
                    "status": StageStatus.SKIPPED.value,
                    "reason": reason,
                    "visited_pages": 0,
                    "navigation_errors": 0,
                }
            )
            continue

        identity_key = _identity_artifact_key(identity_id)
        identity_dir = f"browser/identities/{identity_key}"
        har_path = f"{identity_dir}/traffic.har"
        console_path = f"{identity_dir}/console_events.json"
        screenshot_dir = f"{identity_dir}/screenshots"

        har_recorder = HarRecorder(ctx.workspace, har_path)
        har_target_path = har_recorder.prepare_path() if record_har else None
        net_capture = NetworkCapture(workspace=ctx.workspace, relative_path=f"{identity_dir}/network_exchanges.jsonl")
        console_monitor = ConsoleMonitor(
            ctx.workspace,
            relative_path=console_path,
        )
        screenshot_capture = ScreenshotCapture(
            ctx.workspace,
            relative_dir=screenshot_dir,
        )

        auth_headers, auth_origins, session_storage, storage_state = (
            _identity_browser_settings(
                ctx,
                identity_id,
                identity_context,
                profile,
                check_dns=check_dns,
            )
        )

        queue: deque[tuple[str, int]] = deque()
        enqueued: set[str] = set()
        verified_seed_queue: list[str] = []
        unverified_seed_queue: list[str] = []
        for raw_seed in seed_urls:
            decision = ctx.scope_engine.evaluate_url(
                raw_seed,
                check_dns=check_dns,
            )
            if decision.allowed and decision.normalized_url not in enqueued:
                enqueued.add(decision.normalized_url)
                if _origin(decision.normalized_url) in unverified_origins:
                    unverified_seed_queue.append(decision.normalized_url)
                else:
                    verified_seed_queue.append(decision.normalized_url)
        for seed_url in (*verified_seed_queue, *unverified_seed_queue):
            queue.append((seed_url, 0))

        visited_pages: list[dict[str, Any]] = []
        visited_origins: set[str] = set()
        navigation_errors: list[dict[str, str]] = []
        visited_urls: set[str] = set()
        skipped_mutating_total = 0
        blocked_count = 0
        budget_blocked_count = 0
        browser_error = ""
        captured_session_storage: dict[str, dict[str, str]] = {}
        attempts = 0
        navigation_retry_count = 0
        consecutive_failures = 0
        stop_reason = "queue_empty"
        path_variants: dict[tuple[str, str], int] = {}
        checkpoint_path = _browser_frontier_checkpoint_path(ctx, identity_key)
        try:
            checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            checkpoint = {}
        if (
            isinstance(checkpoint, dict)
            and checkpoint.get("scan_id") == ctx.workspace.scan_id
            and checkpoint.get("identity_id") == identity_id
            and checkpoint.get("state") in {"running", "pending"}
        ):
            restored_pages = checkpoint.get("visited_pages")
            restored_errors = checkpoint.get("navigation_errors")
            if isinstance(restored_pages, list):
                visited_pages = [row for row in restored_pages if isinstance(row, dict)]
                all_visited_pages.extend(visited_pages)
                for row in visited_pages:
                    origin = _origin(str(row.get("url") or ""))
                    if origin:
                        visited_origins.add(origin)
            if isinstance(restored_errors, list):
                navigation_errors = [row for row in restored_errors if isinstance(row, dict)]
            restored_visited_urls = checkpoint.get("visited_urls")
            if isinstance(restored_visited_urls, list):
                visited_urls = {str(url) for url in restored_visited_urls if isinstance(url, str)}
            restored_frontier = checkpoint.get("pending_frontier")
            if isinstance(restored_frontier, list):
                queue.clear()
                enqueued = set(visited_urls)
                for row in restored_frontier:
                    if not isinstance(row, dict) or not row.get("url"):
                        continue
                    raw_url = str(row["url"])
                    depth_value = row.get("depth", 0)
                    try:
                        depth_value = max(0, int(depth_value))
                    except (TypeError, ValueError):
                        depth_value = 0
                    if raw_url not in enqueued:
                        queue.append((raw_url, depth_value))
                        enqueued.add(raw_url)

        def persist_frontier(state: str, *, pending: list[tuple[str, int]] | None = None) -> None:
            frontier = list(queue) if pending is None else pending  # noqa: B023
            _write_browser_frontier_checkpoint(checkpoint_path, {  # noqa: B023
                "schema_version": 1,
                "scan_id": ctx.workspace.scan_id,
                "identity_id": identity_id,  # noqa: B023
                "state": state,
                "pending_frontier": [{"url": url, "depth": depth} for url, depth in frontier],
                "visited_pages": visited_pages,  # noqa: B023
                "visited_urls": sorted(visited_urls),  # noqa: B023
                "navigation_errors": navigation_errors,  # noqa: B023
                "updated_at": datetime.now(UTC).isoformat(),
            })

        manager = None
        try:
            with ScopedBrowserManager(
                ctx.scope_engine,
                coverage=ctx.coverage,
                stage_id=stage_def.stage_id,
                headless=headless,
                browser_type=str(browser_cfg.get("browser_type", "chromium")),
                har_path=har_target_path,
                har_mode=har_mode,
                storage_state=storage_state,
                session_storage_by_origin=session_storage,
                auth_headers=auth_headers,
                auth_origins=auth_origins,
                resource_governor=ctx.resource_governor,
                user_agent=user_agent,
                lab_mode=egress.mode == "lab",
                check_dns=check_dns,
                block_resource_types=block_resource_types,
                # A healthy Burp listener is the browser-facing proxy. Burp
                # must forward through the already-running RIFTAVYR scope proxy
                # (configured as Burp's upstream proxy); otherwise this remains
                # native-only and proxy_server is None.
                proxy_server=burp_proxy_server,
                scope_proxy_server=egress.proxy_url if egress.mode == "proxy" else None,
                allow_state_changing_requests=bool(browser_cfg.get("allow_state_changing_requests", False)),
                allow_websocket=bool(browser_cfg.get("allow_websocket", False)),
                block_destructive_get=bool(browser_cfg.get("block_destructive_get", True)),
                viewport_width=int(viewport.get("width", 1366)),
                viewport_height=int(viewport.get("height", 768)),
            ) as manager:
                page = manager.new_page(timeout_ms=nav_timeout_ms)
                net_capture.attach(page)
                console_monitor.attach(page)

                while queue:
                    if consecutive_failures >= max_consecutive_failures:
                        stop_reason = "consecutive_failures"
                        break
                    target_url, depth = queue.popleft()
                    persist_frontier("running", pending=[(target_url, depth), *list(queue)])
                    decision = ctx.scope_engine.evaluate_url(
                        target_url,
                        check_dns=check_dns,
                    )
                    if not decision.allowed:
                        ctx.coverage.record_skipped_check(
                            stage_def.stage_id,
                            "browser_target_url",
                            decision.reason,
                        )
                        all_out_of_scope_observed.append({
                            "host": urlsplit(target_url).hostname or "",
                            "url": redact_url_query(target_url)[0],
                            "reason": str(decision.reason)[:512],
                            "check": "browser_target_url",
                            "identity": identity_id,
                        })
                        persist_frontier("running")
                        continue

                    attempts += 1
                    url_origin = _origin(decision.normalized_url)
                    is_unverified_origin = (
                        url_origin in unverified_origins
                        and url_origin not in visited_origins
                    )
                    target_nav_timeout_ms = (
                        min(nav_timeout_ms, unverified_origin_timeout_ms)
                        if is_unverified_origin
                        else nav_timeout_ms
                    )
                    effective_retries = 0 if is_unverified_origin else navigation_retries
                    navigation_failure: tuple[str, dict[str, str]] | None = None
                    response = None
                    for navigation_attempt in range(effective_retries + 1):
                        effective_nav_timeout_ms = target_nav_timeout_ms
                        try:
                            response = page.goto(
                                decision.normalized_url,
                                wait_until="domcontentloaded",
                                timeout=effective_nav_timeout_ms,
                            )
                            remaining_after_nav_ms = settle_wait_ms
                            if remaining_after_nav_ms > 0 and settle_wait_ms:
                                page.wait_for_timeout(min(settle_wait_ms, remaining_after_nav_ms))
                            navigation_failure = None
                            break
                        except Exception as exc:  # noqa: BLE001
                            err_msg = f"{type(exc).__name__}: {exc}"
                            failure = classify_navigation_failure(err_msg)
                            retryable = failure["category"] in {
                                "CONNECTIVITY_OR_NAVIGATION_TIMEOUT",
                                "NETWORK_CHANGED",
                                "CONNECTION_CLOSED",
                            }
                            can_retry = retryable and navigation_attempt < effective_retries
                            if can_retry:
                                navigation_retry_count += 1
                                # Chromium can retain a failed/interrupted document after
                                # a navigation error. Replace the page and reattach all
                                # evidence listeners before retrying the same in-scope URL.
                                try:  # noqa: SIM105
                                    page.close()
                                except Exception:  # noqa: BLE001, S110
                                    pass
                                try:
                                    page = manager.new_page(timeout_ms=nav_timeout_ms)
                                    net_capture.attach(page)
                                    console_monitor.attach(page)
                                except Exception as recovery_exc:  # noqa: BLE001 - surface as a stage failure
                                    err_msg = (
                                        f"{type(recovery_exc).__name__}: browser page recovery failed: "
                                        f"{recovery_exc}"
                                    )
                                    navigation_failure = (
                                        err_msg,
                                        {"category": "BROWSER_NAVIGATION_FAILURE",
                                         "action": "Browser page recovery failed; inspect browser runtime."},
                                    )
                                    break
                                if navigation_retry_backoff_ms:
                                    time.sleep(navigation_retry_backoff_ms / 1000.0)
                                continue
                            navigation_failure = (err_msg, failure)
                            break

                    if navigation_failure is not None:
                        err_msg, failure = navigation_failure
                        if not is_unverified_origin:
                            consecutive_failures += 1
                        navigation_errors.append({
                            "url": redact_url_query(decision.normalized_url)[0],
                            "error": err_msg[:300],
                            "failure_class": failure["category"],
                            "recommended_action": failure["action"],
                            "recovered": False,
                            "retry_count": min(navigation_attempt, effective_retries),
                        })
                        ctx.coverage.record_request_failure(
                            stage_def.stage_id,
                            decision.normalized_url,
                            f"{failure['category']}: {err_msg[:250]}",
                        )
                        if ctx.progress_callback:
                            ctx.progress_callback({
                                "completed": attempts,
                                "planned": None,
                                "message": (
                                    f"{failure['category']}: "
                                    f"{urlsplit(decision.normalized_url).hostname}"
                                ),
                            })
                        # Leave a clean page for the next queue item. Evidence listeners
                        # are attached to every replacement page, not only the first.
                        try:  # noqa: SIM105
                            page.close()
                        except Exception:  # noqa: BLE001, S110
                            pass
                        try:
                            page = manager.new_page(timeout_ms=nav_timeout_ms)
                            net_capture.attach(page)
                            console_monitor.attach(page)
                        except Exception:  # noqa: BLE001, S110
                            pass
                        persist_frontier("running")
                        continue

                    consecutive_failures = 0
                    final_url = str(page.url or decision.normalized_url)
                    final_decision = ctx.scope_engine.evaluate_url(
                        final_url,
                        check_dns=check_dns,
                    )
                    if not final_decision.allowed:
                        ctx.coverage.record_skipped_check(
                            stage_def.stage_id,
                            "browser_redirect_url",
                            final_decision.reason,
                        )
                        all_out_of_scope_observed.append({
                            "host": urlsplit(final_url).hostname or "",
                            "url": redact_url_query(final_url)[0],
                            "reason": str(final_decision.reason)[:512],
                            "check": "browser_redirect_url",
                            "identity": identity_id,
                        })
                        persist_frontier("running")
                        continue

                    visited_origin = _origin(final_decision.normalized_url)
                    if visited_origin:
                        visited_origins.add(visited_origin)

                    if not is_anonymous:
                        try:
                            session_origin, session_entries = SessionStorageBridge.capture_from_page(page)
                            origin_decision = ctx.scope_engine.evaluate_url(
                                f"{session_origin}/", check_dns=check_dns
                            )
                            if session_entries and origin_decision.allowed:
                                safe_origin = _origin(origin_decision.normalized_url)
                                captured_session_storage.setdefault(safe_origin, {}).update(session_entries)
                        except Exception:
                            # Session storage is optional evidence; never fail route capture on it.
                            logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)

                    status_code = int(response.status) if response is not None else None
                    try:
                        page_title = str(page.title() or "")[:200]
                    except Exception:  # noqa: BLE001
                        page_title = ""

                    # Extract links/forms BEFORE the screenshot: the PII-masking script rewrites
                    # attributes (e.g. hrefs containing long numbers) and would corrupt them.
                    extracted = None
                    extract_error = ""
                    try:
                        extracted = route_discovery.extract_from_page(
                            page,
                            final_decision.normalized_url,
                        )
                    except Exception as exc:  # noqa: BLE001
                        extract_error = f"dom_extract:{type(exc).__name__}"

                    screenshot_ref = ""
                    if capture_screenshots:
                        try:
                            screenshot = screenshot_capture.capture(
                                page,
                                final_decision.normalized_url,
                            )
                            if screenshot is not None:
                                screenshot_ref = str(screenshot["relative_path"])
                                all_screenshots.append(
                                    {
                                        **screenshot,
                                        "identity_id": identity_id,
                                    }
                                )
                        except Exception as exc:  # noqa: BLE001
                            # Evidence capture failure must not silently produce
                            # an unmasked screenshot or fail route discovery.
                            navigation_errors.append(
                                {
                                    "url": redact_url_query(final_decision.normalized_url)[0],
                                    "error": f"screenshot_capture:{type(exc).__name__}",
                                }
                            )

                    visited_entry = {
                        "identity_id": identity_id,
                        "authenticated": authenticated,
                        "url": redact_url_query(final_decision.normalized_url)[0],
                        "depth": depth,
                        "status_code": status_code,
                        "title": page_title,
                        "screenshot": screenshot_ref,
                    }
                    visited_pages.append(visited_entry)
                    all_visited_pages.append(visited_entry)
                    visited_urls.add(target_url)
                    visited_urls.add(final_decision.normalized_url)
                    if ctx.progress_callback:
                        ctx.progress_callback({"completed": attempts, "planned": None, "message": f"Visited {len(visited_pages)} page(s); {len(queue)} queued"})

                    nav_endpoint = normalizer.normalize(
                        final_decision.normalized_url,
                        method="GET",
                        source="playwright_navigation",
                        stage_id=stage_def.stage_id,
                        status_code=status_code,
                        title=page_title,
                        reachable=True,
                        evidence_ref=screenshot_ref or f"{identity_dir}/crawl_routes.json",
                        auth_context=identity_id,
                        tags=[f"identity:{identity_id}"],
                        check_dns=check_dns,
                    )
                    if nav_endpoint is not None:
                        inventory.upsert_endpoint(nav_endpoint)

                    if extracted is None:
                        navigation_errors.append(
                            {
                                "url": redact_url_query(final_decision.normalized_url)[0],
                                "error": extract_error or "dom_extract:unknown",
                            }
                        )
                        persist_frontier("running")
                        continue

                    skipped_mutating_total += len(
                        extracted.get("skipped_mutating_links", [])
                    )

                    for form in extracted.get("forms", []):
                        form_url = form.action_url
                        if form.input_names:
                            separator = "&" if "?" in form_url else "?"
                            form_url = (
                                f"{form_url}{separator}"
                                + urlencode([(name, "") for name in form.input_names])
                            )
                        form_endpoint = normalizer.normalize(
                            form_url,
                            method=form.method,
                            source="playwright_form",
                            stage_id=stage_def.stage_id,
                            evidence_ref=f"{identity_dir}/crawl_routes.json",
                            auth_context=identity_id,
                            tags=["html_form", f"identity:{identity_id}"],
                            check_dns=check_dns,
                        )
                        if form_endpoint is not None:
                            inventory.upsert_endpoint(form_endpoint)

                    for spa_route in extracted.get("spa_routes", []):
                        spa_endpoint = normalizer.normalize(
                            spa_route,
                            method="GET",
                            source="playwright_spa_route",
                            stage_id=stage_def.stage_id,
                            evidence_ref=f"{identity_dir}/crawl_routes.json",
                            auth_context=identity_id,
                            tags=["spa_route", f"identity:{identity_id}"],
                            check_dns=check_dns,
                        )
                        if spa_endpoint is not None:
                            inventory.upsert_endpoint(spa_endpoint)

                    for link in extracted.get("links", []):
                        link_decision = ctx.scope_engine.evaluate_url(
                            link,
                            check_dns=check_dns,
                        )
                        if (
                            link_decision.allowed
                            and link_decision.normalized_url not in enqueued
                        ):
                            enqueued.add(link_decision.normalized_url)
                            queue.append(
                                (link_decision.normalized_url, depth + 1)
                            )
                    persist_frontier("running")

                blocked_count = len(manager.blocked_requests)
                budget_blocked_count = manager.budget_blocked_requests

        except Exception as exc:  # noqa: BLE001
            if "target_url" in locals() and "depth" in locals():  # noqa: SIM102
                if all(url != target_url for url, _ in queue):
                    queue.appendleft((target_url, depth))
            browser_error = (
                f"{type(exc).__name__}: {scrub_text(str(exc)[:300])}"
            )
            ctx.coverage.record_skipped_check(
                stage_def.stage_id,
                f"browser_identity:{identity_id}",
                browser_error,
            )
        finally:
            # Playwright flushes HAR when its context closes. Sanitize even when
            # navigation or browser shutdown failed so secrets are not left raw.
            if record_har:
                try:
                    har_summaries[identity_id] = har_recorder.summarize()
                except Exception as exc:  # noqa: BLE001
                    har_summaries[identity_id] = {
                        "recorded": False,
                        "relative_path": har_path,
                        "error": type(exc).__name__,
                    }
            try:
                console_payload = console_monitor.save(stage_id=stage_def.stage_id)
                total_console_events += int(console_payload["total_events"])
            except Exception:  # noqa: BLE001
                console_payload = {"total_events": 0}

        if queue:
            persist_frontier("pending")
        else:
            with contextlib.suppress(OSError):
                checkpoint_path.unlink(missing_ok=True)

        auth_store = getattr(ctx.auth_manager, "store", None)
        if captured_session_storage and auth_store is not None:
            try:
                SessionStorageBridge(auth_store).save_for_identity(
                    identity_key, captured_session_storage
                )
            except Exception as exc:  # noqa: BLE001
                ctx.coverage.record_skipped_check(
                    stage_def.stage_id,
                    f"session_storage:{identity_id}",
                    f"Could not persist browser session storage: {type(exc).__name__}",
                )

        all_navigation_errors.extend(navigation_errors)
        exchanges = net_capture.exchanges()
        websocket_records = net_capture.websockets()
        for websocket in websocket_records:
            websocket["identity_id"] = identity_id
        all_websocket_records.extend(websocket_records)
        exchange_dicts = [exchange.to_dict() for exchange in exchanges]
        for exchange in exchange_dicts:
            exchange["identity_id"] = identity_id
        all_network_exchanges.extend(exchange_dicts)

        api_endpoints_discovered = 0
        for exchange in exchanges:
            tags = (
                ["browser_network", f"resource:{exchange.resource_type}"]
                if exchange.resource_type
                else ["browser_network"]
            )
            if exchange.is_api_candidate:
                tags.append("api_candidate")
                api_endpoints_discovered += 1
            tags.append(f"identity:{identity_id}")

            network_endpoint = normalizer.normalize(
                exchange.sanitized_url,
                method=exchange.method,
                source="playwright_network",
                stage_id=stage_def.stage_id,
                status_code=exchange.status_code,
                content_type=exchange.response_content_type,
                request_content_type=exchange.request_content_type,
                request_headers=exchange.request_headers,
                request_body_schema=exchange.request_body_schema,
                reachable=exchange.status_code is not None,
                evidence_ref=(
                    har_path
                    if record_har
                    else f"{identity_dir}/console_events.json"
                ),
                auth_context=identity_id,
                tags=tags,
                check_dns=check_dns,
            )
            if network_endpoint is not None:
                inventory.upsert_endpoint(network_endpoint)

        total_blocked += blocked_count
        total_budget_blocked += budget_blocked_count
        for row in (getattr(manager, "out_of_scope_requests", None) or []):
            all_out_of_scope_observed.append({**row, "identity": identity_id})

        identity_unreachable = (
            _unreachable_origins(navigation_errors, visited_pages)
            if unreachable_policy != "strict" else []
        )
        unreachable_set = {item["origin"] for item in identity_unreachable}
        blocking_errors = [
            error for error in navigation_errors
            if not (
                str(error.get("failure_class") or "") in UNREACHABLE_ORIGIN_CATEGORIES
                and _origin(str(error.get("url", ""))) in unreachable_set
            )
        ]
        for item in identity_unreachable:
            all_unreachable_origins.append({**item, "identity_id": identity_id})

        if browser_error:
            if not visited_pages:
                identity_status = StageStatus.SKIPPED
                skipped_identities += 1
            else:
                identity_status = StageStatus.PARTIAL
                failed_identities += 1
        elif not visited_pages:
            if navigation_errors:
                identity_status = StageStatus.FAILED
                failed_identities += 1
            else:
                identity_status = StageStatus.PARTIAL
                successful_identities += 1
        elif blocking_errors or budget_blocked_count or (
            queue and stop_reason != "queue_empty"
        ):
            identity_status = StageStatus.PARTIAL
            successful_identities += 1
        else:
            identity_status = StageStatus.SUCCESS
            successful_identities += 1

        identity_results.append(
            {
                "identity_id": identity_id,
                "role": str(getattr(identity_context, "role", "anonymous")),
                "authenticated": authenticated,
                "session_valid": bool(
                    getattr(identity_context, "session_valid", True)
                ),
                "status": identity_status.value,
                "reason": browser_error,
                "visited_pages": len(visited_pages),
                "navigation_errors": len(navigation_errors),
                "unreachable_origins": len(identity_unreachable),
                "crawl_attempts": attempts,
                "navigation_retries": navigation_retry_count,
                "stop_reason": stop_reason,
                "skipped_mutating_links": skipped_mutating_total,
                "api_candidates": api_endpoints_discovered,
                "blocked_out_of_scope_requests": blocked_count,
                "budget_blocked_requests": budget_blocked_count,
                "artifacts": {
                    "har": har_path if record_har else None,
                    "console": console_path,
                    "screenshots": screenshot_dir,
                },
            }
        )

    if not seed_urls:
        status = StageStatus.SKIPPED
    elif successful_identities == 0 and failed_identities == 0:
        status = StageStatus.PARTIAL
    elif failed_identities and successful_identities == 0:
        status = StageStatus.FAILED
    elif failed_identities or skipped_identities or any(
        item["status"] == StageStatus.PARTIAL.value
        for item in identity_results
    ):
        status = StageStatus.PARTIAL
    else:
        status = StageStatus.SUCCESS

    # ------------------------------------------------------------
    # Katana supplemental crawling
    # ------------------------------------------------------------
    katana_enabled = bool(browser_cfg.get("katana_enabled", False))
    katana_status = "disabled"
    katana_message = ""
    katana_records: list[dict[str, Any]] = []
    katana_endpoints_added = 0
    if katana_enabled and not seed_urls:
        katana_status = "skipped_no_reachable_http_inputs"
        katana_message = "No HTTP-probe-validated origins available for Katana"
    elif katana_enabled:
        katana_status, katana_records, katana_message = _run_katana(
            ctx,
            stage_def.stage_id,
            seed_urls,
            browser_cfg,
            max_depth=max_depth,
            check_dns=check_dns,
            proxy_url=egress.proxy_url if egress.mode == "proxy" else None,
        )
        if katana_status == "success":
            for record in katana_records:
                request_data = record.get("request", {})
                response_data = record.get("response", {})
                if not isinstance(request_data, dict):
                    continue
                raw_url = str(request_data.get("endpoint", "") or record.get("url", ""))
                if not raw_url:
                    continue
                status_code = response_data.get("status_code") if isinstance(response_data, dict) else None
                endpoint = normalizer.normalize(
                    raw_url,
                    method=str(request_data.get("method", "GET")),
                    source="katana_crawl",
                    stage_id=stage_def.stage_id,
                    status_code=status_code if isinstance(status_code, int) else None,
                    content_type=str(response_data.get("header", {}).get("content-type", ""))
                    if isinstance(response_data, dict) and isinstance(response_data.get("header"), dict)
                    else "",
                    reachable=True,
                    check_dns=check_dns,
                )
                if endpoint is not None:
                    inventory.upsert_endpoint(endpoint)
                    katana_endpoints_added += 1

    # ------------------------------------------------------------
    # Coverage-aware OWASP ZAP crawling
    # ------------------------------------------------------------
    visited_seed_origins = {
        origin for origin in (_origin(str(item.get("url", ""))) for item in all_visited_pages)
        if origin
    }
    required_seed_origins = {
        origin for origin in (_origin(url) for url in seed_urls) if origin
    }
    crawl_gap_reasons: list[str] = []
    missing_seed_origins = sorted(required_seed_origins - visited_seed_origins)
    if missing_seed_origins:
        crawl_gap_reasons.append("seed_origins_not_visited")
    if all_navigation_errors:
        crawl_gap_reasons.append("playwright_navigation_errors")
    if katana_enabled and katana_status != "success":
        crawl_gap_reasons.append("katana_incomplete")
    if not all_visited_pages and not katana_records:
        crawl_gap_reasons.append("no_crawler_routes_discovered")

    # The Stage 17 baseline scan performs its own spider pass. Do not start a
    # second Stage 8 ZAP daemon crawl when that assessment is enabled.
    zap_enabled, zap_initial_status = _zap_crawl_policy(browser_cfg, ctx.config)
    zap_assessment_owns_crawl = zap_initial_status == "delegated_to_zap_assessment"
    zap_status = zap_initial_status
    zap_message = "ZAP crawling delegated to Stage 17 baseline assessment" if zap_assessment_owns_crawl else ""
    zap_records: list[dict[str, Any]] = []
    zap_metadata: dict[str, Any] = {
        "enabled": zap_enabled,
        "status": zap_initial_status,
        "gap_reasons": crawl_gap_reasons,
        "spider": "not_started",
        "client_spider": "not_started",
        "ajax_spider": "not_started",
        "urls_received": 0,
        "urls_accepted": 0,
        "urls_rejected": 0,
    }
    if zap_enabled and crawl_gap_reasons and seed_urls:
        zap_proxy_url = burp_proxy_server or (
            egress.proxy_url if egress.mode == "proxy" else None
        )
        zap_proxy_mode = (
            "burp" if burp_proxy_server else
            "riftavyr_scope_proxy" if egress.mode == "proxy" else "private_lab_direct"
        )
        zap_status, zap_records, zap_message, zap_metadata = _run_zap_crawlers(
            ctx,
            stage_def.stage_id,
            seed_urls,
            browser_cfg,
            max_depth=max_depth,
            max_children=0,
            timeout_sec=int(browser_cfg.get("zap_timeout_sec", 900)),
            proxy_url=zap_proxy_url,
            proxy_mode=zap_proxy_mode,
            check_dns=check_dns,
        )
        zap_metadata["gap_reasons"] = crawl_gap_reasons
        for record in zap_records:
            endpoint = normalizer.normalize(
                str(record.get("url", "")),
                method="GET",
                source=str(record.get("source", "zap_spider")),
                stage_id=stage_def.stage_id,
                reachable=True,
                check_dns=check_dns,
            )
            if endpoint is not None:
                inventory.upsert_endpoint(endpoint)
        if zap_status in {"failed", "unavailable"}:
            ctx.coverage.record_skipped_check(
                stage_def.stage_id, "zap_crawlers", zap_message or zap_status
            )

    # A missing optional crawler is a partial result, never a false SUCCESS.
    supplemental_failures = (
        (katana_enabled and katana_status not in {"success", "skipped_no_reachable_http_inputs"})
        or (zap_enabled and crawl_gap_reasons and zap_status in {"failed", "unavailable"})
    )
    if supplemental_failures and status == StageStatus.SUCCESS:
        status = StageStatus.PARTIAL
    if not playwright_available and (katana_status == "success" or zap_status == "success"):
        status = StageStatus.PARTIAL
    if not seed_urls:
        status = StageStatus.SKIPPED

    inventory.save(stage_id=stage_def.stage_id)

    crawl_payload: dict[str, Any] = {
        "schema_version": "1.1",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "browser_type": str(browser_cfg.get("browser_type", "chromium")),
        "generated_at": datetime.now(UTC).isoformat(),
        "input_manifest": "browser/input_manifest.json",
        "input_origins_eligible": len(seed_urls),
        "identity_captures": identity_results,
        "katana": {
            "enabled": katana_enabled,
            "status": katana_status,
            "message": katana_message,
            "records_received": len(katana_records),
            "endpoints_added": katana_endpoints_added,
            # Persist the exact seed origins so Step 5 revalidation never
            # repeats a successful initial Katana crawl.
            "seed_origins": sorted({
                origin for origin in (_origin(url) for url in seed_urls) if origin
            }) if katana_status == "success" else [],
        },
        "zap_crawling": {
            **zap_metadata,
            "message": zap_message,
            "records_received": len(zap_records),
        },
        "visited_pages": all_visited_pages,
        "navigation_errors": all_navigation_errors,
        "unreachable_origins": all_unreachable_origins,
        "skipped_mutating_links_count": sum(
            int(item.get("skipped_mutating_links", 0))
            for item in identity_results
        ),
        "blocked_out_of_scope_requests_count": total_blocked,
        "budget_blocked_requests_count": total_budget_blocked,
        "har": har_summaries,
        "console_events_count": total_console_events,
        "screenshots": all_screenshots,
        "network_exchanges": all_network_exchanges,
        "websocket_exchanges": all_websocket_records,
        "endpoints": [
            endpoint.to_dict()
            for endpoint in inventory.all_endpoints()
            if (
                any(source.startswith("playwright_") for source in endpoint.discovery_sources)
                or "katana_crawl" in endpoint.discovery_sources
                or "zap_spider" in endpoint.discovery_sources
            )
        ],
    }
    from security_analyzer.core.stage_quality import attach_quality, build_browser_quality  # stage-quality hook
    attach_quality(crawl_payload, build_browser_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic(
        "browser/crawl_routes.json",
        crawl_payload,
    )

    deduped_out_of_scope: dict[str, dict[str, Any]] = {}
    for row in all_out_of_scope_observed:
        key = row.get("host") or row.get("url") or ""
        deduped_out_of_scope.setdefault(key, row)
    ctx.workspace.write_json_atomic(
        "browser/out_of_scope_observed.json",
        {
            "schema_version": "1.0",
            "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id,
            "count": len(deduped_out_of_scope),
            "hosts": sorted(deduped_out_of_scope.keys()),
            "items": list(deduped_out_of_scope.values()),
        },
    )

    effective_seed_targets = max(
        0,
        len(discovered_seed_urls) * len(all_identity_contexts)
        - len({item["origin"] for item in all_unreachable_origins}),
    )
    reported_targets_total = (
        max(len(all_visited_pages), effective_seed_targets)
        if status == StageStatus.SUCCESS and effective_seed_targets > 0
        else len(discovered_seed_urls) * len(all_identity_contexts)
    )
    reported_targets_skipped = max(0, reported_targets_total - len(all_visited_pages))

    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        reusable_partial=(
            status == StageStatus.PARTIAL
            and len(all_visited_pages) > 0
            and (
                len(all_network_exchanges) > 0
                or katana_endpoints_added > 0
                or len(zap_records) > 0
            )
        ),
        summary=(
            f"Captured {len(all_visited_pages)} Playwright page(s) across "
            f"{len(identity_results)} identity context(s), "
            f"{len(all_network_exchanges)} network exchange(s); "
            f"Katana status: {katana_status}, "
            f"{katana_endpoints_added} endpoint(s) added; "
            f"ZAP crawl status: {zap_status}, {len(zap_records)} URL(s) received; "
            f"{failed_identities} failed and {skipped_identities} skipped"
            + (
                f"; {len(all_unreachable_origins)} runtime-unreachable origin(s) recorded as "
                "coverage gaps: "
                + ", ".join(sorted({item["origin"] for item in all_unreachable_origins})[:8])
                if all_unreachable_origins else ""
            )
            + (
                f"; {len(browser_input_manifest.get('excluded_origins', []))} origin(s) excluded "
                "before browser launch by HTTP probing: "
                + ", ".join(
                    item["origin"] for item in browser_input_manifest.get("excluded_origins", [])[:8]
                )
                if browser_input_manifest.get("excluded_origins") else ""
            )
        ),
        artifacts=[
            "browser/input_manifest.json",
            "browser/crawl_routes.json",
            "browser/out_of_scope_observed.json",
            "inventory/unified_endpoints.json",
            "inventory/contributions/browser_capture.json",
        ],
        metrics={
            "targets_total": reported_targets_total,
            "targets_tested": len(all_visited_pages),
            "targets_skipped": reported_targets_skipped,
            "http_probe_eligible_origins": len(seed_urls),
            "http_probe_excluded_origins": len(browser_input_manifest.get("excluded_origins", [])),
            "http_probe_unverified_origins": len(browser_input_manifest.get("probe_unverified_origins", [])),
            "navigation_retries": sum(int(item.get("navigation_retries", 0)) for item in identity_results),
            "identities_total": len(all_identity_contexts),
            "identities_successful": successful_identities,
            "identities_failed": failed_identities,
            "identities_skipped": skipped_identities,
            "network_exchanges": len(all_network_exchanges),
            "websocket_connections": len(all_websocket_records),
            "budget_blocked_requests": total_budget_blocked,
            "unreachable_origins": len({item["origin"] for item in all_unreachable_origins}),
            "katana_records_received": len(katana_records),
            "katana_endpoints_added": katana_endpoints_added,
            "zap_urls_received": int(zap_metadata.get("urls_received", 0)),
            "zap_urls_accepted": int(zap_metadata.get("urls_accepted", 0)),
            "zap_urls_rejected": int(zap_metadata.get("urls_rejected", 0)),
            "crawl_gap_reasons": len(crawl_gap_reasons),
            "crawl_attempts": sum(int(item.get("crawl_attempts", 0)) for item in identity_results),
        },
    )
