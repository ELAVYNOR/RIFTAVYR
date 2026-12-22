from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import logging
import os
import re
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

from security_analyzer.core.assessment_mode import get_assessment_mode, safe_mode_enabled
from security_analyzer.core.egress import is_trusted_scope_proxy
from security_analyzer.core.exceptions import ScopeViolationError
from security_analyzer.core.finding_classifier import classify_all
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.runtime.binary_resolver import scanner_binary
from security_analyzer.runtime.result_merge import make_item
from security_analyzer.utils.http_client import ScopedHttpClient
from security_analyzer.utils.request_safety import is_destructive_request, is_safe_read_method

TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.strip().lower() == "localhost"


def _is_local_scope_proxy(proxy_url: str) -> bool:
    """Compatibility wrapper for the shared trusted-proxy policy."""
    return is_trusted_scope_proxy(proxy_url)


def _proxy_env(proxy_url: str) -> dict[str, str]:
    env = os.environ.copy()
    env.update({
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": "localhost,127.0.0.1,::1",
        "no_proxy": "localhost,127.0.0.1,::1",
    })
    return env


def _safe_location(base_url: str, location: str, normalizer: EndpointNormalizer, stage_id: str) -> str:
    if not location:
        return ""
    record = normalizer.normalize(location, base_url=base_url, stage_id=stage_id)
    if record is not None:
        return record.url
    try:
        parsed = urlsplit(urljoin(base_url, location))
        if parsed.scheme and parsed.hostname:
            host = parsed.hostname.lower()
            authority = f"[{host}]" if ":" in host else host
            if parsed.port:
                authority += f":{parsed.port}"
            return urlunsplit((parsed.scheme.lower(), authority, parsed.path or "/", "", ""))
    except ValueError:
        pass
    return "[BLOCKED_REDIRECT]"


def _extract_title(html_text: str) -> str:
    match = TITLE_PATTERN.search(html_text[:32768])
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:200]


def _detect_technologies(headers: dict[str, str], body_sample: str) -> list[str]:
    tech: set[str] = set()
    server = headers.get("Server", "")
    powered_by = headers.get("X-Powered-By", "")
    if server:
        tech.add(f"server:{server[:64]}")
    if powered_by:
        tech.add(f"powered_by:{powered_by[:64]}")
    lower_body = body_sample[:16384].lower()
    if "__next_data__" in lower_body or "/_next/" in lower_body:
        tech.add("Next.js")
    if "ng-version" in lower_body:
        tech.add("Angular")
    if "data-reactroot" in lower_body or "react-dom" in lower_body or "__react" in lower_body:
        tech.add("React")
    if "swagger-ui" in lower_body or "/openapi.json" in lower_body or "/swagger.json" in lower_body:
        tech.add("OpenAPI")
    if "/graphql" in lower_body or "graphql-playground" in lower_body:
        tech.add("GraphQL")
    return sorted(tech)


def _is_projectdiscovery_httpx(binary: str, governor) -> bool:
    """`httpx` on PATH is often the Python httpx CLI, which rejects `-l`/`-json`."""
    if Path(binary).name == "httpx-toolkit":
        return True
    try:
        proc = governor.run_process([binary, "-version"], timeout_sec=10)
    except Exception:  # noqa: BLE001
        return False
    text = f"{proc.stdout}\n{proc.stderr}".lower()
    return "projectdiscovery" in text or "current version" in text


def _run_httpx_toolkit(
    urls: list[str],
    *,
    proxy_url: str,
    scope_engine,
    check_dns: bool,
    timeout_sec: int,
    governor,
) -> tuple[dict[str, dict[str, Any]], str]:
    binary = scanner_binary("httpx")
    if not binary:
        return {}, "httpx-toolkit is not installed"
    if not urls:
        return {}, "No URLs available for httpx-toolkit"

    if not _is_projectdiscovery_httpx(binary, governor):
        return {}, "httpx binary on PATH is not ProjectDiscovery httpx (install httpx-toolkit)"

    # The shared ResourceGovernor is the single source of truth for per-host
    # pacing and the caller-provided timeout is already bounded by the stage
    # deadline. Do not apply a second, lower hard-coded ceiling here.
    rate = max(1, int(getattr(governor, "requests_per_host_per_sec", 5)))
    timeout_sec = max(1, int(timeout_sec))
    with tempfile.TemporaryDirectory(prefix="security-analyzer-httpx-") as tmp_dir:
        targets_file = Path(tmp_dir) / "targets.txt"
        targets_file.write_text("\n".join(urls) + "\n", encoding="utf-8")
        cmd = [
            binary,
            "-l", str(targets_file),
            "-http-proxy", proxy_url,
            "-sc",
            "-cl",
            "-title",
            "-td",
            "-location",
            "-rl", str(rate),
            "-json",
            "-silent",
            "-nc",
        ]
        try:
            proc = governor.run_process(
                cmd,
                timeout_sec=timeout_sec,
                env=_proxy_env(proxy_url),
            )
        except ResourceLimitExceeded:
            return {}, f"httpx-toolkit stopped by scan-wide resource budget ({timeout_sec}s)"
        except OSError as exc:
            return {}, f"httpx-toolkit could not run ({type(exc).__name__})"

        note = ""
        if proc.timed_out:
            # Keep whatever was already emitted instead of discarding it.
            note = f"httpx-toolkit exceeded its time budget ({timeout_sec}s); partial results kept"
        elif proc.returncode != 0:
            return {}, f"httpx-toolkit exited with status {proc.returncode}"

        by_url: dict[str, dict[str, Any]] = {}
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            raw_url = str(obj.get("url") or obj.get("input") or "").strip()
            if not raw_url:
                continue
            decision = scope_engine.evaluate_url(raw_url, check_dns=check_dns)
            if not decision.allowed:
                continue
            techs = [str(t)[:64] for t in (obj.get("tech") or []) if isinstance(t, str) and t.strip()]
            by_url[decision.normalized_url] = {
                "status_code": int(obj.get("status_code") or obj.get("status-code") or 0) or None,
                "content_length": int(obj.get("content_length") or obj.get("content-length") or 0),
                "title": str(obj.get("title", ""))[:200],
                "technologies": sorted(set(techs)),
                "location": str(obj.get("location", "")),
            }
        return by_url, note


def _run_whatweb(
    hosts: list[str],
    *,
    proxy_url: str,
    timeout_sec: int,
    governor,
) -> tuple[dict[str, list[str]], str]:
    binary = scanner_binary("whatweb")
    if not binary:
        return {}, "whatweb is not installed"
    if not hosts:
        return {}, "No hosts available for whatweb"

    parsed_proxy = urlsplit(proxy_url)
    proxy_host_port = f"{parsed_proxy.hostname}:{parsed_proxy.port}"

    with tempfile.TemporaryDirectory(prefix="security-analyzer-whatweb-") as tmp_dir:
        hosts_file = Path(tmp_dir) / "hosts.txt"
        hosts_file.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        cmd = [
            binary,
            "--color=never",
            "-a", "3",
            "--max-threads", "3",
            "--proxy", proxy_host_port,
            "--log-json=-",
            "-i", str(hosts_file),
        ]
        try:
            proc = governor.run_process(
                cmd,
                timeout_sec=timeout_sec,
                env=_proxy_env(proxy_url),
            )
        except ResourceLimitExceeded:
            return {}, f"whatweb stopped by scan-wide resource budget ({timeout_sec}s)"
        except OSError as exc:
            return {}, f"whatweb could not run ({type(exc).__name__})"

        # WhatWeb exits non-zero when any target errors, even if other targets
        # produced valid JSON. Parse output first and retain usable results.
        tech_by_host: dict[str, set[str]] = {}
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line or line in {"[", "]"}:
                continue
            line = line.rstrip(",")
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            target = str(entry.get("target", "")).strip()
            host = (urlsplit(target).hostname or "").lower().rstrip(".")
            plugins = entry.get("plugins")
            if not host or not isinstance(plugins, dict):
                continue
            for plugin_name in plugins:
                if plugin_name not in {"Title", "Country", "IP", "HTTPServer", "Cookies", "UncommonHeaders", "Script", "Email"}:
                    tech_by_host.setdefault(host, set()).add(str(plugin_name)[:64])
        result = {h: sorted(t) for h, t in tech_by_host.items()}

        note = ""
        if proc.timed_out:
            note = f"whatweb exceeded its time budget ({timeout_sec}s)"
        elif proc.returncode != 0:
            stderr_hint = " ".join(str(getattr(proc, "stderr", "") or "").split())[:160]
            note = f"whatweb exited with status {proc.returncode}"
            if stderr_hint:
                note += f" ({stderr_hint})"
        if note and result:
            return result, f"{note}; partial results kept"
        return result, note


def _run_httpx_tech(hosts: list[str], *, timeout_sec: int, governor,
                   proxy_url: str | None = None) -> tuple[dict[str, list[str]], str]:
    """Use httpx technology detection when WhatWeb yields no usable results."""
    binary = scanner_binary("httpx") or scanner_binary("httpx-toolkit")
    if not binary or not hosts:
        return {}, "httpx technology detector is unavailable"
    expected_hosts = {(urlsplit(host).hostname or host).lower().rstrip(".") for host in hosts}
    with tempfile.TemporaryDirectory(prefix="riftavyr-httpx-tech-") as tmp:
        hosts_file = Path(tmp) / "hosts.txt"
        hosts_file.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        command = [binary, "-l", str(hosts_file), "-td", "-json", "-silent", "-nc", "-timeout", "15"]
        try:
            proc = governor.run_process(command, timeout_sec=max(1, timeout_sec), env=_proxy_env(proxy_url))
        except (ResourceLimitExceeded, OSError) as exc:
            return {}, f"httpx technology detection failed ({type(exc).__name__})"
    technologies: dict[str, set[str]] = {}
    for line in (proc.stdout or "").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        host = str(row.get("host") or urlsplit(str(row.get("url") or "")).hostname or "").lower().rstrip(".")
        if host not in expected_hosts:
            continue
        technologies.setdefault(host, set()).update(
            str(value)[:64] for value in (row.get("tech") or []) if isinstance(value, str) and value.strip()
        )
    return {host: sorted(values) for host, values in technologies.items()}, ""


def _run_nmap(
    hosts: list[str],
    *,
    timeout_sec: int,
    governor,
) -> tuple[dict[str, list[dict[str, Any]]], str]:
    """Fail closed until a separately scoped TCP scanning transport exists.

    Nmap performs direct TCP connections. The enforced egress transport in
    this project is an HTTP/HTTPS proxy and cannot safely proxy arbitrary TCP
    port scans. Do not launch Nmap from the scanner process under the host or
    Docker egress restrictions.
    """
    if not scanner_binary("nmap"):
        return {}, "nmap is not installed"
    if not hosts:
        return {}, "No hosts available for nmap"
    return {}, (
        "nmap skipped: direct TCP scanning is not supported by the scoped HTTP "
        "proxy; direct scanner egress is disabled"
    )


_NMAP_TRANSPORT_POLICY_MARKER = "direct TCP scanning is not supported"
_GLOBAL_STOP = "global_budget"
_PROBE_RETRIES = 2  # extra attempts for timeouts / dropped connections only


def _convergence_blocks_http_stage(initial_failure: str, convergence) -> bool:
    """Only incomplete primary HTTP coverage blocks this stage.

    httpx/whatweb convergence is supplementary enrichment over endpoints already
    probed by the primary scoped client. Its per-agent/task budget is reported in
    the artifact, but must not retroactively mark completed primary coverage PARTIAL.
    """
    del convergence  # retained to make the policy explicit and testable
    return bool(initial_failure)


def _probe_one(client, ep, method: str, stage_id: str, deadline: float, stop: threading.Event, workspace=None):
    """Network-only worker. All inventory/coverage writes stay on the main thread."""
    if stop.is_set():
        return ("budget", ResourceLimitExceeded("Stopped after scan-wide resource budget exhaustion"), 0.0)
    if time.monotonic() >= deadline:
        return ("deadline", None, 0.0)
    start = time.monotonic()
    try:
        resp = None
        for attempt in range(_PROBE_RETRIES + 1):
            body_temp_path = ""
            body_stream = None
            body_digest = hashlib.sha256()
            body_bytes = 0
            response_chunk_callback = None
            if workspace is not None:
                private_dir = workspace.resolve_path("secrets/http_response_bodies")
                private_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                with contextlib.suppress(OSError):
                    private_dir.chmod(0o700)
                fd, body_temp_path = tempfile.mkstemp(prefix=".response-", suffix=".tmp", dir=str(private_dir))
                os.fchmod(fd, 0o600)
                body_stream = os.fdopen(fd, "wb")

                def response_chunk_callback(chunk: bytes) -> None:
                    nonlocal body_bytes
                    body_stream.write(chunk)  # noqa: B023
                    body_digest.update(chunk)  # noqa: B023
                    body_bytes += len(chunk)
            try:
                resp = client.request(
                    method, ep.url, stage_id=stage_id, allow_redirects=False,
                    response_chunk_callback=response_chunk_callback,
                )
                if body_stream is not None:
                    body_stream.flush()
                    os.fsync(body_stream.fileno())
                    body_stream.close()
                    digest = body_digest.hexdigest() if body_bytes else ""
                    body_rel = f"secrets/http_response_bodies/{digest}.body" if body_bytes else ""
                    if body_bytes:
                        final_path = workspace.resolve_path(body_rel)
                        if final_path.exists():
                            os.unlink(body_temp_path)
                        else:
                            os.replace(body_temp_path, final_path)
                            with contextlib.suppress(OSError):
                                final_path.chmod(0o600)
                    else:
                        os.unlink(body_temp_path)
                    resp._riftavyr_body_evidence_ref = body_rel
                    resp._riftavyr_body_sha256 = digest
                    resp._riftavyr_body_bytes_streamed = body_bytes
                    body_temp_path = ""
                break
            except requests.exceptions.SSLError:
                if body_stream is not None and not body_stream.closed:
                    body_stream.close()
                if body_temp_path and os.path.exists(body_temp_path):
                    os.unlink(body_temp_path)
                raise  # certificate/handshake problems are deterministic: retrying cannot help
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
                if body_stream is not None and not body_stream.closed:
                    body_stream.close()
                if body_temp_path and os.path.exists(body_temp_path):
                    os.unlink(body_temp_path)
                # A single slow or dropped connection is not a verdict on the host. Back off
                # and retry with a fresh private evidence stream.
                backoff = 2.0 * (attempt + 1)
                if (attempt >= _PROBE_RETRIES or stop.is_set()
                        or time.monotonic() + backoff >= deadline):
                    raise
                time.sleep(backoff)
            except Exception:
                if body_stream is not None and not body_stream.closed:
                    body_stream.close()
                if body_temp_path and os.path.exists(body_temp_path):
                    os.unlink(body_temp_path)
                raise
    except ResourceLimitExceeded as exc:
        # The governor also uses this exception for request-local queue/rate waits.
        # Those must not trip the scan-wide stop switch or discard unrelated targets.
        reason = str(exc)
        if "Response body" in reason:
            return ("oversize", exc, 0.0)
        if reason in {
            "Timed out waiting for an HTTP concurrency slot",
            "Timed out waiting for per-host rate limiter",
            "Per-host rate limit exceeds remaining request deadline",
        }:
            return ("deadline", exc, 0.0)
        stop.set()
        return ("budget", exc, 0.0)
    except ScopeViolationError as exc:
        return ("scope", exc, 0.0)
    except requests.RequestException as exc:
        return ("error", exc, 0.0)
    return ("ok", resp, round((time.monotonic() - start) * 1000.0, 2))


def run_http_probing(ctx: ExecutionContext, stage_def: StageDefinition) -> StageResult:
    """`http_probing`: Probes inventoried endpoints with strict TLS verification and single-pass deduplication."""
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
        max_redirects=0,  # Capture raw hop status here; redirect chains are traced in redirect_analysis
        check_dns=check_dns,
        governor=ctx.resource_governor,
        assessment_mode=get_assessment_mode(ctx.config),
        retain_response_preview_on_oversize=True,
    )

    # Stage completion is inventory-driven, not wall-clock-driven. Each HTTP
    # operation still has connect/read timeouts and remains cancellable.

    def emit_progress(completed: int, total: int, message: str) -> None:
        callback = getattr(ctx, "progress_callback", None)
        if callable(callback):
            percent = 100 if total <= 0 else min(99, max(0, int(completed * 100 / total)))
            try:
                callback({
                    "progress_percent": percent,
                    "message": message[:180],
                    "completed": max(0, int(completed)),
                    "total": max(0, int(total)),
                })
            except Exception:
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)

    raw_candidates = inventory.get_endpoints(include_excluded=False)
    candidates: list[Any] = []
    seen_probe_keys: set[tuple[str, str]] = set()
    dedup_skipped = 0
    unsafe_skipped = 0
    safe_mode = safe_mode_enabled(ctx.config)
    for ep in raw_candidates:
        probe_method = str(ep.method or "GET").upper()
        # Never turn a discovered write method into a GET request. That can
        # accidentally invoke state-changing behavior on poorly designed apps.
        if safe_mode and not is_safe_read_method(probe_method):
            unsafe_skipped += 1
            continue
        if safe_mode and is_destructive_request(ep.url, method=probe_method):
            unsafe_skipped += 1
            continue
        canonical_key = (probe_method, ep.canonical_url or ep.url)
        if canonical_key in seen_probe_keys:
            dedup_skipped += 1
            continue
        seen_probe_keys.add(canonical_key)
        candidates.append(ep)

    # These endpoints are intentionally outside the read-only probe scope. They are
    # reported as policy exclusions, not incomplete work or skipped checks.

    probe_records: list[dict[str, Any]] = []
    tested = 0
    failed = 0
    oversize = 0  # legacy metric; response previews are now explicitly marked instead of dropped
    response_body_truncated = 0  # preview truncation only; full bodies are streamed to private evidence
    response_body_evidence_saved = 0
    reachable_probe_ids: set[str] = set()
    budget_skipped = 0
    budget_skipped_targets: list[dict[str, str]] = []
    deadline_skipped = 0
    budget_exhausted = False
    tools_used: set[str] = set()

    proxy_url = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
    egress_enforced = (
        os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1"
        and _is_local_scope_proxy(proxy_url)
    )
    non_loopback_urls = [
        ep.url
        for ep in candidates
        if not _is_loopback_host(ep.hostname)
    ]
    non_loopback_hosts = sorted({
        ep.hostname
        for ep in candidates
        if ep.hostname and not _is_loopback_host(ep.hostname)
    })

    httpx_map: dict[str, dict[str, Any]] = {}
    whatweb_map: dict[str, list[str]] = {}
    nmap_map: dict[str, list[dict[str, Any]]] = {}

    external_tools_note = ""
    if non_loopback_urls and not egress_enforced:
        # httpx-toolkit/whatweb only ENRICH URLs that the built-in scoped client has already
        # probed (see the convergence note below), and they are deliberately not run without a
        # scope-enforcing egress proxy. That is a by-design policy, not lost coverage, so it is
        # documented in the artifact instead of being reported as a skipped check.
        external_tools_note = (
            "supplementary httpx-toolkit/whatweb enrichment not run: "
            "no scope-enforcing egress proxy configured"
        )
    if egress_enforced and ctx.resource_governor is not None and non_loopback_urls:
        httpx_map, httpx_err = _run_httpx_toolkit(
            non_loopback_urls,
            proxy_url=proxy_url,
            scope_engine=ctx.scope_engine,
            check_dns=check_dns,
            timeout_sec=int(timeouts.get("httpx_sec", 120)),
            governor=ctx.resource_governor,
        )
        if httpx_map:
            tools_used.add("httpx-toolkit")
        if httpx_err:
            ctx.coverage.record_skipped_check(stage_def.stage_id, "httpx-toolkit", httpx_err)

        whatweb_map, whatweb_err = _run_whatweb(
            non_loopback_hosts,
            proxy_url=proxy_url,
            timeout_sec=int(timeouts.get("whatweb_sec", 120)),
            governor=ctx.resource_governor,
        )
        if whatweb_map:
            tools_used.add("whatweb")
            if whatweb_err:  # usable output was kept: informational, not lost coverage
                external_tools_note = "; ".join(filter(None, [external_tools_note, whatweb_err]))
        else:
            fallback_map, fallback_err = _run_httpx_tech(
                non_loopback_hosts,
                timeout_sec=int(timeouts.get("whatweb_sec", 120)),
                governor=ctx.resource_governor, proxy_url=proxy_url,
            )
            if fallback_map:
                whatweb_map = fallback_map
                tools_used.add("httpx-tech-fallback")
                external_tools_note = "; ".join(filter(None, [external_tools_note,
                    "whatweb returned no usable results; httpx technology detection fallback used"]))
            else:
                ctx.coverage.record_skipped_check(
                    stage_def.stage_id, "whatweb",
                    f"{whatweb_err or 'whatweb returned no usable results'}; httpx fallback: {fallback_err or 'no technologies found'}"
                )

        nmap_map, nmap_err = _run_nmap(
            non_loopback_hosts,
            timeout_sec=int(timeouts.get("nmap_sec", 180)),
            governor=ctx.resource_governor,
        )
        if nmap_map:
            tools_used.add("nmap")
            for host, open_ports in nmap_map.items():
                port_nums = [int(p["port"]) for p in open_ports if p.get("port")]
                if port_nums:
                    inventory.upsert_asset(host, ports=port_nums, source="nmap")
        elif nmap_err:
            if _NMAP_TRANSPORT_POLICY_MARKER in nmap_err:
                # The scoped HTTP proxy cannot safely carry direct TCP scans.
                external_tools_note = "; ".join(filter(None, [external_tools_note, nmap_err]))
            else:
                ctx.coverage.record_skipped_check(stage_def.stage_id, "nmap", nmap_err)

    deadline = float("inf")  # compatibility argument for _probe_one; no stage-wide deadline
    workers = max(1, int(getattr(ctx.resource_governor, "max_concurrent_requests", 4) or 4))
    stop = threading.Event()
    plan = [(ep, ep.method if ep.method in {"GET", "HEAD", "OPTIONS"} else "GET") for ep in candidates]
    emit_progress(0, len(plan), f"HTTP probing starting: {len(plan)} unique safe endpoint(s)")
    outcomes_by_index: dict[int, tuple[str, Any, float]] = {}
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="http-probe") as pool:
        futures = {
            pool.submit(_probe_one, client, ep, method, stage_def.stage_id, deadline, stop, ctx.workspace): index
            for index, (ep, method) in enumerate(plan)
        }
        completed_futures = 0
        from concurrent.futures import as_completed
        for future in as_completed(futures):
            index = futures[future]
            try:
                outcomes_by_index[index] = future.result()
            except Exception as exc:  # noqa: BLE001
                outcomes_by_index[index] = ("error", exc, 0.0)
            completed_futures += 1  # noqa: SIM113
            emit_progress(
                completed_futures,
                len(plan),
                f"HTTP probing: completed {completed_futures}/{len(plan)} endpoint checks",
            )

    for index, (ep, method) in enumerate(plan):
        kind, resp, elapsed_ms = outcomes_by_index.get(index, ("deadline", None, 0.0))
        if kind == "budget":
            budget_exhausted = True
            budget_skipped += 1
            budget_skipped_targets.append({
                "endpoint_id": ep.endpoint_id,
                "url": ep.url,
                "reason": str(resp or "scan-wide resource budget exhausted")[:240],
            })
            continue
        if kind == "deadline":
            deadline_skipped += 1
            continue
        if kind == "scope":
            ep.excluded = True
            ep.scope_status = "out_of_scope"
            inventory.upsert_endpoint(ep)
            continue
        if kind in {"error", "oversize"}:
            if kind == "error":
                failed += 1
            else:
                oversize += 1
            ep.reachable = False
            inventory.upsert_endpoint(ep)
            probe_records.append(
                {
                    "endpoint_id": ep.endpoint_id,
                    "url": ep.url,
                    "method": method,
                    "reachable": False,
                    "error": type(resp).__name__ if kind == "error" else "ResponseTooLarge",
                    "error_detail": str(resp)[:240] if kind == "error" else "",
                }
            )
            if kind == "error":
                ctx.coverage.record_target_tested(
                    stage_def.stage_id, ep.url, status_code=None,
                    metadata={"outcome": "unreachable", "error": type(resp).__name__},
                )
            continue

        tested += 1
        reachable_probe_ids.add(ep.endpoint_id)
        ctx.coverage.record_target_tested(stage_def.stage_id, ep.url, status_code=resp.status_code)
        ctype = resp.headers.get("Content-Type", "")
        body_was_truncated = bool(getattr(resp, "_riftavyr_body_truncated", False))
        if body_was_truncated:
            response_body_truncated += 1
        text_preview = (
            resp.text[:32768]
            if "text" in ctype.lower() or "json" in ctype.lower() or "html" in ctype.lower()
            else ""
        )
        httpx_info = httpx_map.get(ep.url) or httpx_map.get(ep.canonical_url or "") or {}
        title = (_extract_title(text_preview) if "html" in ctype.lower() else "") or httpx_info.get("title", "")
        merged_tech = sorted(
            set(_detect_technologies(dict(resp.headers), text_preview))
            | set(httpx_info.get("technologies", []))
            | set(whatweb_map.get(ep.hostname, []))
        )

        if merged_tech:
            inventory.upsert_asset(ep.hostname, technologies=merged_tech, source="http_probing")

        updated = normalizer.normalize(
            ep.url,
            method=method,
            source="http_probing",
            stage_id=stage_def.stage_id,
            status_code=resp.status_code,
            content_type=ctype,
            reachable=True,
            evidence_ref="discovery/http_probes.json",
        )
        if updated is not None:
            updated.title = title
            updated.tested = True
            inventory.upsert_endpoint(updated)

        body_evidence_ref = str(getattr(resp, "_riftavyr_body_evidence_ref", "") or "")
        body_digest = str(getattr(resp, "_riftavyr_body_sha256", "") or "")
        if body_evidence_ref:
            response_body_evidence_saved += 1
        probe_records.append(
            {
                "endpoint_id": updated.endpoint_id if updated is not None else ep.endpoint_id,
                "url": updated.url if updated is not None else ep.url,
                "canonical_url": updated.canonical_url if updated is not None else ep.canonical_url,
                "method": method,
                "reachable": True,
                "status_code": resp.status_code,
                "server": str(resp.headers.get("Server", ""))[:120],
                "content_type": ctype,
                "content_length": len(resp.content or b""),
                "response_body_bytes_read": int(getattr(resp, "_riftavyr_body_bytes_streamed", getattr(resp, "_riftavyr_body_bytes_read", len(resp.content or b"")))),
                "response_body_preview_truncated": body_was_truncated,
                "response_body_evidence_complete": bool(body_evidence_ref) or not bool(getattr(resp, "_riftavyr_body_bytes_streamed", 0)),
                "response_body_evidence_ref": body_evidence_ref,
                "response_body_sha256": body_digest if resp.content else "",
                "title": title,
                "body_preview": re.sub(r"\s+", " ", text_preview[:1024]).strip(),
                "redirect_location": _safe_location(
                    ep.url, resp.headers.get("Location", ""), normalizer, stage_def.stage_id
                ),
                "technologies": merged_tech,
                "open_ports": nmap_map.get(ep.hostname, []),
                "elapsed_ms": elapsed_ms,
            }
        )

    # Discover server-advertised methods with safe OPTIONS requests only. This
    # inventories potentially supported write methods without invoking them.
    method_discovery: list[dict[str, Any]] = []
    method_discovery_skipped = 0
    method_discovery_attempted = 0
    method_discovery_scope_blocked = 0
    method_discovery_unreachable_excluded = 0
    method_discovery_budget_exhausted = False
    method_discovery_enabled = bool(
        ctx.config.get("limits", {}).get("http_method_discovery_enabled", False)
    )
    if method_discovery_enabled:
        option_targets = []
        seen_option_urls: set[str] = set()
        for ep in candidates:
            url = str(ep.canonical_url or ep.url)
            if ep.method != "GET" or url in seen_option_urls:
                continue
            seen_option_urls.add(url)
            if ep.endpoint_id not in reachable_probe_ids:
                method_discovery_unreachable_excluded += 1
                continue
            option_targets.append((ep, url))
        for ep, url in option_targets:
            if budget_exhausted or method_discovery_budget_exhausted:
                method_discovery_skipped += 1
                continue
            try:
                parsed_options_url = urlsplit(url)
                options_origin = f"{parsed_options_url.scheme}://{parsed_options_url.netloc}"
                options_response = None
                for options_attempt in range(_PROBE_RETRIES + 1):
                    try:
                        options_response = client.request(
                            "OPTIONS", url, stage_id=stage_def.stage_id,
                            headers={
                                "Origin": options_origin,
                                "Access-Control-Request-Method": "GET",
                            },
                            allow_redirects=False,
                        )
                        break
                    except requests.exceptions.SSLError:
                        raise
                    except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
                        options_backoff = 2.0 * (options_attempt + 1)
                        if options_attempt >= _PROBE_RETRIES:
                            raise
                        time.sleep(options_backoff)
                if options_response is None:
                    method_discovery_skipped += 1
                    continue
                method_discovery_attempted += 1
                advertised = set()
                for header_name in ("Allow", "Access-Control-Allow-Methods"):
                    raw_header = str(options_response.headers.get(header_name, "") or "")
                    advertised.update(
                        method.strip().upper()
                        for method in raw_header.split(",")
                        if method.strip() and method.strip().upper() in {
                            "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"
                        }
                    )
                advertised_endpoint_ids: list[str] = []
                for advertised_method in sorted(advertised):
                    if advertised_method == "GET":
                        continue
                    advertised_endpoint = normalizer.normalize(
                        url,
                        method=advertised_method,
                        source="http_method_discovery",
                        stage_id=stage_def.stage_id,
                        evidence_ref="discovery/http_probes.json",
                        tags=["method_advertised", "not_executed"],
                    )
                    if advertised_endpoint is not None:
                        inventory.upsert_endpoint(advertised_endpoint)
                        advertised_endpoint_ids.append(advertised_endpoint.endpoint_id)
                method_discovery.append({
                    "endpoint_id": ep.endpoint_id,
                    "url": url,
                    "options_status": int(options_response.status_code),
                    "advertised_methods": sorted(advertised),
                    "advertised_endpoint_ids": advertised_endpoint_ids,
                    "advertisement_sources": [
                        name for name in ("Allow", "Access-Control-Allow-Methods")
                        if str(options_response.headers.get(name, "") or "").strip()
                    ],
                    "state_changing_methods_executed": [],
                    "execution_mode": "options_inventory_only",
                })
            except ResourceLimitExceeded as exc:
                if "Response body" not in str(exc):
                    method_discovery_budget_exhausted = True
                method_discovery_skipped += 1
            except ScopeViolationError:
                method_discovery_scope_blocked += 1
            except requests.RequestException:
                method_discovery_skipped += 1
        # OPTIONS method inventory is supplementary metadata. Its failures are
        # preserved in the artifact and must not be recorded as primary target
        # skips in CoverageTracker, which would incorrectly block HTTP coverage.

    if budget_exhausted:
        ctx.coverage.record_skipped_check(
            stage_def.stage_id, "http_resource_budget", "Scan-wide resource budget exhausted during probing"
        )
    baseline = []
    for probe in probe_records:
        item = make_item("http_probe", {
            "url": probe.get("url"), "status": probe.get("status_code"),
            "title": probe.get("title", ""), "tech": probe.get("technologies", []),
            "webserver": probe.get("webserver", ""), "source": "http_probe_baseline",
        })
        if item is not None:
            baseline.append(("http_probe_baseline", item))
    initial_failure = ""
    attempted_before_convergence = tested + failed
    initial_fail_ratio = (failed / attempted_before_convergence) if attempted_before_convergence else 0.0
    if not candidates or tested == 0 or budget_exhausted or deadline_skipped > 0 or initial_fail_ratio > float(ctx.config.get("limits", {}).get("http_probe_max_failure_ratio", 0.5)):
        initial_failure = "initial HTTP probing was empty, partial, or blocked by per-operation resource admission"
    convergence, cumulative = ctx.run_stage_convergence(
        stage=stage_def.stage_id, kind="http_probe", baseline=baseline,
        # Never launch enrichment retries after the scan-wide governor has stopped
        # requests; that would consume more orchestration time without adding coverage.
        followup_tools=() if budget_exhausted else ("httpx", "whatweb"),
        baseline_failure=initial_failure,
    )
    existing_probe_urls = {str(row.get("url") or "") for row in probe_records}
    for record in cumulative.snapshot()["items"]:
        data = dict(record.get("data") or {})
        url = str(data.get("url") or record.get("identity") or "")
        if not url or url in existing_probe_urls:
            continue
        sources = record.get("sources") or []
        source = str((sources[-1] if sources else {}).get("tool") or data.get("source") or "convergence")
        endpoint = normalizer.normalize(
            url, method="GET", source=source, stage_id=stage_def.stage_id,
            status_code=data.get("status"), content_type=data.get("content_type", ""),
            reachable=True, evidence_ref="discovery/http_probes.json",
        )
        if endpoint is None:
            continue
        inventory.upsert_endpoint(endpoint)
        probe_records.append({
            "endpoint_id": endpoint.endpoint_id, "url": endpoint.url,
            "status_code": data.get("status"), "title": data.get("title", ""),
            "technologies": data.get("tech", []), "webserver": data.get("webserver", ""),
            "reachable": True, "source": source,
        })
        existing_probe_urls.add(url)
    # Convergence runs optional httpx/whatweb enrichment over the already-probed
    # baseline. Keep its resource exhaustion separate from the primary HTTP request
    # budget: optional enrichment must never convert complete primary coverage into
    # a PARTIAL stage. Preserve all unfinished work in the convergence artifact.
    enrichment_budget_exhausted = convergence.state == "budget_exhausted"
    enrichment_unfinished_count = len(convergence.unfinished)
    convergence_blocks_success = _convergence_blocks_http_stage(initial_failure, convergence)

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "external_tools_used": sorted(tools_used),
        "external_tools_note": external_tools_note,
        "deduplicated_skipped": dedup_skipped,
        "budget_exhausted": budget_exhausted,
        "enrichment": {
            "state": convergence.state,
            "budget_exhausted": enrichment_budget_exhausted,
            "unfinished_count": enrichment_unfinished_count,
            "unfinished_by_category": dict(
                Counter(str(row.get("category") or "unknown") for row in convergence.unfinished)
            ),
        },
        "deadline_skipped": deadline_skipped,
        "oversize_skipped": oversize,
        "response_body_preview_truncated_count": response_body_truncated,
        "response_body_evidence_saved_count": response_body_evidence_saved,
        "budget_skipped": budget_skipped,
        "budget_skipped_targets": budget_skipped_targets,
        "policy_exclusions": {"read_only_request_policy": unsafe_skipped},
        "method_discovery": {
            "enabled": method_discovery_enabled,
            "targets_attempted": method_discovery_attempted,
            "targets_skipped": method_discovery_skipped,
            "targets_scope_blocked": method_discovery_scope_blocked,
            "targets_unreachable_excluded": method_discovery_unreachable_excluded,
            "budget_exhausted": method_discovery_budget_exhausted,
            "advertisements": method_discovery,
        },
        "probes": probe_records,
        "canonical_findings": classify_all(cumulative.snapshot()["items"], "http_probing"),
        "convergence": convergence.to_dict(),
    }
    from security_analyzer.core.stage_quality import attach_quality, build_http_quality  # stage-quality hook
    attach_quality(payload, build_http_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("discovery/http_probes.json", payload)
    inventory.save(stage_id=stage_def.stage_id)

    # Historical/wayback URLs routinely time out; a few dead URLs must not mark the
    # whole stage PARTIAL. Only a high failure ratio or a truncated run does.
    attempted = tested + failed
    fail_ratio = (failed / attempted) if attempted else 0.0
    max_fail_ratio = float(ctx.config.get("limits", {}).get("http_probe_max_failure_ratio", 0.5))
    status = (
        StageStatus.PARTIAL
        if (not candidates or tested == 0 or budget_exhausted or budget_skipped > 0
                or deadline_skipped > 0 or oversize > 0
                or fail_ratio > max_fail_ratio or convergence_blocks_success)
        else StageStatus.SUCCESS
    )

    emit_progress(
        100,
        100,
        f"HTTP probing finished: {tested} tested, {failed} failed, {deadline_skipped} not started",
    )
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"Probed {tested} reachable endpoint(s), {failed} unreachable"
            + (f" ({dedup_skipped} duplicate URL(s) deduplicated)" if dedup_skipped else "")
            + (f"; {deadline_skipped} not probed (per-operation resource admission timeout)" if deadline_skipped else "")
            + (f"; {response_body_truncated} response body preview(s) truncated at the configured memory-safety threshold" if response_body_truncated else "")
            + (f"; {unsafe_skipped} endpoint(s) excluded by the read-only safety policy" if unsafe_skipped else "")
            + (f"; {budget_skipped} eligible endpoint(s) not probed by the scan-wide resource budget" if budget_skipped else "")
            + ("; scan resource budget exhausted" if budget_exhausted else "")
        ),
        artifacts=["discovery/http_probes.json", "inventory/unified_endpoints.json", "inventory/contributions/http_probing.json"],
        metrics={
            # The denominator contains only unique, in-scope, read-only endpoints.
            # Policy-excluded endpoints are disclosed separately and are not falsely
            # represented as failed coverage.
            "targets_total": len(candidates),
            "targets_tested": tested + failed,
            "targets_skipped": budget_skipped + deadline_skipped + oversize,
            "targets_reachable": tested,
            "targets_unreachable": failed,
            "unreachable_ratio": round(fail_ratio, 3),
            "read_only_policy_exclusions": unsafe_skipped,
            "method_discovery_targets_attempted": method_discovery_attempted,
            "method_discovery_incomplete_count": method_discovery_skipped,
            "method_discovery_budget_exhausted": int(method_discovery_budget_exhausted),
            "method_discovery_scope_exclusions": method_discovery_scope_blocked,
            "method_discovery_targets_unreachable_excluded": method_discovery_unreachable_excluded,
            "method_discovered_count": sum(len(row.get("advertised_methods", [])) for row in method_discovery),
            "budget_skipped": budget_skipped,
            "deadline_skipped": deadline_skipped,
            "oversize_skipped": oversize,
            "response_body_truncated": response_body_truncated,
            "method_discovery_targets_total": (
                method_discovery_attempted + method_discovery_skipped + method_discovery_scope_blocked
                + method_discovery_unreachable_excluded
            ),
        },
    )
