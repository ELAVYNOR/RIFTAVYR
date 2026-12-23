"""Rootless wire-level evidence for Step 9 (network_packet_analysis).

Used when a raw packet capture is impossible (tshark/dumpcap lacks OS privileges, tshark is not
installed, ...). It does NOT sniff anything and does NOT pretend to be a PCAP. For every in-scope
host that the scope engine approves, RIFTAVYR itself performs a small, bounded set of requests and
records what is visible on the wire:

* resolved IPs and TCP connect time to the scope-validated IP (the socket is opened to the IP the
  scope engine validated, so DNS rebinding cannot redirect it),
* the TLS handshake: protocol version, cipher suite, ALPN, certificate subject/issuer/expiry/SAN
  (and the certificate verification error, if any),
* one scoped HTTP GET through ScopedHttpClient (scope checks, governor, no redirects): status,
  HTTP version, latency, server header, content-length.

The artifact is clearly labelled mode="wire_metadata" so reports never confuse it with a capture.
"""
from __future__ import annotations

import contextlib
import hashlib
import socket
import ssl
import time
from collections import Counter
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import requests

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.exceptions import ScopeViolationError
from security_analyzer.core.stages.packet_capture import _host_urls, _resolve_ips
from security_analyzer.utils.http_client import ScopedHttpClient

try:  # pragma: no cover - import location differs between builds
    from security_analyzer.core.resource_governor import ResourceLimitExceeded
except Exception:  # noqa: BLE001
    ResourceLimitExceeded = RuntimeError  # type: ignore[misc,assignment]

_WEAK_TLS = {"SSLv3", "TLSv1", "TLSv1.1"}
_CERT_SOON_DAYS = 14


def _name_tuple(rdns: Any) -> str:
    parts: list[str] = []
    for rdn in rdns or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _cert_summary(cert: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not cert:
        return out
    out["subject"] = _name_tuple(cert.get("subject"))
    out["issuer"] = _name_tuple(cert.get("issuer"))
    out["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), UTC)
            out["not_after"] = expires.isoformat()
            out["days_to_expiry"] = (expires - datetime.now(UTC)).days
        except (ValueError, OverflowError):
            out["not_after"] = str(not_after)
    return out


def probe_tls(ip: str, host: str, port: int, timeout: float) -> dict[str, Any]:
    """TCP connect + TLS handshake against a scope-validated IP. Never sends application data."""
    result: dict[str, Any] = {"ip": ip, "port": port}
    started = time.perf_counter()
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except OSError as exc:
        result["error"] = f"tcp_connect:{type(exc).__name__}"
        return result
    result["tcp_connect_ms"] = round((time.perf_counter() - started) * 1000, 1)
    try:
        for verify in (True, False):
            context = ssl.create_default_context()
            context.set_alpn_protocols(["h2", "http/1.1"])
            if not verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            t1 = time.perf_counter()
            try:
                raw.settimeout(timeout)
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    result["tls_handshake_ms"] = round((time.perf_counter() - t1) * 1000, 1)
                    result["tls_version"] = tls.version()
                    cipher = tls.cipher()
                    if cipher:
                        result["cipher"] = cipher[0]
                        result["cipher_bits"] = cipher[2]
                    result["alpn"] = tls.selected_alpn_protocol()
                    result["certificate_verified"] = verify
                    if verify:
                        result.update(_cert_summary(tls.getpeercert() or {}))
                    else:
                        der = tls.getpeercert(binary_form=True)
                        if der:
                            result["cert_sha256"] = hashlib.sha256(der).hexdigest()
                return result
            except ssl.SSLCertVerificationError as exc:
                result["certificate_verify_error"] = str(exc.verify_message or exc)[:160]
                # the failed handshake closed the socket; reconnect once without verification
                raw = socket.create_connection((ip, port), timeout=timeout)
                continue
            except (ssl.SSLError, OSError) as exc:
                result["error"] = f"tls:{type(exc).__name__}"
                return result
    finally:
        with contextlib.suppress(OSError):
            raw.close()
    return result


def _notable(host_row: dict[str, Any]) -> list[str]:
    notes: list[str] = []
    for ep in host_row.get("endpoints", []):
        ver = ep.get("tls_version")
        if ver in _WEAK_TLS:
            notes.append(f"{host_row['hostname']}: negotiated {ver}")
        if ep.get("certificate_verify_error"):
            notes.append(f"{host_row['hostname']}: certificate verification: {ep['certificate_verify_error']}")
        days = ep.get("days_to_expiry")
        if isinstance(days, int) and days <= _CERT_SOON_DAYS:
            notes.append(f"{host_row['hostname']}: certificate expires in {days} day(s)")
    return notes


def collect_wire_metadata(ctx, stage_def, cfg: dict[str, Any], *, reason: str = "") -> dict[str, Any] | None:
    """Return the artifact payload, or None when no in-scope host produced any evidence."""
    check_dns = bool(ctx.config.get("scope", {}).get("check_dns", True))
    timeouts = ctx.config.get("timeouts", {})
    # Per-request timeouts remain hang detection; the host/IP inventory is not
    # truncated by a stage deadline.
    connect_to = max(0.1, float(timeouts.get("http_connect_sec", 10)))
    read_to = max(0.1, float(timeouts.get("http_read_sec", 20)))
    governor = getattr(ctx, "resource_governor", None)

    client = ScopedHttpClient(
        ctx.scope_engine, coverage=ctx.coverage, connect_timeout=connect_to, read_timeout=read_to,
        max_redirects=0, check_dns=check_dns, governor=governor,
        assessment_mode=get_assessment_mode(ctx.config),
    )

    hosts: list[dict[str, Any]] = []
    unreachable: list[dict[str, str]] = []
    out_of_scope = 0
    budget_hit = False
    pending_targets: list[str] = []

    urls = _host_urls(ctx)
    for host_index, url in enumerate(urls):
        decision = ctx.scope_engine.evaluate_url(url, check_dns=check_dns)
        if not decision.allowed:
            reason_text = str(decision.reason)
            if "dns resolution failed" in reason_text.lower() or "no valid ip addresses resolved" in reason_text.lower():
                pending_targets.append(url)
                ctx.coverage.record_skipped_check(
                    stage_def.stage_id, f"dns_resolution:{url}", reason_text
                )
            else:
                out_of_scope += 1
                ctx.coverage.record_skipped_check(stage_def.stage_id, "wire_evidence_target", reason_text)
            continue
        parts = urlsplit(decision.normalized_url)
        host = (parts.hostname or "").lower()
        scheme = parts.scheme
        port = parts.port or (443 if scheme == "https" else 80)
        ips = list(decision.resolved_ips or []) or _resolve_ips(host, port)
        row: dict[str, Any] = {"hostname": host, "url": decision.normalized_url, "scheme": scheme,
                               "port": port, "ips": ips, "endpoints": [], "http": None}

        for _ip_index, ip in enumerate(ips):
            try:
                if governor is not None:
                    governor.acquire_request(decision.normalized_url, timeout=connect_to)
            except ResourceLimitExceeded:
                budget_hit = True
                pending_targets.append(decision.normalized_url)
                pending_targets.extend(urls[host_index + 1:])
                break
            try:
                if scheme == "https":
                    row["endpoints"].append(probe_tls(ip, host, port, connect_to))
                else:
                    t0 = time.perf_counter()
                    try:
                        socket.create_connection((ip, port), timeout=connect_to).close()
                        row["endpoints"].append({"ip": ip, "port": port,
                                                 "tcp_connect_ms": round((time.perf_counter() - t0) * 1000, 1)})
                    except OSError as exc:
                        row["endpoints"].append({"ip": ip, "port": port, "error": f"tcp_connect:{type(exc).__name__}"})
            finally:
                if governor is not None:
                    governor.release_request()
        if budget_hit:
            break

        try:
            t0 = time.perf_counter()
            resp = client.get(decision.normalized_url, stage_id=stage_def.stage_id, allow_redirects=False)
            version = getattr(getattr(resp, "raw", None), "version", None)
            row["http"] = {
                "status_code": resp.status_code,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                "http_version": {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(version or 0, "unknown"),
                "server": (resp.headers.get("Server") or "")[:80],
                "content_length": len(resp.content or b""),
            }
        except ResourceLimitExceeded:
            budget_hit = True
            pending_targets.extend(urls[host_index + 1:])
            break
        except (ScopeViolationError, requests.RequestException):
            pass

        good = bool(row["http"]) or any("error" not in ep for ep in row["endpoints"])
        if good:
            ctx.coverage.record_target_tested(stage_def.stage_id, decision.normalized_url,
                                              status_code=(row["http"] or {}).get("status_code"))
            hosts.append(row)
        else:
            unreachable.append({"url": decision.normalized_url, "error": "no_wire_response"})
            ctx.coverage.record_request_failure(stage_def.stage_id, decision.normalized_url, "no_wire_response")

    if not hosts:
        return None

    tls_versions = Counter(ep["tls_version"] for h in hosts for ep in h["endpoints"] if ep.get("tls_version"))
    ciphers = Counter(ep["cipher"] for h in hosts for ep in h["endpoints"] if ep.get("cipher"))
    alpn = Counter(str(ep["alpn"]) for h in hosts for ep in h["endpoints"] if ep.get("alpn"))
    notable = [n for h in hosts for n in _notable(h)]
    return {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id, "stage_id": stage_def.stage_id,
        "status": "PARTIAL", "mode": "wire_metadata",
        "tools": {"wire_metadata": {"status": "SUCCESS", "hosts": len(hosts),
                                    "tls_endpoints": sum(1 for h in hosts for ep in h["endpoints"] if ep.get("tls_version"))}},
        "note": ("Not a raw packet capture. RIFTAVYR performed scope-checked connections itself and recorded "
                 "TCP/TLS/HTTP wire metadata. Enable raw capture for packet-level data."),
        "capture_unavailable_reason": reason,
        "generated_at": datetime.now(UTC).isoformat(),
        "summary": {"hosts_probed": len(hosts), "tls_versions": dict(tls_versions), "cipher_suites": dict(ciphers),
                    "alpn": dict(alpn), "notable": notable},
        "unreachable_targets": unreachable,
        "out_of_scope_hosts_skipped": out_of_scope,
        "resource_budget_reached": budget_hit,
        "pending_targets": pending_targets,
        "hosts": hosts,
    }
