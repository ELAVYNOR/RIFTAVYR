from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import logging
import os
import re
import ssl
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import urlsplit

from security_analyzer.core.egress import scope_proxy_parts
from security_analyzer.core.exceptions import ScopeViolationError
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.models.finding import Severity
from security_analyzer.runtime.binary_resolver import scanner_binary


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.strip().lower() == "localhost"


def _parse_cert_time(raw_value: str | None) -> datetime | None:
    if not raw_value:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(raw_value, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def _local_proxy_parts(proxy_url: str) -> tuple[str, int]:
    parts = scope_proxy_parts(proxy_url)
    if parts is None:
        raise ValueError("TLS inspection requires an approved scope-aware HTTP proxy")
    return parts


LEGACY_TLS_VERSIONS: tuple[tuple[str, ssl.TLSVersion], ...] = (
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
)

_TESTSSL_SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": Severity.CRITICAL.value,
    "HIGH": Severity.HIGH.value,
    "MEDIUM": Severity.MEDIUM.value,
    "LOW": Severity.LOW.value,
    "WARN": Severity.LOW.value,
}
_CIPHER_ID = re.compile(r"^(?:cipher-|cipher_x|cipherlist_(?!OBSOLETED|LOW|3DES|EXPORT|NULL|aNULL))", re.I)


def _map_testssl_findings(
    raw_items: Iterable[dict[str, Any]],
    location: str,
    existing_categories: set[str],
) -> list[dict[str, Any]]:
    mapped: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    not_testable: list[str] = []
    cipher_names: list[str] = []

    for item in raw_items:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("id", "")).strip()
        raw_sev = str(item.get("severity", "")).strip().upper()
        finding_text = str(item.get("finding", "")).strip()
        low = finding_text.lower()
        if not check_id:
            continue
        if check_id in seen_ids:
            continue
        if any(marker in low for marker in ("not tested", "proxies do not support", "client problem")):
            not_testable.append(check_id)
            seen_ids.add(check_id)
            continue
        if raw_sev not in _TESTSSL_SEVERITY_MAP:
            continue

        # Avoid duplicating findings already emitted by the native Python TLS check
        if check_id in {"TLS1", "TLS1_1"} and "tls_legacy_protocol" in existing_categories:
            continue
        if check_id == "cert_expirationStatus" and (
            "tls_certificate_expired" in existing_categories
            or "tls_certificate_expiring_soon" in existing_categories
        ):
            continue
        if check_id == "cert_chain_of_trust" and "tls_certificate_invalid" in existing_categories:
            continue

        seen_ids.add(check_id)
        if _CIPHER_ID.match(check_id) and raw_sev in {"LOW", "WARN"}:
            cipher_names.append(check_id)
            continue
        cve = str(item.get("cve", "")).strip()
        cwe = str(item.get("cwe", "")).strip()
        suffix_parts = [p for p in (cve, cwe) if p]
        suffix = f" ({', '.join(suffix_parts)})" if suffix_parts else ""

        mapped.append({
            "category": f"testssl_{check_id.lower()[:64]}",
            "severity": _TESTSSL_SEVERITY_MAP[raw_sev],
            "title": f"TLS issue detected by testssl.sh ({check_id}){suffix}",
            "location": location,
            "evidence": finding_text or f"testssl.sh reported {raw_sev} for {check_id}",
            "source": "testssl.sh",
            "verification": "confirmed_by_testssl",
        })

    if cipher_names:
        mapped.append({
            "category": "testssl_cipher_suites_not_preferred",
            "severity": Severity.LOW.value,
            "title": f"{len(cipher_names)} non-preferred cipher suite(s) offered",
            "location": location,
            "evidence": ", ".join(sorted(cipher_names)),
            "source": "testssl.sh",
            "verification": "confirmed_by_testssl",
        })
    if not_testable:
        mapped.append({
            "category": "testssl_checks_not_testable",
            "severity": Severity.INFO.value,
            "title": f"{len(not_testable)} testssl check(s) could not run through the scope proxy",
            "location": location,
            "evidence": "Not tested (proxy limitation, not a vulnerability): " + ", ".join(sorted(not_testable)),
            "source": "testssl.sh",
            "verification": "not_confirmed_tool_limit",
        })

    return mapped


# testssl.sh exits with the number of findings it reported (0..N) on a normal run;
# its own error codes (bash/cmdline/connect/resource problems...) live at 240+.
_TESTSSL_ERROR_EXIT_MIN = 240
_TESTSSL_PROTOCOL_IDS = frozenset({"SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3"})
_TESTSSL_UNUSABLE_MARKERS = ("unable to connect", "fixme", "no connection", "client problem")


def _iter_json_array_file(path: Path, chunk_size: int = 1024 * 1024) -> Iterator[dict[str, Any]]:
    """Incrementally decode a top-level JSON array without loading the full report."""
    decoder = json.JSONDecoder()
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        buffer = ""
        position = 0
        started = False
        eof = False
        while True:
            if position > chunk_size:
                buffer = buffer[position:]
                position = 0
            if position >= len(buffer) and not eof:
                chunk = handle.read(chunk_size)
                if chunk:
                    buffer += chunk
                else:
                    eof = True
            while position < len(buffer) and buffer[position].isspace():
                position += 1
            if not started:
                if position >= len(buffer):
                    if eof:
                        raise ValueError("empty JSON report")
                    continue
                if buffer[position] != "[":
                    raise ValueError("testssl JSON root is not an array")
                position += 1
                started = True
                continue
            while position < len(buffer) and (buffer[position].isspace() or buffer[position] == ","):
                position += 1
            if position < len(buffer) and buffer[position] == "]":
                return
            if position >= len(buffer):
                if eof:
                    raise ValueError("unterminated JSON array")
                continue
            try:
                value, end = decoder.raw_decode(buffer, position)
            except json.JSONDecodeError:
                if eof:
                    raise ValueError("malformed JSON array")  # noqa: B904
                chunk = handle.read(chunk_size)
                if not chunk:
                    eof = True
                else:
                    buffer += chunk
                continue
            position = end
            if isinstance(value, dict):
                yield value


def _iter_testssl_report(path: Path) -> Iterator[dict[str, Any]]:
    """Yield testssl records; retain compatibility with the legacy object envelope."""
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        first = ""
        while not first:
            char = handle.read(1)
            if not char:
                raise ValueError("empty testssl JSON report")
            if not char.isspace():
                first = char
        if first == "[":
            yield from _iter_json_array_file(path)
            return
    # Legacy object envelopes are less common; keep compatibility, but expose that
    # schema as the only fallback that still requires a materialized JSON object.
    parsed = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    scan_results = parsed.get("scanResult") if isinstance(parsed, dict) else None
    if isinstance(scan_results, list):
        for entry in scan_results:
            if not isinstance(entry, dict):
                continue
            for section_value in entry.values():
                if isinstance(section_value, list):
                    for item in section_value:
                        if isinstance(item, dict):
                            yield item


def _testssl_report_usable(raw_items: Iterable[dict[str, Any]]) -> tuple[bool, str]:
    """True only when testssl actually talked to the server.

    A run whose every handshake failed (e.g. the proxy refused the tunnel) still
    produces a syntactically valid JSON report full of bogus results.
    """
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("id", "")).strip()
        text = str(item.get("finding", "")).casefold()
        if check_id.startswith("scanProblem") or check_id == "engine_problem":
            return False, f"testssl.sh reported a scan problem: {text[:120]}"
        if any(marker in text for marker in _TESTSSL_UNUSABLE_MARKERS):
            continue
        if check_id.startswith("cert_") or check_id in _TESTSSL_PROTOCOL_IDS:
            return True, ""
    return False, "testssl.sh could not connect to the origin (no usable handshake data in report)"


def _is_reusable_tls_result(result: Any) -> bool:
    """Reuse only completed TLS evidence; retry handshake and testssl failures."""
    return (
        isinstance(result, dict)
        and isinstance(result.get("certificate_valid"), bool)
        and result.get("testssl_status") == "completed"
        and not result.get("testssl_error")
    )


def _run_testssl(
    origin_url: str,
    *,
    proxy_url: str,
    timeout_sec: float,
    governor,
    existing_categories: set[str],
    connect_timeout_sec: float = 10.0,
    openssl_timeout_sec: float = 10.0,
) -> tuple[list[dict[str, Any]], bool, str]:
    binary = scanner_binary("testssl.sh")
    if not binary:
        return [], False, "testssl.sh is not installed"

    parsed = urlsplit(origin_url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or 443
    if not hostname:
        return [], False, "Missing hostname for testssl.sh"
    if _is_loopback_host(hostname):
        return [], False, "Skipped testssl.sh for loopback target"

    proxy_host, proxy_port = _local_proxy_parts(proxy_url)
    target_spec = f"{hostname}:{port}"

    with tempfile.TemporaryDirectory(prefix="security-analyzer-testssl-") as tmp_dir:
        out_json = Path(tmp_dir) / "testssl.json"
        cmd = [
            binary,
            "--quiet",
            "--color", "0",
            "--warnings", "off",
            "--connect-timeout", str(max(1, int(connect_timeout_sec))),
            "--openssl-timeout", str(max(1, int(openssl_timeout_sec))),
            "--proxy", f"{proxy_host}:{proxy_port}",
            # Let the scope proxy resolve and validate the hostname. Without this testssl
            # resolves locally and CONNECTs to raw IPs, which the scope engine denies
            # (IPs of an in-scope domain are not themselves in scope).
            "--ip", "proxy",
            "--nodns", "min",
            "--jsonfile", str(out_json),
            target_spec,
        ]
        try:
            proc = governor.run_process(
                cmd,
                timeout_sec=float(timeout_sec),
            )
        except ResourceLimitExceeded:
            return [], False, f"testssl.sh stopped by scan-wide resource budget ({timeout_sec:g}s)"
        except OSError as exc:
            return [], False, f"testssl.sh could not run ({type(exc).__name__})"

        if proc.timed_out or proc.inactivity_timed_out or proc.cancelled:
            reason = "cancelled" if proc.cancelled else (
                "inactivity watchdog" if proc.inactivity_timed_out else "execution timeout"
            )
            return [], False, f"testssl.sh stopped by {reason}"
        if proc.output_truncated:
            return [], False, "testssl.sh output exceeded the process-output budget"
        if proc.returncode < 0 or proc.returncode >= _TESTSSL_ERROR_EXIT_MIN:
            return [], False, f"testssl.sh exited with code {proc.returncode}"
        # 1..239 is testssl's finding count, not a failure.
        if not out_json.is_file() or out_json.stat().st_size == 0:
            return [], False, f"testssl.sh produced no JSON report (exit {proc.returncode})"

        try:
            usable, reason = _testssl_report_usable(_iter_testssl_report(out_json))
            if not usable:
                return [], False, reason
            findings = _map_testssl_findings(
                _iter_testssl_report(out_json), origin_url, existing_categories
            )
        except (json.JSONDecodeError, ValueError, OSError):
            return [], False, "testssl.sh produced unreadable JSON output"
        return findings, True, ""


def _probe_legacy_protocols(open_connection) -> dict[str, str]:
    """Probe each legacy protocol independently without sending application data."""
    results: dict[str, str] = {}
    for label, version in LEGACY_TLS_VERSIONS:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = version
            context.maximum_version = version
            context.set_ciphers("ALL:@SECLEVEL=0")
        except (ssl.SSLError, ValueError, AttributeError):
            results[label] = "untestable"
            continue

        connection = None
        try:
            connection = open_connection(context)
            results[label] = "supported"
        except ssl.SSLError as exc:
            reason = str(exc).upper()
            results[label] = (
                "not_supported"
                if any(
                    marker in reason
                    for marker in (
                        "PROTOCOL_VERSION",
                        "ALERT",
                        "HANDSHAKE_FAILURE",
                        "UNSUPPORTED",
                    )
                )
                else "untestable"
            )
        except (OSError, http.client.HTTPException):
            results[label] = "untestable"
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
    return results


def _inspect_tls_endpoint(
    url: str,
    scope_engine,
    timeout_sec: float = 10.0,
    governor=None,
    proxy_url: str = "",
    check_dns: bool = True,
) -> dict[str, Any]:
    """Inspect HTTPS through the local scope-aware CONNECT proxy."""
    decision = scope_engine.evaluate_url(url, check_dns=check_dns)
    if not decision.allowed:
        raise ScopeViolationError(
            f"Scope violation for {url!r}: {decision.reason}"
        )

    parsed = urlsplit(decision.normalized_url)
    if parsed.scheme.lower() != "https":
        raise ValueError("TLS posture scanner accepts HTTPS URLs only")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or 443
    if not hostname:
        raise ValueError("TLS target has no hostname")
    proxy_host, proxy_port = _local_proxy_parts(proxy_url)
    if governor is None:
        raise ResourceLimitExceeded(
            "TLS inspection requires the shared ResourceGovernor"
        )

    context = ssl.create_default_context()
    findings: list[dict[str, Any]] = []
    protocol_version = ""
    cipher_name = ""
    cert_valid: bool | None = None
    cert_error = ""
    not_after_iso = ""
    days_remaining: int | None = None
    subject_str = ""
    issuer_str = ""
    request_slot = False
    connection: http.client.HTTPSConnection | None = None

    try:
        effective_timeout = float(timeout_sec)
        if governor is not None:
            governor.acquire_request(
                decision.normalized_url,
                timeout=timeout_sec,
            )
            request_slot = True
            effective_timeout = governor.remaining_sec(timeout_sec)

        connection = http.client.HTTPSConnection(
            proxy_host,
            proxy_port,
            timeout=effective_timeout,
            context=context,
        )
        connection.set_tunnel(hostname, port)
        connection.connect()

        tls_sock = connection.sock
        if tls_sock is None:
            raise OSError("TLS proxy tunnel did not establish a socket")

        protocol_version = tls_sock.version() or ""
        cipher_tuple = tls_sock.cipher()
        cipher_name = cipher_tuple[0] if cipher_tuple else ""
        cert = tls_sock.getpeercert() or {}
        cert_valid = True
        subject_str = str(cert.get("subject", ""))[:500]
        issuer_str = str(cert.get("issuer", ""))[:500]

        not_after_dt = _parse_cert_time(cert.get("notAfter"))
        if not_after_dt is not None:
            not_after_iso = not_after_dt.isoformat()
            days_remaining = int(
                (not_after_dt - datetime.now(UTC)).total_seconds() // 86400
            )
            if days_remaining < 0:
                findings.append({
                    "category": "tls_certificate_expired",
                    "severity": Severity.HIGH.value,
                    "title": "TLS certificate has expired",
                    "location": decision.normalized_url,
                    "evidence": f"Certificate expired on {not_after_iso}",
                })
            elif days_remaining < 14:
                findings.append({
                    "category": "tls_certificate_expiring_soon",
                    "severity": Severity.LOW.value,
                    "title": "TLS certificate expires within 14 days",
                    "location": decision.normalized_url,
                    "evidence": f"Expires in {days_remaining} day(s) ({not_after_iso})",
                })

    except ssl.SSLCertVerificationError as exc:
        cert_valid = False
        cert_error = str(exc)[:300]
        expired = "expired" in cert_error.lower()
        findings.append({
            "category": "tls_certificate_expired" if expired else "tls_certificate_invalid",
            "severity": Severity.HIGH.value,
            "title": (
                "TLS certificate has expired"
                if expired
                else "TLS certificate chain or hostname verification failed"
            ),
            "location": decision.normalized_url,
            "evidence": cert_error,
        })
    except TimeoutError as exc:
        cert_valid = None
        cert_error = f"Connection timed out: {type(exc).__name__}"
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        cert_valid = None
        cert_error = f"TLS connection could not be completed: {type(exc).__name__}"
    finally:
        if connection is not None:
            connection.close()
        if request_slot:
            governor.release_request()

    legacy_probe: dict[str, str] = {}
    if cert_valid is not None or cert_error.startswith("TLS connection"):
        class _ConnectionLease:
            def __init__(self, connection, request_governor) -> None:
                self.connection = connection
                self.request_governor = request_governor

            def close(self) -> None:
                try:
                    self.connection.close()
                finally:
                    self.request_governor.release_request()

        def _open_legacy(context: ssl.SSLContext):
            request_timeout = max(0.1, float(timeout_sec))
            governor.acquire_request(
                decision.normalized_url,
                timeout=request_timeout,
            )
            legacy_connection = None
            try:
                legacy_connection = http.client.HTTPSConnection(
                    proxy_host,
                    proxy_port,
                    timeout=request_timeout,
                    context=context,
                )
                legacy_connection.set_tunnel(hostname, port)
                legacy_connection.connect()
                return _ConnectionLease(legacy_connection, governor)
            except Exception:
                try:
                    if legacy_connection is not None:
                        legacy_connection.close()
                finally:
                    governor.release_request()
                raise

        legacy_probe = _probe_legacy_protocols(_open_legacy)
        for label, outcome in legacy_probe.items():
            if outcome == "supported" and label != protocol_version:
                findings.append({
                    "category": "tls_legacy_protocol",
                    "severity": Severity.MEDIUM.value,
                    "title": f"Server accepts legacy protocol {label}",
                    "location": decision.normalized_url,
                    "evidence": f"A handshake limited to {label} succeeded",
                })

    if protocol_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append({
            "category": "tls_legacy_protocol",
            "severity": Severity.MEDIUM.value,
            "title": f"Legacy transport protocol negotiated ({protocol_version})",
            "location": decision.normalized_url,
            "evidence": f"Negotiated {protocol_version} with cipher {cipher_name}",
        })

    return {
        "url": decision.normalized_url,
        "hostname": hostname,
        "destination_validation": "scope-aware-proxy",
        "port": port,
        "protocol_version": protocol_version,
        "cipher": cipher_name,
        "certificate_valid": cert_valid,
        "certificate_error": cert_error,
        "not_after": not_after_iso,
        "days_remaining": days_remaining,
        "subject": subject_str,
        "issuer": issuer_str,
        "legacy_protocol_probe": legacy_probe,
        "testssl_used": False,
        "findings": findings,
    }


def run_online_security_checks(
    ctx: ExecutionContext,
    stage_def: StageDefinition,
) -> StageResult:
    inventory = UnifiedEndpointInventory(ctx.workspace)
    result_journal = "analysis/tls_posture_results.jsonl"
    finding_journal = "analysis/tls_posture_findings.jsonl"
    task_journal = "analysis/tls_posture_tasks.jsonl"
    for journal in (result_journal, finding_journal, task_journal):
        ctx.workspace.resolve_path(journal).touch(exist_ok=True)
    timeouts = ctx.config.get("timeouts", {})
    timeout_sec = float(timeouts.get("tls_sec", 10.0))
    testssl_timeout_sec = float(timeouts.get("testssl_sec", max(timeout_sec * 30, 300.0)))
    check_dns = bool(ctx.config.get("scope", {}).get("check_dns", True))
    testssl_connect_timeout_sec = float(timeouts.get("testssl_connect_sec", 10.0))
    testssl_openssl_timeout_sec = float(timeouts.get("testssl_openssl_sec", 10.0))
    https_origins: dict[str, str] = {}
    for record in inventory.all_endpoints():
        if record.scheme != "https" or record.excluded:
            continue
        parsed = urlsplit(record.canonical_url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        origin = f"https://[{host}]" if ":" in host else f"https://{host}"
        if port != 443:
            origin += f":{port}"
        https_origins.setdefault(origin, origin + "/")
    # Unreachable origins remain eligible tasks: attempting TLS distinguishes
    # transport failure from a host that was never assessed.
    if not https_origins and urlsplit(ctx.target).scheme.lower() == "https":
        decision = ctx.scope_engine.evaluate_url(ctx.target, check_dns=check_dns)
        if decision.allowed:
            parsed = urlsplit(decision.normalized_url)
            host = parsed.hostname or ""
            port = parsed.port or 443
            origin = f"https://[{host}]" if ":" in host else f"https://{host}"
            if port != 443:
                origin += f":{port}"
            https_origins[origin] = origin + "/"
        else:
            ctx.coverage.record_skipped_check(
                stage_def.stage_id, "tls_target_url", decision.reason
            )

    if not https_origins:
        reason = "No in-scope HTTPS origins discovered for TLS posture inspection"
        ctx.coverage.record_skipped_check(
            stage_def.stage_id, "tls_inspection", reason
        )
        ctx.workspace.write_json_atomic(
            "analysis/tls_posture.json",
            {
                "schema_version": "1.0",
                "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id,
                "generated_at": datetime.now(UTC).isoformat(),
                "results": [],
                "findings": [],
                "notes": [reason],
            },
        )
        return StageResult(
            stage_id=stage_def.stage_id,
            status=StageStatus.SKIPPED,
            summary=reason,
            artifacts=["analysis/tls_posture.json", result_journal, finding_journal, task_journal],
            metrics={"targets_total": 0, "targets_tested": 0, "targets_skipped": 0},
        )

    proxy_url = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
    egress_enforced = os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1"
    try:
        if not egress_enforced:
            raise ValueError("egress enforcement marker is missing")
        _local_proxy_parts(proxy_url)
    except ValueError as exc:
        reason = f"TLS inspection skipped: {exc}"
        ctx.coverage.record_skipped_check(
            stage_def.stage_id, "tls_egress_proxy", reason
        )
        ctx.workspace.write_json_atomic(
            "analysis/tls_posture.json",
            {
                "schema_version": "1.0",
                "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id,
                "generated_at": datetime.now(UTC).isoformat(),
                "results": [],
                "findings": [],
                "notes": [reason],
            },
        )
        return StageResult(
            stage_id=stage_def.stage_id,
            status=StageStatus.PARTIAL,
            summary=reason,
            artifacts=["analysis/tls_posture.json", result_journal, finding_journal, task_journal],
            metrics={
                "targets_total": len(https_origins),
                "targets_tested": 0,
                "targets_skipped": len(https_origins),
            },
        )

    if ctx.resource_governor is None:
        reason = "TLS inspection skipped: shared ResourceGovernor is unavailable"
        ctx.coverage.record_skipped_check(
            stage_def.stage_id, "tls_resource_governor", reason
        )
        ctx.workspace.write_json_atomic(
            "analysis/tls_posture.json",
            {
                "schema_version": "1.0",
                "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id,
                "generated_at": datetime.now(UTC).isoformat(),
                "results": [],
                "findings": [],
                "notes": [reason],
            },
        )
        return StageResult(
            stage_id=stage_def.stage_id,
            status=StageStatus.PARTIAL,
            summary=reason,
            artifacts=["analysis/tls_posture.json", result_journal, finding_journal, task_journal],
            metrics={
                "targets_total": len(https_origins),
                "targets_tested": 0,
                "targets_skipped": len(https_origins),
            },
        )

    task_path = ctx.workspace.resolve_path(task_journal)
    latest_tasks: dict[str, dict[str, Any]] = {}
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

    result_path = ctx.workspace.resolve_path(result_journal)
    cached_results: dict[str, dict[str, Any]] = {}
    if result_path.is_file():
        with result_path.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                result = row.get("result")
                if (
                    row.get("scan_id") == ctx.workspace.scan_id
                    and row.get("stage_id") == stage_def.stage_id
                    and isinstance(result, dict)
                    and result.get("url")
                    and _is_reusable_tls_result(result)
                ):
                    cached_results[str(result["url"])] = result

    results: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    notes: list[str] = []
    optional_notes: list[str] = []
    tested = 0
    testssl_used_any = False
    handshake_failed = 0
    testssl_failures = 0
    budget_stopped = False

    def record_task(origin_url: str, state: str, *, reason: str = "", error_class: str = "") -> None:
        task_id = hashlib.sha256(
            f"{stage_def.stage_id}\\0{origin_url}".encode("utf-8", errors="replace")
        ).hexdigest()
        previous = latest_tasks.get(task_id, {})
        attempt_count = int(previous.get("attempt_count", 0) or 0)
        if state == "running":
            attempt_count += 1
        row = {
            "schema_version": 1, "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "task_id": task_id,
            "idempotency_key": task_id, "target": origin_url,
            "state": state, "attempt_count": attempt_count,
            "error_class": error_class, "reason": reason[:500],
            "recorded_at": datetime.now(UTC).isoformat(),
        }
        ctx.workspace.append_jsonl(task_journal, row)
        latest_tasks[task_id] = row
    target_host = (urlsplit(ctx.target).hostname or "").lower()
    ordered_origins = sorted(
        https_origins.values(),
        key=lambda o: (0 if (urlsplit(o).hostname or "").lower() == target_host else 1, o),
    )

    for origin_index, origin_url in enumerate(ordered_origins):
        task_id = hashlib.sha256(
            f"{stage_def.stage_id}\\0{origin_url}".encode("utf-8", errors="replace")
        ).hexdigest()
        prior_state = str(latest_tasks.get(task_id, {}).get("state") or "")
        cached = cached_results.get(origin_url)
        if cached is not None or prior_state == "excluded":
            if cached is not None:
                results.append(cached)
                all_findings.extend(cached.get("findings") or [])
                testssl_used_any = testssl_used_any or bool(cached.get("testssl_used"))
                if cached.get("testssl_error"):
                    testssl_failures += 1
                    optional_notes.append(f"{origin_url}: {cached['testssl_error']}")
                if cached.get("certificate_valid") is None:
                    handshake_failed += 1
                    notes.append(f"{origin_url}: {cached.get('certificate_error') or 'TLS handshake failed'}")
                    ctx.coverage.record_skipped_check(
                        stage_def.stage_id, "tls_handshake",
                        f"{origin_url}: {cached.get('certificate_error') or 'TLS handshake failed'}",
                    )
                else:
                    tested += 1
                    ctx.coverage.record_target_tested(
                        stage_def.stage_id, origin_url,
                        metadata={
                            "tls_version": cached.get("protocol_version"),
                            "certificate_valid": cached.get("certificate_valid"),
                        },
                    )
            continue
        record_task(origin_url, "running")
        try:
            result = _inspect_tls_endpoint(
                origin_url,
                ctx.scope_engine,
                timeout_sec=timeout_sec,
                governor=ctx.resource_governor,
                proxy_url=proxy_url,
                check_dns=check_dns,
            )
            legacy_vals = list(result.get("legacy_protocol_probe", {}).values())
            if legacy_vals and all(v == "untestable" for v in legacy_vals):
                # Legacy-version probing is supplemental. A local OpenSSL build or
                # intermediary may be unable to negotiate obsolete protocols even
                # when the primary TLS handshake completed. Preserve this limitation
                # in the artifact without marking the whole origin as unprocessed.
                optional_notes.append(
                    f"{origin_url}: legacy protocol probe unavailable in the local OpenSSL/network environment"
                )
            if result["certificate_valid"] is not None:
                existing_cats = {f["category"] for f in result["findings"]}
                testssl_findings, testssl_ok, testssl_err = _run_testssl(
                    origin_url,
                    proxy_url=proxy_url,
                    timeout_sec=testssl_timeout_sec,
                    governor=ctx.resource_governor,
                    existing_categories=existing_cats,
                    connect_timeout_sec=testssl_connect_timeout_sec,
                    openssl_timeout_sec=testssl_openssl_timeout_sec,
                )
                if testssl_ok:
                    result["testssl_used"] = True
                    result["testssl_status"] = "completed"
                    testssl_used_any = True
                    result["findings"].extend(testssl_findings)
                elif testssl_err:
                    result["testssl_status"] = "failed"
                    result["testssl_error"] = testssl_err
                    testssl_failures += 1
                    optional_notes.append(f"{origin_url}: {testssl_err}")
                    ctx.coverage.record_skipped_check(
                        stage_def.stage_id, "testssl.sh", f"{origin_url}: {testssl_err}"
                    )

            results.append(result)
            ctx.workspace.append_jsonl(result_journal, {
                "schema_version": 1, "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id, "result": result,
            })
            all_findings.extend(result["findings"])
            for finding in result["findings"]:
                ctx.workspace.append_jsonl(finding_journal, {
                    "schema_version": 1, "scan_id": ctx.workspace.scan_id,
                    "stage_id": stage_def.stage_id, "finding": finding,
                })
            if result["certificate_valid"] is None:
                record_task(
                    origin_url,
                    "failed",
                    reason=result.get("certificate_error") or "TLS handshake did not complete",
                    error_class="tls_handshake",
                )
                handshake_failed += 1
                notes.append(
                    f"{origin_url}: {result['certificate_error'] or 'TLS handshake failed'}"
                )
                ctx.coverage.record_skipped_check(
                    stage_def.stage_id,
                    "tls_handshake",
                    f"{origin_url}: {result['certificate_error'] or 'TLS handshake failed'}",
                )
            else:
                record_task(origin_url, "completed")
                tested += 1
                ctx.coverage.record_target_tested(
                    stage_def.stage_id,
                    origin_url,
                    metadata={
                        "tls_version": result["protocol_version"],
                        "certificate_valid": result["certificate_valid"],
                    },
                )
        except ResourceLimitExceeded as exc:
            notes.append(f"TLS checks paused by resource admission; remaining origins are resumable: {exc}")
            ctx.coverage.record_skipped_check(stage_def.stage_id, "tls_resource_budget", str(exc))
            for pending_origin in ordered_origins[origin_index:]:
                record_task(
                    pending_origin, "pending_resume",
                    reason="Resource admission prevented TLS inspection",
                    error_class="resource_admission",
                )
            budget_stopped = True
            break
        except ScopeViolationError as exc:
            notes.append(f"{origin_url}: {type(exc).__name__}")
            ctx.coverage.record_skipped_check(
                stage_def.stage_id, "tls_scope_exclusion", f"{origin_url}: {type(exc).__name__}",
            )
            record_task(origin_url, "excluded", reason=str(exc), error_class="scope")
        except (OSError, ValueError, ssl.SSLError, http.client.HTTPException) as exc:
            notes.append(f"{origin_url}: {type(exc).__name__}")
            ctx.coverage.record_skipped_check(
                stage_def.stage_id,
                "tls_inspection",
                f"{origin_url}: {type(exc).__name__}",
            )
            record_task(origin_url, "failed", reason=str(exc), error_class=type(exc).__name__)

    findings_path = ctx.workspace.resolve_path(finding_journal)
    findings_path.unlink(missing_ok=True)
    for result in results:
        for finding in result.get("findings") or []:
            ctx.workspace.append_jsonl(finding_journal, {
                "schema_version": 1, "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id, "finding": finding,
            })

    payload = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "results_journal": result_journal,
        "findings_journal": finding_journal,
        "task_ledger": task_journal,
        "external_tools_used": ["testssl.sh"] if testssl_used_any else [],
        "results": results,
        "findings": all_findings,
        "notes": notes + optional_notes,
        "optional_probe_notes": optional_notes,
    }
    from security_analyzer.core.stage_quality import attach_quality, build_tls_quality  # stage-quality hook
    attach_quality(payload, build_tls_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/tls_posture.json", payload)

    skipped = max(0, len(https_origins) - tested)
    # A missing origin remains PARTIAL; the watcher may continue only the validated transport-only case.
    attempted = tested + handshake_failed
    fail_ratio = (handshake_failed / attempted) if attempted else 0.0
    max_fail_ratio = float(ctx.config.get("limits", {}).get("tls_max_failure_ratio", 0.5))
    # Keep unavailable origins visible as PARTIAL, but allow downstream stages
    # to use the completed evidence when every remaining gap is a transport-level
    # handshake failure and the configured failure ratio is still acceptable.
    transport_only_partial = (
        tested > 0
        and skipped > 0
        and skipped == handshake_failed
        and not budget_stopped
        and fail_ratio <= max_fail_ratio
    )
    status = (
        StageStatus.PARTIAL
        if tested == 0 or budget_stopped or skipped > 0 or fail_ratio > max_fail_ratio or testssl_failures > 0
        else StageStatus.SUCCESS
    )
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"Inspected {tested}/{len(https_origins)} HTTPS origin(s); "
            f"{len(all_findings)} finding(s)"
            + (f"; {'; '.join(notes)}" if notes else "")
        ),
        artifacts=["analysis/tls_posture.json", result_journal, finding_journal, task_journal],
        metrics={
            "targets_total": len(https_origins),
            "targets_tested": tested,
            "targets_skipped": skipped,
            "handshake_failures": handshake_failed,
            "testssl_failures": testssl_failures,
            "transport_only_partial": transport_only_partial,
        },
        reusable_partial=transport_only_partial,
    )
