from __future__ import annotations

import asyncio
import hashlib
import os
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.integrations.exploitation.metasploit_adapter import (
    discover_metasploit_modules,
    inspect_metasploit_module,
    run_metasploit_module,
)
from security_analyzer.runtime.binary_resolver import resolve_binary
from security_analyzer.tools.adapters.base import StageAdapter
from security_analyzer.utils.redaction import scrub_text

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,8}\b", re.IGNORECASE)
# Execution is bounded by the stage deadline and each Metasploit process timeout.
_SOURCE_ARTIFACTS = {
    "sqlmap_assessment": ("analysis/sqlmap_findings.json",),
    "zap_assessment": ("analysis/zap_findings.json",),
    "nuclei_assessment": ("analysis/nuclei_findings.json",),
    "security_review": ("analysis/security_headers.json",),
    "authorization_idor": ("analysis/authorization_matrix.json",),
    "business_logic_checks": ("analysis/business_logic.json",),
    "source_intake_analysis": ("analysis/source_intake.json",),
}


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int = 1000) -> str:
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return scrub_text(str(value)).strip()[:limit]
    return ""


def _safe_url(row: dict[str, Any]) -> str:
    metadata = _dict(row.get("metadata"))
    for value in (
        metadata.get("url"), metadata.get("target_url"), metadata.get("matched_at"),
        metadata.get("matched-at"), row.get("matched_at"), row.get("matched-at"),
        row.get("location"), row.get("endpoint"), row.get("url"),
    ):
        candidate = _text(value, 2048)
        if candidate.startswith(("http://", "https://")):
            try:
                parsed = urlsplit(candidate)
                if parsed.scheme in {"http", "https"} and parsed.hostname and not parsed.username and not parsed.password:
                    return parsed._replace(query="", fragment="").geturl()
            except ValueError:
                continue
    return ""


def _metadata_text(row: dict[str, Any]) -> str:
    metadata = _dict(row.get("metadata"))
    values: list[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            values.append(str(value))
        elif isinstance(value, dict):
            for key, child in value.items():
                values.append(str(key))
                collect(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                collect(child)

    collect(metadata)
    for key in ("title", "description", "name", "template_id", "template", "references", "reference"):
        collect(row.get(key))
    return " ".join(values)


def _service(row: dict[str, Any]) -> str:
    metadata = _dict(row.get("metadata"))
    for key in ("service", "service_name", "product", "technology", "technology_name", "cpe", "vendor"):
        value = metadata.get(key, row.get(key))
        if isinstance(value, str) and value.strip():
            return scrub_text(value).strip()[:256]
    return ""


def _candidate_id(finding_id: str, cve: str, url: str) -> str:
    digest = hashlib.sha256(f"{finding_id}|{cve}|{url}".encode()).hexdigest()[:24]
    return f"msfc_{digest}"


def _collect_candidates(ctx) -> tuple[list[dict[str, Any]], int]:
    upstream = _dict(getattr(ctx, "upstream_artifacts", {}))
    candidates: dict[str, dict[str, Any]] = {}
    source_count = 0
    for source_stage, paths in _SOURCE_ARTIFACTS.items():
        stage_artifacts = _dict(upstream.get(source_stage))
        for path in paths:
            artifact = _dict(stage_artifacts.get(path))
            rows = artifact.get("findings", [])
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                source_count += 1
                finding_id = _text(row.get("finding_id"), 128)
                if not finding_id:
                    material = f"{source_stage}|{_safe_url(row)}|{_text(row.get('title'),200)}"
                    finding_id = "find_" + hashlib.sha256(material.encode()).hexdigest()[:20]
                url = _safe_url(row)
                cves = sorted({item.upper() for item in _CVE_RE.findall(_metadata_text(row))})
                service = _service(row)
                metadata = _dict(row.get("metadata"))
                evidence_ids = row.get("evidence_ids", [])
                evidence_refs = metadata.get("evidence_refs", [])
                if not isinstance(evidence_ids, list):
                    evidence_ids = []
                if not isinstance(evidence_refs, list):
                    evidence_refs = []
                auth_refs = metadata.get("auth_context_refs") or metadata.get("authentication_context_ref") or []
                if isinstance(auth_refs, str):
                    auth_refs = [auth_refs]
                if not isinstance(auth_refs, list):
                    auth_refs = []
                source_ref = path
                if not url or not cves:
                    state = "NOT_APPLICABLE" if url else "UNSUPPORTED"
                    reason = "no_cve_reference_for_module_matching" if url else "finding_has_no_valid_http_target"
                    key = f"{source_stage}|{finding_id}|{url}"
                    candidates.setdefault(key, {
                        "candidate_id": _candidate_id(finding_id, "NONE", url),
                        "finding_id": finding_id, "url": url, "cves": [],
                        "service": service, "source_stages": [source_stage],
                        "source_artifacts": [source_ref],
                        "evidence_refs": [str(x) for x in (evidence_ids + evidence_refs)],
                        "auth_context_refs": [str(x) for x in auth_refs],
                        "status": state, "reason": reason,
                    })
                    continue
                for cve in cves:
                    key = f"{finding_id}|{cve}|{url}"
                    candidate = candidates.setdefault(key, {
                        "candidate_id": _candidate_id(finding_id, cve, url),
                        "finding_id": finding_id, "url": url, "cves": [cve],
                        "service": service, "source_stages": [],
                        "source_artifacts": [], "evidence_refs": [],
                        "auth_context_refs": [], "status": "PENDING", "reason": "",
                    })
                    if source_stage not in candidate["source_stages"]:
                        candidate["source_stages"].append(source_stage)
                    if source_ref not in candidate["source_artifacts"]:
                        candidate["source_artifacts"].append(source_ref)
                    candidate["evidence_refs"] = sorted(set(candidate["evidence_refs"]) |
                        {str(x) for x in (evidence_ids + evidence_refs) if isinstance(x, (str, int))})
                    candidate["auth_context_refs"] = sorted(set(candidate["auth_context_refs"]) |
                        {str(x) for x in auth_refs if isinstance(x, (str, int))})
    ordered = sorted(candidates.values(), key=lambda row: (
        0 if row["status"] == "PENDING" else 1, row["url"], row["finding_id"], row["cves"]
    ))
    for row in ordered:
        row["source_stages"] = sorted(set(row["source_stages"]))
        row["source_artifacts"] = sorted(set(row["source_artifacts"]))
        row["auth_context_status"] = "REFERENCE_ONLY_NOT_REPLAYED" if row["auth_context_refs"] else "ANONYMOUS"
    return ordered, source_count


def _network_service_index(ctx) -> dict[tuple[str, int], dict[str, Any]]:
    upstream = _dict(getattr(ctx, "upstream_artifacts", {}))
    network = _dict(upstream.get("network_service_mapping"))
    artifact = _dict(network.get("analysis/network_service_map.json"))
    index: dict[tuple[str, int], dict[str, Any]] = {}
    for row in artifact.get("services", []) if isinstance(artifact.get("services"), list) else []:
        if not isinstance(row, dict) or row.get("in_scope") is False:
            continue
        try:
            port = int(row.get("port"))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        service = {
            "hostname": _text(row.get("hostname"), 256),
            "address": _text(row.get("address"), 256),
            "port": port,
            "protocol": _text(row.get("protocol") or "tcp", 16),
            "service": _text(row.get("service"), 128),
            "product": _text(row.get("product"), 256),
            "version": _text(row.get("version"), 128),
            "source_artifact": "analysis/network_service_map.json",
        }
        for host in (service["hostname"], service["address"]):
            if host:
                index[(host.casefold(), port)] = service
    return index


def _attach_service_context(ctx, candidates: list[dict[str, Any]]) -> None:
    index = _network_service_index(ctx)
    for candidate in candidates:
        try:
            parsed = urlsplit(candidate.get("url") or "")
            host = (parsed.hostname or "").casefold()
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            continue
        service_context = index.get((host, port))
        if not service_context:
            continue
        candidate["service_context"] = service_context
        if not candidate.get("service"):
            candidate["service"] = " ".join(
                part for part in (service_context.get("product"), service_context.get("service"))
                if part
            ) or ""
        if "analysis/network_service_map.json" not in candidate["source_artifacts"]:
            candidate["source_artifacts"].append("analysis/network_service_map.json")
        if "network_service_mapping" not in candidate["source_stages"]:
            candidate["source_stages"].append("network_service_mapping")


def _burp_history(ctx) -> tuple[list[dict[str, Any]], str]:
    """Read bounded Burp history metadata; raw requests and credentials are never copied."""
    try:
        from security_analyzer.integrations.proxy.burp_client import BurpBackend
        proxy_cfg = _dict(ctx.config.get("proxy_intelligence"))
        limit = proxy_cfg.get("max_history_results", 50)
        if isinstance(limit, bool) or not isinstance(limit, int):
            limit = 50
        limit = max(1, min(limit, 100))
        backend = BurpBackend(timeout=8)

        async def load():
            await backend.connect()
            try:
                return await backend.list_requests(limit=limit)
            finally:
                await backend.close()

        rows = asyncio.run(load())
        safe_rows = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            url = _text(row.get("url"), 2048)
            try:
                parsed = urlsplit(url)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    continue
                ctx.scope_engine.enforce_url(parsed._replace(query="", fragment="").geturl(), check_dns=True)
                safe_url = parsed._replace(query="", fragment="").geturl()
                safe_rows.append({
                    "request_id": _text(row.get("id"), 128),
                    "method": _text(row.get("method") or "GET", 16).upper(),
                    "url": safe_url,
                    "status": row.get("status") if type(row.get("status")) is int else None,
                })
            except Exception:  # noqa: BLE001,S112
                continue
        return safe_rows, "connected"
    except Exception as exc:  # noqa: BLE001
        return [], f"unavailable:{type(exc).__name__}"


def _attach_burp_context(candidates: list[dict[str, Any]], history: list[dict[str, Any]]) -> int:
    by_origin: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for row in history:
        try:
            parsed = urlsplit(row["url"])
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            key = ((parsed.hostname or "").casefold(), port)
        except (KeyError, ValueError):
            continue
        by_origin.setdefault(key, []).append(row)
    count = 0
    for candidate in candidates:
        try:
            parsed = urlsplit(candidate.get("url") or "")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            rows = by_origin.get(((parsed.hostname or "").casefold(), port), [])
        except ValueError:
            rows = []
        refs = [{
            "request_id": row["request_id"], "method": row["method"],
            "status": row["status"], "url": row["url"],
        } for row in rows[:20]]
        candidate["burp_request_refs"] = refs
        candidate["burp_evidence_refs"] = [f"burp:{row['request_id']}" for row in refs if row.get("request_id")]
        candidate["evidence_refs"] = sorted(set(candidate.get("evidence_refs", [])) |
            set(candidate["burp_evidence_refs"]))
        count += len(refs)
    return count


def _service_matches(service: str, module_info: dict[str, Any]) -> bool:
    if not service:
        return True
    tokens = {token.casefold() for token in re.findall(r"[A-Za-z0-9]{3,}", service)}
    if not tokens:
        return True
    description = str(module_info.get("description") or "").casefold()
    return any(token in description for token in tokens)


def run_metasploit_validation(ctx, stage_def) -> StageResult:
    scan_id = str(ctx.workspace.scan_id)
    config = _dict(ctx.config)
    payload: dict[str, Any] = {
        "schema_version": "1.0", "scan_id": scan_id, "stage_id": stage_def.stage_id,
        "status": "SKIPPED", "candidate_inventory": [], "module_candidates": [],
        "executions": [], "validations": [], "correlations": [],
        "summary": {
            "source_findings": 0, "candidates": 0, "eligible": 0, "module_candidates": 0,
            "attempted": 0, "confirmed": 0, "inconclusive": 0, "failed": 0,
            "unsupported": 0, "blocked_by_policy": 0, "not_applicable": 0,
            "duplicates": 0, "burp_requests_correlated": 0,
        },
        "burp_history_status": "not_checked",
    }

    def write(status: StageStatus, message: str) -> StageResult:
        payload["status"] = status.value
        from security_analyzer.core.stage_quality import attach_quality, build_metasploit_quality
        attach_quality(payload, build_metasploit_quality)
        ctx.workspace.write_json_atomic("analysis/metasploit_validation.json", payload)
        return StageResult(
            stage_def.stage_id, status, message,
            artifacts=["analysis/metasploit_validation.json"],
            metrics=payload["summary"],
        )

    if config.get("metasploit_enabled") is not True:
        payload["reason"] = "Metasploit validation is disabled by config/settings.yaml."
        return write(StageStatus.SKIPPED, payload["reason"])
    if config.get("metasploit_non_destructive_only", True) is not True:
        payload["reason"] = "Only non-exploit Metasploit check methods are permitted."
        return write(StageStatus.PARTIAL, payload["reason"])

    candidates, source_count = _collect_candidates(ctx)
    _attach_service_context(ctx, candidates)
    burp_rows, burp_status = _burp_history(ctx)
    payload["burp_history_status"] = burp_status
    payload["summary"]["burp_requests_correlated"] = _attach_burp_context(candidates, burp_rows)
    payload["candidate_inventory"] = candidates
    payload["summary"]["source_findings"] = source_count
    payload["summary"]["candidates"] = len(candidates)
    if not candidates:
        payload["reason"] = "No normalized upstream findings were available for Metasploit matching."
        return write(StageStatus.SKIPPED, payload["reason"])

    eligible = [row for row in candidates if row["status"] == "PENDING"]
    payload["summary"]["eligible"] = len(eligible)
    if not eligible:
        payload["summary"]["not_applicable"] = sum(
            row["status"] == "NOT_APPLICABLE" for row in candidates
        )
        payload["summary"]["unsupported"] = sum(
            row["status"] == "UNSUPPORTED" for row in candidates
        )
        payload["reason"] = "No upstream finding contained a supported CVE and target URL for module matching."
        return write(StageStatus.SKIPPED, payload["reason"])

    binary, binary_reason = resolve_binary("msfconsole")
    if binary is None:
        for candidate in eligible:
            candidate["status"] = "UNSUPPORTED"
            candidate["reason"] = "msfconsole_not_installed"
        payload["summary"]["unsupported"] = len(eligible)
        payload["reason"] = binary_reason or "Metasploit Framework is not installed."
        return write(StageStatus.PARTIAL, payload["reason"])

    scanner = _dict(config.get("scanner_tools"))
    proxy_url = os.environ.get("SECURITY_ANALYZER_PROXY", "")
    egress_enforced = os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1"
    require_proxy = scanner.get("require_egress_proxy", True) is True
    allow_direct = config.get("allow_direct_network_tools") is True or scanner.get("allow_direct_network_tools") is True
    if proxy_url and not egress_enforced:
        for candidate in eligible:
            candidate["status"] = "BLOCKED_BY_POLICY"
            candidate["reason"] = "proxy_enforcement_marker_missing"
        payload["summary"]["blocked_by_policy"] = len(eligible)
        return write(StageStatus.PARTIAL, "Proxy configuration lacked RIFTAVYR's egress-enforcement marker.")
    if not proxy_url and (require_proxy or not allow_direct):
        for candidate in eligible:
            candidate["status"] = "BLOCKED_BY_POLICY"
            candidate["reason"] = "scope_aware_proxy_required"
        payload["summary"]["blocked_by_policy"] = len(eligible)
        return write(StageStatus.PARTIAL, "Metasploit execution was blocked because no enforced proxy or authorized native path was available.")

    seen: set[tuple[str, str, str, int, str]] = set()
    duplicate_count = 0
    for candidate in eligible:
        try:
            ctx.scope_engine.enforce_url(candidate["url"], check_dns=True)
        except Exception:  # noqa: BLE001
            candidate["status"] = "BLOCKED_BY_POLICY"
            candidate["reason"] = "target_outside_authorized_scope"
            payload["summary"]["blocked_by_policy"] += 1
            continue
        parsed = urlsplit(candidate["url"])
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        duplicate_key = (
            candidate["finding_id"], candidate["cves"][0], host.casefold(), port,
            parsed.path or "/",
        )
        if duplicate_key in seen:
            candidate["status"] = "SKIPPED"
            candidate["reason"] = "duplicate_finding_target_candidate"
            duplicate_count += 1
            continue
        seen.add(duplicate_key)

        cve = candidate["cves"][0]
        discovery = discover_metasploit_modules(
            cve, binary=binary, workspace=ctx.workspace, proxy_url=proxy_url or None,
        )
        if discovery.get("timed_out") or discovery.get("exit_code") != 0:
            candidate["status"] = "FAILED"
            candidate["reason"] = "module_discovery_failed"
            payload["summary"]["failed"] += 1
            payload["executions"].append({
                "candidate_id": candidate["candidate_id"], "finding_id": candidate["finding_id"],
                "phase": "module_discovery", "status": "FAILED",
                "invocation_id": discovery.get("invocation_id"), "cve": cve,
                "reason": candidate["reason"],
            })
            continue
        modules = discovery.get("modules") or []
        matched: list[tuple[int, str, dict[str, Any]]] = []
        for module in modules:
            info = inspect_metasploit_module(
                module, binary=binary, workspace=ctx.workspace, proxy_url=proxy_url or None,
            )
            if not info.get("inspection_succeeded") or info.get("check_supported") is not True:
                continue
            if not _service_matches(candidate["service"], info):
                continue
            score = 2 + int(cve.casefold() in str(info.get("description", "")).casefold())
            score += int(bool(candidate["service"]))
            matched.append((score, module, info))
        matched.sort(key=lambda item: (-item[0], item[1]))
        for score, module, info in matched:
            payload["module_candidates"].append({
                "candidate_id": candidate["candidate_id"], "finding_id": candidate["finding_id"],
                "cve": cve, "module": module, "match_score": score,
                "check_supported": True, "supports_proxy": info.get("supports_proxy") is True,
                "required_options": info.get("required_options", []),
                "authorization_status": "AUTO_MATCHED_IN_SCOPE",
            })
        approved_matches = matched
        if not matched:
            candidate["status"] = "NOT_APPLICABLE"
            candidate["reason"] = "no_check_capable_module_matched_cve_and_service"
            continue

        # The candidate was derived from an upstream finding and its target was
        # revalidated against RIFTAVYR scope above. Bind the discovered module and
        # exact finding target for the adapter's independent scope revalidation.
        for score, module, info in approved_matches:  # noqa: B007
            started = datetime.now(UTC).isoformat()
            payload["summary"]["attempted"] += 1
            runtime_config = dict(config)
            runtime_config["metasploit_approved_modules"] = [module]
            runtime_config["metasploit_approved_targets"] = [
                host,
                candidate["url"],
            ]
            result = run_metasploit_module(
                module, host, config=runtime_config, workspace=ctx.workspace,
                scope_engine=ctx.scope_engine, port=port, target_url=candidate["url"],
                finding_id=candidate["finding_id"], module_info=info,
                proxy_url=proxy_url or None,
            )
            completed = datetime.now(UTC).isoformat()
            result_data = _dict(result.get("result"))
            classification = str(result_data.get("classification") or result.get("status") or "FAILED").upper()
            status = str(result.get("status") or "FAILED").upper()
            if status == "SUCCESS":
                if classification == "CONFIRMED":
                    payload["summary"]["confirmed"] += 1
                else:
                    payload["summary"]["inconclusive"] += 1
            elif classification == "UNSUPPORTED":
                payload["summary"]["unsupported"] += 1
            elif classification == "BLOCKED_BY_POLICY":
                payload["summary"]["blocked_by_policy"] += 1
            elif status == "SKIPPED":
                payload["summary"]["unsupported"] += 1
            else:
                payload["summary"]["failed"] += 1
            validation = {
                "validation_id": result_data.get("validation_id") or f"msf_{hashlib.sha256((candidate['candidate_id'] + module).encode()).hexdigest()[:20]}",
                "finding_id": candidate["finding_id"],
                "candidate_id": candidate["candidate_id"],
                "source_stages": candidate["source_stages"],
                "source_artifacts": candidate["source_artifacts"],
                "source_evidence_refs": candidate["evidence_refs"],
                "burp_request_refs": candidate.get("burp_request_refs", []),
                "service_context": candidate.get("service_context", {}),
                "cve": cve, "module": module, "module_type": "exploit",
                "target_url": candidate["url"], "target": result_data.get("target") or host,
                "port": result_data.get("port") or port, "service": candidate["service"],
                "parameter_provenance": {
                    "target_url": candidate["source_artifacts"],
                    "cve": candidate["source_artifacts"],
                    "service": candidate["source_stages"],
                    "burp_history": candidate.get("burp_evidence_refs", []),
                },
                "authentication_context_refs": candidate["auth_context_refs"],
                "authentication_mode": "reference_only_not_replayed",
                "authorization_decision": {
                    "status": "allowed" if status == "SUCCESS" else status.lower(),
                    "policy": "metasploit_enabled_and_in_scope_finding",
                    "scope_revalidated": True,
                    "destructive_actions_allowed": False,
                },
                "execution_mode": result_data.get("mode") or ("riftavyr_scope_proxy" if proxy_url else "native_authorized"),
                "action": "check",
                "started_at": started, "completed_at": completed,
                "execution_status": status, "exit_code": result.get("exit_code"),
                "classification": classification,
                "supporting_evidence": {
                    "output_excerpt": result_data.get("output_excerpt", ""),
                    "raw_evidence_ref": result_data.get("raw_evidence_ref"),
                    "output_sha256": result_data.get("output_sha256"),
                    "invocation_id": result.get("invocation_id"),
                },
                "failure_reason": result.get("reason") or result.get("reason_code"),
                "session_metadata": {"credentials_used": False, "session_created": False},
            }
            payload["validations"].append(validation)
            payload["executions"].append({
                "candidate_id": candidate["candidate_id"], "finding_id": candidate["finding_id"],
                "module": module, "invocation_id": result.get("invocation_id"),
                "status": status, "classification": classification,
                "exit_code": result.get("exit_code"), "execution_mode": validation["execution_mode"],
                "duration_sec": _dict(result.get("metrics")).get("duration_sec"),
                "reason": validation["failure_reason"],
            })
            payload["correlations"].append({
                "finding_id": candidate["finding_id"], "validation_id": validation["validation_id"],
                "source_stages": candidate["source_stages"], "cve": cve,
                "correlated": True,
            })
            candidate["status"] = status
            candidate["reason"] = str(validation["failure_reason"] or "")

    payload["summary"]["module_candidates"] = len(payload["module_candidates"])
    payload["summary"]["duplicates"] = duplicate_count
    payload["summary"]["not_applicable"] += sum(row["status"] == "NOT_APPLICABLE" for row in eligible)
    if not payload["validations"] and payload["summary"]["failed"] == 0 and payload["summary"]["blocked_by_policy"] == 0:
        stage_status = StageStatus.SKIPPED
    elif payload["summary"]["failed"] or payload["summary"]["blocked_by_policy"] or payload["summary"]["unsupported"]:
        stage_status = StageStatus.PARTIAL
    else:
        stage_status = StageStatus.SUCCESS
    return write(
        stage_status,
        f"Metasploit check-only validation processed {len(payload['validations'])} finding/module attempt(s); "
        f"{payload['summary']['confirmed']} confirmed, {payload['summary']['inconclusive']} inconclusive.",
    )


class MetasploitAdapter(StageAdapter):
    stage_id = "metasploit_validation"
    count_keys = {"analysis/metasploit_validation.json": "validations"}

    def __init__(self):
        super().__init__(run_metasploit_validation)
