from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.models.asset import make_asset_id
from security_analyzer.models.finding import FindingRecord, Severity, Verdict
from security_analyzer.integrations.cloud.assessor import assess_aws, assess_azure, assess_gcp
from security_analyzer.integrations.cloud.cli import ReadOnlyCli
from security_analyzer.integrations.cloud.iac import analyze_iac
from security_analyzer.integrations.cloud.orchestration import assess_docker, assess_kubernetes
from security_analyzer.integrations.cloud.scope import CloudScope
from security_analyzer.scanners.dns_infrastructure_scanner import run_server_dns_checks
from security_analyzer.core.assessment_mode import get_assessment_mode


_ARTIFACT = "analysis/cloud_assessment.json"


def _load_scope(ctx) -> tuple[CloudScope | None, str]:
    del ctx
    return None, ""


def _provider_result(name: str, cfg: dict[str, Any], fn, cli):
    if not cfg.get("enabled"):
        return [], [], {"status": "DISABLED"}
    try:
        assets, findings, status = fn(cli, cfg)
        return assets, findings, status
    except Exception as exc:
        return [], [], {"status": "FAILED", "error": type(exc).__name__}


def _scan_container_image_archives(
    ctx, source_root: Path | None, cli: ReadOnlyCli, settings: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Scan explicitly supplied local image archives; never pull registry images."""
    configured = settings.get("container_image_archives", [])
    if not isinstance(configured, list) or not configured:
        return [], [], []
    if source_root is None:
        return [], [], [{"archive": "", "status": "SKIPPED", "reason": "source_root_not_configured"}]

    from security_analyzer.integrations.sast.engine import SourceAnalysisEngine

    root = source_root.resolve(strict=True)
    engine = SourceAnalysisEngine(ctx.workspace, root)
    assets: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    statuses: list[dict[str, Any]] = []
    max_bytes = int(settings.get("max_container_image_archive_bytes", 2 * 1024 * 1024 * 1024))
    for raw_path in configured:
        if not isinstance(raw_path, str) or not raw_path or len(raw_path) > 512 or "\\" in raw_path or "\x00" in raw_path:
            statuses.append({"archive": "", "status": "FAILED", "reason": "invalid_archive_path"})
            continue
        relative = PurePosixPath(raw_path)
        if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
            statuses.append({"archive": raw_path[:256], "status": "FAILED", "reason": "archive_path_outside_source"})
            continue
        if relative.suffix.lower() not in {".tar", ".tgz", ".oci"} and not raw_path.lower().endswith(".tar.gz"):
            statuses.append({"archive": raw_path[:256], "status": "FAILED", "reason": "unsupported_archive_format"})
            continue
        candidate = root.joinpath(*relative.parts)
        current = root
        has_symlink = False
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                has_symlink = True
                break
        if has_symlink:
            statuses.append({"archive": relative.as_posix(), "status": "FAILED", "reason": "symlink_not_allowed"})
            continue
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root)
            if not resolved.is_file() or resolved.stat().st_size > max_bytes:
                raise ValueError("archive_missing_or_too_large")
        except (OSError, ValueError):
            statuses.append({"archive": relative.as_posix(), "status": "FAILED", "reason": "archive_missing_or_too_large"})
            continue

        data, meta = cli.json([
            "trivy", "image", "--input", str(resolved),
            "--scanners", "vuln", "--skip-db-update", "--skip-java-db-update",
            "--format", "json", "--quiet",
        ])
        status = str(meta.get("status", "FAILED"))
        if not isinstance(data, dict) or status != "SUCCESS":
            statuses.append({"archive": relative.as_posix(), "status": status,
                             "error": str(meta.get("error") or "image_scan_failed")[:128]})
            continue

        normalized = engine._normalize(
            "trivy",
            json.dumps(data, separators=(",", ":")),
            max_sections=None,
            max_records=None,
        )
        resource_id = relative.as_posix()
        archive_fingerprint = hashlib.sha256(
            f"{resource_id}:{resolved.stat().st_size}:{resolved.stat().st_mtime_ns}".encode()
        ).hexdigest()
        assets.append({
            "asset_id": "container_image_" + archive_fingerprint[:20],
            "provider": "container", "resource_type": "image_archive",
            "resource_id": resource_id, "account_project_subscription": "explicit_local_archive",
            "exposure_status": "LOCAL_ARTIFACT", "permission_context": "read_only_local_archive",
            "configuration_evidence": {"archive": resource_id, "size_bytes": resolved.stat().st_size},
        })
        recorded_findings = len(normalized)
        for item in normalized:
            fingerprint = hashlib.sha256(
                f"{archive_fingerprint}:{item.fingerprint}".encode()
            ).hexdigest()
            findings.append({
                "finding_id": "image_vuln_" + fingerprint[:20],
                "title": item.title, "category": "container_image_vulnerability",
                "severity": item.severity, "verdict": "LIKELY", "confidence": 0.78,
                "asset_id": "container_image_" + archive_fingerprint[:20],
                "endpoint_id": "container_image_" + archive_fingerprint[:20],
                "identity_id": "local_image_archive",
                "description": item.message[:1500],
                "remediation": "Upgrade the affected package to a fixed version and rebuild the image from a trusted base.",
                "scanner_source": "trivy_image",
                "metadata": {
                    "source_artifact": "analysis/cloud_assessment.json",
                    "provider": "container", "resource_id": resource_id,
                    "rule_id": item.rule_id, "verification_required": True,
                    "source_fingerprint": item.fingerprint,
                },
            })
        statuses.append({
            "archive": resource_id, "status": "SUCCESS",
            "findings_total": len(normalized),
            "findings_recorded": recorded_findings,
            "findings_truncated": False,
            "duration_sec": meta.get("duration_sec"),
        })
    return assets, findings, statuses


def run_cloud_assessment(ctx, stage_id: str) -> dict[str, Any]:
    settings = ctx.config.get("cloud_assessment") or {}
    started = datetime.now(UTC).isoformat()
    enabled = bool(settings.get("enabled", False))
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_id,
        "assessment_mode": get_assessment_mode(ctx.config),
        "assessment_status": "DISABLED" if not enabled else "PARTIAL",
        "read_only": True,
        "started_at": started,
        "finished_at": "",
        "scope_fingerprint": "",
        "providers": {},
        "assets": [],
        "findings": [],
        "container_image_scans": [],
        "iac": {"status": "DISABLED", "files_scanned": 0, "parse_errors": []},
        "evidence": {"ingested": 0, "errors": []},
        "errors": [],
    }
    if not enabled:
        payload["finished_at"] = datetime.now(UTC).isoformat()
        ctx.workspace.write_json_atomic(_ARTIFACT, payload)
        return payload

    try:
        cloud_scope, scope_error = _load_scope(ctx)
    except Exception as exc:
        payload["errors"].append({"component": "scope", "error": type(exc).__name__})
        cloud_scope, scope_error = None, "cloud_scope_invalid"
    if cloud_scope is None:
        payload["errors"].append({"component": "scope", "error": scope_error})
        payload["assessment_status"] = "PARTIAL"
    else:
        payload["scope_fingerprint"] = cloud_scope.fingerprint
        timeout = float(settings.get("timeout_sec", 60))
        cli = ReadOnlyCli(ctx.resource_governor, timeout_sec=timeout)
        providers = cloud_scope.raw.get("providers", {})
        for name, function in (
            ("aws", assess_aws), ("azure", assess_azure), ("gcp", assess_gcp),
            ("kubernetes", assess_kubernetes), ("docker", assess_docker),
        ):
            provider_cfg = providers.get(name, {})
            if not isinstance(provider_cfg, dict) or not provider_cfg.get("enabled"):
                payload["providers"][name] = {"status": "DISABLED"}
                continue
            if name == "aws":
                assets, findings, result = _provider_result(name, provider_cfg, function, cli)
            elif name == "azure":
                assets, findings, result = _provider_result(name, provider_cfg, function, cli)
            elif name == "gcp":
                assets, findings, result = _provider_result(name, provider_cfg, function, cli)
            else:
                assets, findings, result = _provider_result(name, provider_cfg, function, cli)
            payload["assets"].extend(assets)
            payload["findings"].extend(findings)
            payload["providers"][name] = result

    source_cfg = ctx.config.get("source") if isinstance(ctx.config, dict) else None
    source_root = Path(source_cfg.get("path")).expanduser() if isinstance(source_cfg, dict) and source_cfg.get("path") else None
    if settings.get("iac_enabled", True) and source_root:
        try:
            # Source path is validated by build_orchestrator; resolve again to prevent symlink substitution.
            resolved = source_root.resolve(strict=True)
            if source_root.is_symlink() or not resolved.is_dir():
                raise ValueError("source_root_not_safe")
            iac_result = analyze_iac(
                resolved,
                max_file_bytes=int(settings.get("max_iac_file_bytes", 2 * 1024 * 1024)),
            )
            payload["iac"] = {"status": "SUCCESS", **iac_result}
            payload["assets"].extend(iac_result.get("assets", []))
            payload["findings"].extend(iac_result.get("findings", []))
        except Exception as exc:
            payload["iac"] = {"status": "FAILED", "files_scanned": 0, "parse_errors": []}
            payload["errors"].append({"component": "iac", "error": type(exc).__name__})
    else:
        payload["iac"] = {
            "status": "SKIPPED" if settings.get("iac_enabled", True) else "DISABLED",
            "files_scanned": 0, "assets": [], "findings": [], "parse_errors": [],
            "reason": "no_explicit_source_path" if source_root is None else "iac_disabled",
        }

    # Trivy image assessment accepts only explicitly configured local archives.
    # It never resolves image names or pulls from a registry.
    source_root_for_images = None
    if source_root is not None:
        try:
            source_root_for_images = source_root.resolve(strict=True)
            if source_root.is_symlink() or not source_root_for_images.is_dir():
                source_root_for_images = None
        except OSError:
            source_root_for_images = None
    image_assets, image_findings, image_statuses = _scan_container_image_archives(
        ctx, source_root_for_images, cli if cloud_scope is not None else
        ReadOnlyCli(ctx.resource_governor, timeout_sec=float(settings.get("timeout_sec", 60))),
        settings,
    )
    payload["assets"].extend(image_assets)
    payload["findings"].extend(image_findings)
    payload["container_image_scans"] = image_statuses

    # Persist evidence through the existing immutable evidence registry. Raw provider
    # credentials are never included; only normalized, selected configuration fields.
    try:
        from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore
        with UnifiedEvidenceStore(ctx.workspace) as evidence_store:
            evidence_ids_by_resource: dict[str, str] = {}
            for asset in payload["assets"]:
                resource_id = str(asset.get("resource_id") or "")
                if not resource_id:
                    continue
                envelope = evidence_store.ingest(
                    source="infrastructure",
                    evidence_type="cloud_asset_configuration",
                    producer_id="cloud_infrastructure_assessment",
                    stage_id=stage_id,
                    summary=f"{asset.get('provider', 'unknown')} {asset.get('resource_type', 'resource')} inventory",
                    payload=asset,
                    metadata={"provider": asset.get("provider"), "resource_id": resource_id},
                )
                evidence_ids_by_resource[resource_id] = envelope.evidence_id
                asset["evidence_id"] = envelope.evidence_id
                payload["evidence"]["ingested"] += 1
            for finding in payload["findings"]:
                resource_id = str((finding.get("metadata") or {}).get("resource_id") or
                                  (finding.get("metadata") or {}).get("resource") or "")
                related = evidence_ids_by_resource.get(resource_id)
                envelope = evidence_store.ingest(
                    source="infrastructure",
                    evidence_type="cloud_configuration_observation",
                    producer_id="cloud_infrastructure_assessment",
                    stage_id=stage_id,
                    summary=str(finding.get("title") or "Cloud configuration observation"),
                    payload=finding,
                    metadata={"rule_id": finding.get("category"), "resource_id": resource_id},
                )
                finding["evidence_ids"] = [envelope.evidence_id] + ([related] if related else [])
                payload["evidence"]["ingested"] += 1
    except Exception as exc:
        payload["evidence"]["errors"].append(type(exc).__name__)

    statuses = [str(value.get("status", "")) for value in payload["providers"].values()]
    requested = [value for value in statuses if value not in {"DISABLED", ""}]
    image_requested = bool(settings.get("container_image_archives"))
    image_statuses = [str(item.get("status", "")) for item in payload["container_image_scans"]]
    image_success = any(value == "SUCCESS" for value in image_statuses)
    any_success = (
        any(value in {"SUCCESS", "PARTIAL"} for value in requested)
        or payload["iac"].get("status") == "SUCCESS"
        or image_success
    )
    if not requested and payload["iac"].get("status") in {"SKIPPED", "DISABLED"} and not image_requested:
        payload["assessment_status"] = "PARTIAL" if enabled else "DISABLED"
    elif any_success:
        providers_ok = all(value in {"SUCCESS", "DISABLED"} for value in requested)
        iac_ok = payload["iac"].get("status") in {"SUCCESS", "SKIPPED", "DISABLED"}
        images_ok = (not image_requested) or all(value == "SUCCESS" for value in image_statuses)
        payload["assessment_status"] = "SUCCESS" if providers_ok and iac_ok and images_ok else "PARTIAL"
    else:
        image_failed = any(value in {"FAILED", "UNAVAILABLE"} for value in image_statuses)
        payload["assessment_status"] = "FAILED" if requested or image_failed else "PARTIAL"

    if (payload["evidence"]["errors"] or payload["errors"]) and payload["assessment_status"] == "SUCCESS":
        payload["assessment_status"] = "PARTIAL"
    payload["asset_count"] = len(payload["assets"])
    payload["finding_count"] = len(payload["findings"])
    payload["finished_at"] = datetime.now(UTC).isoformat()
    ctx.workspace.write_json_atomic(_ARTIFACT, payload)
    return payload


def run_server_dns_checks_with_cloud(ctx, stage_def):
    """Preserve `dns_intelligence_validation` DNS checks and append the optional cloud assessment."""
    base = run_server_dns_checks(ctx, stage_def)
    try:
        cloud = run_cloud_assessment(ctx, stage_def.stage_id)
    except Exception as exc:
        cloud = {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "assessment_status": "FAILED",
            "read_only": True, "providers": {}, "assets": [], "findings": [],
            "container_image_scans": [],
            "iac": {"status": "FAILED", "files_scanned": 0, "parse_errors": []},
            "evidence": {"ingested": 0, "errors": [type(exc).__name__]},
            "errors": [{"component": "cloud_assessment", "error": type(exc).__name__}],
        }
        ctx.workspace.write_json_atomic(_ARTIFACT, cloud)

    artifacts = list(dict.fromkeys([*base.artifacts, _ARTIFACT]))
    status = base.status
    if cloud.get("assessment_status") in {"PARTIAL", "FAILED"} and status == StageStatus.SUCCESS:
        status = StageStatus.PARTIAL
    cloud_summary = (
        f"Cloud/infrastructure {cloud.get('assessment_status', 'UNKNOWN').lower()}: "
        f"{cloud.get('asset_count', len(cloud.get('assets', [])))} asset(s), "
        f"{cloud.get('finding_count', len(cloud.get('findings', [])))} candidate finding(s)"
    )
    return StageResult(
        stage_id=base.stage_id,
        status=status,
        summary=f"{base.summary}; {cloud_summary}",
        artifacts=artifacts,
        metrics={**base.metrics, "cloud_assets": len(cloud.get("assets", [])),
                 "cloud_candidate_findings": len(cloud.get("findings", []))},
        error=base.error,
        reusable_partial=base.reusable_partial,
    )


def run_dns_intelligence_validation(ctx, stage_def):
    """Run the existing DNS checks under the new `dns_intelligence_validation` identity and add DNSRecon."""
    from security_analyzer.runtime.stage_tool_client import StageToolClient

    base = run_server_dns_checks(ctx, stage_def)
    dnsrecon = StageToolClient.from_context(ctx, stage_def.stage_id).run("dnsrecon", ctx.target)
    try:
        payload = ctx.workspace.read_json("analysis/dns_infrastructure.json")
        payload["dnsrecon"] = {
            "status": "SUCCESS" if dnsrecon.ok else dnsrecon.category.upper(),
            "invocation_id": dnsrecon.invocation_id,
            "output_refs": list(dnsrecon.output_refs),
            "summary": dnsrecon.reason[:300] if dnsrecon.reason else "completed",
        }
        from security_analyzer.core.stage_quality import attach_quality, build_dns_quality  # stage-quality hook
        attach_quality(payload, build_dns_quality)  # stage-quality hook
        ctx.workspace.write_json_atomic("analysis/dns_infrastructure.json", payload)
    except (OSError, ValueError):
        pass
    status = base.status
    if not dnsrecon.ok and status == StageStatus.SUCCESS:
        status = StageStatus.PARTIAL
    return StageResult(
        stage_id=stage_def.stage_id, status=status,
        summary=f"{base.summary}; DNSRecon {'completed' if dnsrecon.ok else 'unavailable or incomplete'}",
        artifacts=list(base.artifacts),
        metrics={**base.metrics, "dnsrecon_invoked": 1, "dnsrecon_succeeded": int(dnsrecon.ok)},
        error=base.error, reusable_partial=base.reusable_partial,
    )


# Remote-access / data-store ports that should not normally be reachable from the internet.
_EXPOSED_SERVICE_RULES: dict[int, tuple[str, Severity, str]] = {
    21: ("FTP", Severity.MEDIUM, "Disable FTP or replace it with SFTP behind an allow-list."),
    22: ("SSH", Severity.LOW, "Restrict SSH to a VPN/bastion or an IP allow-list and enforce key-only authentication."),
    23: ("Telnet", Severity.HIGH, "Disable Telnet; use SSH behind an allow-list."),
    139: ("NetBIOS/SMB", Severity.HIGH, "Block SMB/NetBIOS at the perimeter."),
    445: ("SMB", Severity.HIGH, "Block SMB at the perimeter."),
    1433: ("Microsoft SQL Server", Severity.HIGH, "Do not expose databases publicly; restrict to private networks."),
    2375: ("Docker API (unencrypted)", Severity.HIGH, "Never expose the Docker API; bind it to localhost or use mTLS."),
    3306: ("MySQL", Severity.HIGH, "Do not expose databases publicly; restrict to private networks."),
    3389: ("RDP", Severity.HIGH, "Place RDP behind a VPN/gateway with MFA; do not expose it directly."),
    5432: ("PostgreSQL", Severity.HIGH, "Do not expose databases publicly; restrict to private networks."),
    5900: ("VNC", Severity.HIGH, "Do not expose VNC; tunnel it over SSH/VPN."),
    6379: ("Redis", Severity.HIGH, "Bind Redis to private interfaces and require authentication."),
    9200: ("Elasticsearch", Severity.HIGH, "Do not expose Elasticsearch publicly; require authentication."),
    11211: ("Memcached", Severity.HIGH, "Do not expose Memcached publicly."),
    27017: ("MongoDB", Severity.HIGH, "Do not expose MongoDB publicly; require authentication."),
}


def _passive_port_observations(ctx) -> list[dict[str, Any]]:
    """Open-port observations already collected by domain enumeration (BBOT OPEN_TCP_PORT events).

    These come from the scan's own recorded tool output, so reading them performs no new
    network activity. Only hostnames the active scope policy authorizes are returned.
    """
    observations: dict[tuple[str, int], dict[str, Any]] = {}
    try:
        index = ctx.workspace.read_json("artifacts/bbot.json")
    except (OSError, ValueError, KeyError):
        return []
    for entry in index.get("entries") or []:
        for rel in entry.get("artifact_paths") or []:
            if not str(rel).endswith("stdout.txt"):
                continue
            try:
                artifact_path = ctx.workspace.resolve_path(str(rel))
                with artifact_path.open("r", encoding="utf-8", errors="ignore") as stream:
                    for line in stream:
                        if '"OPEN_TCP_PORT"' not in line or not line.lstrip().startswith("{"):
                            continue
                        try:
                            event = json.loads(line)
                        except (TypeError, ValueError):
                            continue
                        if not isinstance(event, dict) or str(event.get("type", "")).upper() != "OPEN_TCP_PORT":
                            continue
                        host = str(event.get("host") or "").strip().lower()
                        try:
                            port = int(event.get("port"))
                        except (TypeError, ValueError):
                            continue
                        if not host or not 0 < port < 65536:
                            continue
                        try:
                            ctx.scope_engine.enforce_url(f"https://{host}/", check_dns=False)
                        except Exception:  # noqa: BLE001 - hostname not authorized: ignore
                            continue
                        resolved = [str(a) for a in (event.get("resolved_hosts") or []) if a]
                        observations.setdefault((host, port), {
                            "hostname": host, "port": port,
                            "address": resolved[0] if resolved else "",
                            "module": str(event.get("module") or "bbot"),
                        })
            except (OSError, ValueError):
                continue
    return list(observations.values())
    return list(observations.values())


def _exposure_findings(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for obs in observations:
        rule = _EXPOSED_SERVICE_RULES.get(obs["port"])
        if rule is None:
            continue
        label, severity, remediation = rule
        host, port, module = obs["hostname"], obs["port"], obs["module"]
        passive = module in {"shodan_idb", "shodan_dns"}
        findings.append(FindingRecord(
            title=f"{label} exposed to the internet on {host}:{port}",
            category="exposed_network_service",
            severity=severity,
            verdict=Verdict.LIKELY,
            confidence=0.5 if passive else 0.7,
            asset_id=make_asset_id(host),
            endpoint_id=f"net_{host}_{port}",
            identity_id="anonymous",
            description=(
                f"{label} (TCP/{port}) on {host}"
                + (f" ({obs['address']})" if obs["address"] else "")
                + f" was reported open by the '{module}' module during enumeration. "
                + ("This is passive third-party data and may be stale. " if passive else "")
                + "It was not re-verified here because direct port scanning of resolved IP "
                  "addresses is outside the authorized scope; confirm from an authorized vantage point."
            ),
            remediation=remediation,
            scanner_source="network_service_mapping",
            metadata={
                "url": f"https://{host}/", "hostname": host, "port": port,
                "protocol": "tcp", "observed_by": module, "address": obs["address"],
                "verification": "not independently verified",
            },
        ).to_dict())
    return findings


def run_network_service_mapping(ctx, stage_def):
    """Inventory services and run configured direct scanners on scoped hostnames."""
    import ipaddress

    from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
    from security_analyzer.runtime.stage_tool_client import StageToolClient

    inventory = UnifiedEndpointInventory(ctx.workspace)
    services = []
    asset_rows = inventory.all_assets()
    for asset in asset_rows:
        for address in asset.ip_addresses:
            for port in asset.ports:
                services.append({
                    "hostname": asset.hostname, "address": address, "port": port,
                    "in_scope": bool(asset.in_scope), "sources": list(asset.sources),
                })
    scanner_config = ctx.config.get("scanner_tools", {})
    scanner_config = scanner_config if isinstance(scanner_config, dict) else {}
    from security_analyzer.core.env_loader import resolve_flag
    direct_allowed = resolve_flag(
        scanner_config.get("allow_direct_network_tools"),
        "RIFTAVYR_ALLOW_DIRECT_NETWORK_TOOLS",
    )
    scope_ports = list(getattr(ctx.scope_engine.policy, "allowed_ports", []) or [])
    scan_ports = sorted({int(port) for port in scope_ports if 1 <= int(port) <= 65535})
    if not scan_ports:
        scan_ports = [80, 443]
    traceroute_port = 443 if 443 in scan_ports else scan_ports[0]

    allowed_schemes = list(getattr(ctx.scope_engine.policy, "allowed_schemes", ["https", "http"]))
    scheme = "https" if "https" in allowed_schemes else "http"
    default_port = 443 if scheme == "https" else 80
    target_port = default_port if not scope_ports or default_port in scope_ports else scan_ports[0]

    scanner_targets: list[tuple[str, str]] = []
    scanner_target_ips: dict[str, list[str]] = {}
    rejected_targets: list[dict[str, str]] = []
    seen_hosts: set[str] = set()
    for asset in asset_rows:
        if not asset.in_scope:
            continue
        hostname = str(asset.hostname or "").strip().lower().rstrip(".")
        inventory_ips: list[str] = []
        for raw_ip in (asset.ip_addresses or []):
            try:
                normalized_ip = ipaddress.ip_address(str(raw_ip).strip()).compressed
            except ValueError:
                continue
            if normalized_ip not in inventory_ips:
                inventory_ips.append(normalized_ip)
        candidates = [hostname] if hostname else inventory_ips
        for host in candidates:
            if not host or host in seen_hosts:
                continue
            seen_hosts.add(host)
            scanner_target_ips.setdefault(host, [])
            for inventory_ip in inventory_ips:
                if inventory_ip not in scanner_target_ips[host]:
                    scanner_target_ips[host].append(inventory_ip)
            try:
                ip_obj = ipaddress.ip_address(host)
                authority = f"[{ip_obj.compressed}]" if ip_obj.version == 6 else ip_obj.compressed
            except ValueError:
                authority = host
            port_suffix = (
                f":{target_port}"
                if (scheme == "http" and target_port != 80)
                or (scheme == "https" and target_port != 443)
                else ""
            )
            target_url = f"{scheme}://{authority}{port_suffix}/"
            try:
                normalized = ctx.scope_engine.enforce_url(target_url, check_dns=True)
            except Exception as exc:  # noqa: BLE001 - retain rejection context in artifact
                rejected_targets.append({"target": host, "reason": str(exc)[:240]})
                continue
            scanner_targets.append((host, normalized))

    # Stage 04 is completion-driven: every scope-validated target is scheduled.
    # ScannerToolGateway still enforces authorization, egress, per-operation
    # timeout, concurrency, cancellation, and durable invocation auditing.
    deferred_targets: list[tuple[str, str]] = []
    operation_timeout = int(scanner_config.get("max_timeout_sec", 86400))

    scanner_outcomes: list[dict[str, Any]] = []
    if direct_allowed and scanner_targets:
        client = StageToolClient.from_context(ctx, stage_def.stage_id)
        for host, target_url in scanner_targets:
            open_ports: set[int] = set()
            for tool, options in (
                ("nmap", {
                    "ports": scan_ports,
                    "execution_timeout_sec": operation_timeout,
                }),
                ("naabu", {
                    "ports": scan_ports,
                    "target_ips": scanner_target_ips.get(host, []),
                    "execution_timeout_sec": operation_timeout,
                }),
                ("tcptraceroute", {
                    "port": traceroute_port,
                    "max_hops": 255,
                    "queries": 1,
                    "wait_seconds": 1,
                    "execution_timeout_sec": operation_timeout,
                }),
            ):
                if tool == "tcptraceroute":
                    # Trace only a port that an earlier scanner identified as open.
                    chosen_port = next(
                        (port for port in [traceroute_port, *scan_ports] if port in open_ports),
                        None,
                    )
                    if chosen_port is None:
                        scanner_outcomes.append({
                            "tool": tool, "target": host, "status": "SKIPPED",
                            "result_kind": "no_open_port", "invocation_id": "",
                            "output_refs": [],
                            "reason": "no open port discovered; traceroute not applicable",
                        })
                        continue
                    options = {**options, "port": chosen_port}
                outcome = client.run(tool, target_url, options)
                # A bounded trace can exit 1 after returning hop lines when the
                # destination does not respond. Count that observation as complete,
                # while keeping command errors and malformed output as failures.
                traceroute_hops = [
                    line for line in (outcome.stdout or "").splitlines()
                    if re.match(r"^\s*\d+\s+", line)
                ] if tool == "tcptraceroute" else []
                traceroute_no_destination = bool(
                    tool == "tcptraceroute"
                    and not outcome.ok
                    and outcome.exit_code == 1
                    and traceroute_hops
                    and not any(
                        marker in (outcome.stdout or "").lower()
                        for marker in ("[open]", "[reached]", "destination reached")
                    )
                )
                outcome_status = (
                    "SUCCESS" if outcome.ok or traceroute_no_destination
                    else "PARTIAL" if outcome.category == "partial" else "FAILED"
                )
                scanner_outcomes.append({
                    "tool": tool, "target": host,
                    "status": outcome_status,
                    "result_kind": (
                        "destination_unreachable" if traceroute_no_destination
                        else "completed" if outcome.ok else "execution_error"
                    ),
                    "exit_code": outcome.exit_code,
                    "invocation_id": outcome.invocation_id,
                    "output_refs": list(outcome.output_refs),
                    "reason": (
                        "destination did not respond within bounded traceroute probes"
                        if traceroute_no_destination
                        else outcome.reason[:240] if outcome.reason else ""
                    ),
                })
                if outcome.ok and tool in {"nmap", "naabu"}:
                    from security_analyzer.runtime.result_merge import parse_naabu, parse_nmap

                    parsed = parse_nmap(outcome.stdout) if tool == "nmap" else parse_naabu(outcome.stdout)
                    for item in parsed.items:
                        row = dict(item.data)
                        try:
                            port = int(row.get("port"))
                        except (TypeError, ValueError):
                            continue
                        open_ports.add(port)
                        if not any(
                            existing.get("address") == row.get("host")
                            and str(existing.get("port")) == str(port)
                            and existing.get("protocol", "tcp") == row.get("protocol", "tcp")
                            for existing in services
                        ):
                            services.append({
                                "hostname": host, "address": row.get("host"), "port": port,
                                "protocol": row.get("protocol", "tcp"),
                                "service": row.get("service"), "product": row.get("product"),
                                "version": row.get("version"), "in_scope": True, "sources": [tool],
                            })
    elif not direct_allowed:
        for host, _target_url in scanner_targets:
            for tool in ("nmap", "naabu", "tcptraceroute"):
                scanner_outcomes.append({
                    "tool": tool, "target": host, "status": "SKIPPED",
                    "invocation_id": "", "output_refs": [],
                    "reason": "scanner_tools.allow_direct_network_tools is false",
                })
    observations = _passive_port_observations(ctx)
    for obs in observations:
        if not any(
            existing.get("hostname") == obs["hostname"] and str(existing.get("port")) == str(obs["port"])
            for existing in services
        ):
            services.append({
                "hostname": obs["hostname"], "address": obs["address"], "port": obs["port"],
                "protocol": "tcp", "in_scope": True, "sources": [f"bbot:{obs['module']}"],
            })
    exposure_findings = _exposure_findings(observations)
    network_map = {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id, "services": services,
        "findings": exposure_findings,
        "assets_total": len(asset_rows),
        "scanner_targets_total": len(scanner_targets) + len(deferred_targets),
        "scanner_targets_attempted": len(scanner_targets) if direct_allowed else 0,
        "scanner_outcomes": scanner_outcomes,
        "direct_network_scanners_enabled": direct_allowed,
        "ips_outside_authorized_scope": [],
        "targets_rejected_by_scope": rejected_targets,
        "targets_deferred_by_call_budget": [
            {"target": host, "reason": "deferred"}
            for host, _url in deferred_targets
        ],
    }
    from security_analyzer.core.stage_quality import attach_quality, build_network_quality  # stage-quality hook
    attach_quality(network_map, build_network_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/network_service_map.json", network_map)
    try:
        cloud = run_cloud_assessment(ctx, stage_def.stage_id)
    except Exception:
        cloud = {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "assessment_status": "FAILED",
            "read_only": True, "providers": {}, "assets": [], "findings": [],
            "container_image_scans": [], "iac": {"status": "FAILED", "files_scanned": 0, "parse_errors": []},
        }
        ctx.workspace.write_json_atomic(_ARTIFACT, cloud)
    failed = [
        row for row in scanner_outcomes
        if row.get("status") not in {"SUCCESS", "SKIPPED"}
    ]
    invocation_count = sum(row.get("status") != "SKIPPED" for row in scanner_outcomes)
    scanner_incomplete = bool(failed or rejected_targets or deferred_targets)
    status = StageStatus.PARTIAL if (
        cloud.get("assessment_status") in {"PARTIAL", "FAILED"} or scanner_incomplete
    ) else StageStatus.SUCCESS
    cloud_state = str(cloud.get("assessment_status", "UNKNOWN")).lower()
    cloud_state = "not requested" if cloud_state == "disabled" else cloud_state
    failure_note = ""
    if failed:
        failure_note = "; " + "; ".join(
            f"{row['tool']} on {row['target']}: {row.get('reason') or row['status']}"
            for row in failed[:3]
        ) + (f"; +{len(failed) - 3} more" if len(failed) > 3 else "")
    scope_note = f"; {len(rejected_targets)} target(s) rejected by scope validation" if rejected_targets else ""
    deferred_note = f"; {len(deferred_targets)} target(s) remain deferred for recovery" if deferred_targets else ""
    return StageResult(
        stage_id=stage_def.stage_id, status=status,
        summary=(
            f"Mapped {len(services)} inventoried service(s); "
            f"{invocation_count} direct scanner invocation(s); "
            f"{len(scanner_targets)} scoped target(s); cloud assessment {cloud_state}"
            + scope_note + deferred_note + failure_note
        ),
        artifacts=["analysis/network_service_map.json", _ARTIFACT],
        metrics={
            "services_total": len(services), "assets_total": len(asset_rows),
            "scanner_targets_total": len(scanner_targets) + len(deferred_targets),
            "scanner_invocations": invocation_count,
            "scanner_successes": sum(row.get("status") == "SUCCESS" for row in scanner_outcomes),
            "scanner_failures": len(failed),
            "targets_rejected_by_scope": len(rejected_targets),
            "targets_deferred_by_call_budget": len(deferred_targets),
            "exposure_findings": len(exposure_findings),
            "cloud_assets": len(cloud.get("assets", [])),
        },
    )
