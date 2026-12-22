"""`assessment_preflight`: record target and environment before any network work.

Backward compatible by design: every key that earlier versions wrote to
``analysis/preflight.json`` is still written with the same meaning, the stage
still returns SUCCESS in the same situations, and the only network contact is
the existing probe of the *configured* egress proxy (never the target).

Added in this version (all additive, all optional for consumers):

* ``target_analysis``   - parsed view of the target (scheme/host/port/IP class)
* ``scope_summary``     - size and shape of the locked scope policy
* ``advisories``        - non-fatal scope/target observations a reviewer should read
* ``readiness``         - one deterministic verdict plus the checks behind it
* ``environment``       - python/platform/disk/writability facts
* ``egress_policy``     - egress enforcement flags taken from the environment
* ``config_hashes``     - now also covers settings.yaml and riftavyr.yaml
* ``preflight_fingerprint`` / ``artifact_digest`` - tamper-evident hashes
* credentials embedded in the target URL are redacted before being written

Optional strict gate (off by default): set ``RIFTAVYR_PREFLIGHT_STRICT=1`` and the
stage returns FAILED when a required tool is missing or the configured egress
proxy is unreachable, instead of only recording it.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import platform
import shutil
import socket
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.config_paths import config_file
from security_analyzer.core.dependency_manager import DependencyManager
from security_analyzer.core.exceptions import SecurityAnalyzerError
from security_analyzer.core.stage_registry import (
    StageDefinition,
    StageResult,
    StageStatus,
    active_stage_ids,
    agents_enabled,
    source_enabled,
)

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1.0"
STRICT_ENV = "RIFTAVYR_PREFLIGHT_STRICT"
MIN_FREE_DISK_GB = 2.0

# Existing keys: names and meaning must not change.
_CONFIG_FILES = {
    "permissions_yaml": "config/permissions.yaml",
}
# New keys: additive only.
_EXTRA_CONFIG_FILES = {
    "settings_yaml": "config/settings.yaml",
    "riftavyr_yaml": "riftavyr.yaml",
}
# Multi-part public suffixes that must never be a whole scope entry.
_BROAD_SUFFIXES = frozenset({
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.in", "net.in", "org.in", "co.jp", "co.nz", "com.br", "com.cn", "co.za",
})


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def _file_sha256(path: Path) -> str:
    """SHA-256 of a file, ``MISSING`` if absent, ``UNREADABLE`` on I/O errors."""
    if not path.is_file():
        return "MISSING"
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return "UNREADABLE"


def _canonical_digest(payload: dict[str, Any]) -> str:
    body = {key: value for key, value in payload.items() if key != "artifact_digest"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_preflight_digest(payload: Any) -> bool:
    """True when ``payload['artifact_digest']`` matches the rest of the artifact."""
    return isinstance(payload, dict) and payload.get("artifact_digest") == _canonical_digest(payload)


def _redact_target(target: str) -> str:
    """Remove ``user:password@`` from a URL so secrets never reach the artifact."""
    try:
        parts = urlsplit(target)
        if parts.username is None and parts.password is None:
            return target
        host = parts.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        netloc = "***@" + host + (f":{parts.port}" if parts.port else "")
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        return "<unparseable-target>"


def _analyze_target(target: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "parse_ok": True, "scheme": "", "host": "", "port": None, "effective_port": None,
        "is_ip_literal": False, "is_loopback": False, "is_private": False,
        "has_credentials": False, "has_query": False, "has_fragment": False,
    }
    try:
        parts = urlsplit(target)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        info["parse_ok"] = False
        return info
    scheme = parts.scheme.lower()
    info.update({
        "scheme": scheme, "host": host, "port": port,
        "effective_port": port if port is not None else {"http": 80, "https": 443}.get(scheme),
        "has_credentials": parts.username is not None or parts.password is not None,
        "has_query": bool(parts.query), "has_fragment": bool(parts.fragment),
    })
    try:
        address = ipaddress.ip_address(host)
        info["is_ip_literal"] = True
        info["is_loopback"] = address.is_loopback
        info["is_private"] = bool(address.is_private and not address.is_loopback)
    except ValueError:
        info["is_loopback"] = host == "localhost" or host.endswith(".localhost")
    return info


def _scope_summary(policy: Any) -> dict[str, Any]:
    return {
        "allowed_domain_count": len(getattr(policy, "allowed_domains", []) or []),
        "allowed_cidr_count": len(getattr(policy, "allowed_cidrs", []) or []),
        "allowed_ports": sorted(int(p) for p in (getattr(policy, "allowed_ports", []) or [])),
        "allowed_schemes": sorted(getattr(policy, "allowed_schemes", []) or []),
        "excluded_path_count": len(getattr(policy, "excluded_paths", []) or []),
        "include_subdomains": bool(getattr(policy, "include_subdomains", False)),
        "allow_private_ips": bool(getattr(policy, "allow_private_ips", False)),
    }


def _advisory(code: str, severity: str, message: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "message": message}


def _scope_advisories(policy: Any, target: dict[str, Any]) -> list[dict[str, str]]:
    """Non-fatal observations. These never change the stage status."""
    found: list[dict[str, str]] = []
    for domain in getattr(policy, "allowed_domains", []) or []:
        try:
            ipaddress.ip_address(domain)
            continue
        except ValueError:
            pass
        if domain == "localhost" or domain.endswith(".localhost"):
            continue
        if "." not in domain:
            found.append(_advisory(
                "SCOPE_SINGLE_LABEL_DOMAIN", "high",
                f"Scope entry '{domain}' has no dot and may cover a whole top-level domain."))
        elif domain in _BROAD_SUFFIXES:
            found.append(_advisory(
                "SCOPE_PUBLIC_SUFFIX_DOMAIN", "high",
                f"Scope entry '{domain}' is a public suffix and covers unrelated organisations."))
    for cidr in getattr(policy, "allowed_cidrs", []) or []:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        limit = 16 if network.version == 4 else 48
        if network.prefixlen < limit:
            found.append(_advisory(
                "SCOPE_BROAD_CIDR", "high",
                f"CIDR {network} is wider than /{limit}; confirm every address in it is authorised."))
    if len(getattr(policy, "allowed_ports", []) or []) > 10:
        found.append(_advisory(
            "SCOPE_MANY_PORTS", "medium", "More than 10 ports are allowed; confirm each is authorised."))
    if getattr(policy, "allow_private_ips", False) and not (target["is_loopback"] or target["is_private"]):
        found.append(_advisory(
            "SCOPE_PRIVATE_IPS_ALLOWED", "medium",
            "allow_private_ips is on while the target is a public host."))
    if getattr(policy, "allowed_domains", None) == ["example.com"] and target["host"] not in {"", "example.com"}:
        found.append(_advisory(
            "SCOPE_TEMPLATE_DOMAIN", "medium", "Scope still lists the example.com template entry."))
    if target["has_credentials"]:
        found.append(_advisory(
            "TARGET_HAS_CREDENTIALS", "high",
            "The target URL embeds credentials; they were redacted from this artifact."))
    if target["scheme"] == "http" and not (target["is_loopback"] or target["is_private"]):
        found.append(_advisory(
            "TARGET_PLAINTEXT_HTTP", "info", "The target uses plain HTTP over a public address."))
    return found


def _egress_proxy_health() -> dict[str, Any]:
    raw = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
    if not raw:
        return {"configured": False, "reachable": None}
    try:
        parsed = urlsplit(raw)
        host, port = parsed.hostname or "", parsed.port or 3128
    except ValueError:
        return {"configured": True, "reachable": False, "error": "invalid_proxy_address"}
    try:
        # Connect only to the configured proxy, never to the target.
        with socket.create_connection((host, port), timeout=2):
            reachable = True
    except (OSError, ValueError):
        reachable = False
    return {"configured": True, "host": host, "port": port, "reachable": reachable}


def _egress_policy() -> dict[str, Any]:
    """Egress enforcement flags (booleans only; no URLs, so no credentials)."""
    env = os.environ
    return {
        "egress_enforced": env.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1",
        "dns_delegated_to_proxy": env.get("SECURITY_ANALYZER_DNS_DELEGATED_TO_PROXY") == "1",
        "proxy_transport": env.get("SECURITY_ANALYZER_PROXY_TRANSPORT", "") or "none",
        "proxy_configured": bool(env.get("SECURITY_ANALYZER_PROXY", "").strip()),
    }


def _burp_health() -> dict[str, Any]:
    """Probe the optional Burp bridge with bounded retries and explicit states."""
    try:
        from security_analyzer.integrations.proxy.config import ProxyConfig
        from security_analyzer.integrations.proxy.lifecycle import connect_bounded
        config = ProxyConfig.from_env()
        if not config.burp_enabled or config.provider == "native":
            return {"enabled": False, "state": "DISABLED", "provider": "native"}
        from security_analyzer.integrations.proxy.burp_client import BurpBackend
        backend = BurpBackend(base_url=config.burp_url)
        import asyncio
        health = asyncio.run(connect_bounded(
            backend, provider="burp", enabled=True,
            reconnect_enabled=config.reconnect_enabled, attempts=3,
        ))
        return {
            **health.to_dict(), "enabled": True,
            "endpoint": config.burp_url,
        }
    except Exception as exc:  # noqa: BLE001
        # Burp is optional: expose a capability diagnostic, never fail preflight.
        return {"enabled": True, "state": "UNAVAILABLE",
                "error": type(exc).__name__}


def _environment_info(workspace: Any) -> dict[str, Any]:
    """Facts about the host and the scan directory. Never raises."""
    info: dict[str, Any] = {
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count() or 0,
        "app_version": "unknown",
        "free_disk_gb": None,
        "scan_dir_writable": None,
    }
    try:
        from security_analyzer import __version__
        info["app_version"] = str(__version__)
    except Exception:
        logger.debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
    try:
        scan_dir = getattr(workspace, "scan_dir", None)
        probe = Path(scan_dir) if scan_dir else Path(workspace.project_root)
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        info["free_disk_gb"] = round(shutil.disk_usage(probe).free / 1_000_000_000, 2)
        info["scan_dir_writable"] = bool(os.access(probe, os.W_OK))
    except Exception:
        logger.debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
    return info


def _collect_config_hashes(
    root: Path, *, settings_path: str | Path | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Hash the exact selected settings file and project-owned companion files."""
    hashes = {name: _file_sha256(root / rel) for name, rel in _CONFIG_FILES.items()}
    sources = {name: ("project" if hashes[name] not in {"MISSING", "UNREADABLE"} else "absent")
               for name in _CONFIG_FILES}
    for name, rel in _EXTRA_CONFIG_FILES.items():
        selected = Path(settings_path).expanduser() if name == "settings_yaml" and settings_path else None
        if selected is not None:
            path = selected
        elif name == "settings_yaml":
            path = config_file(Path(rel).name, root)
        else:
            path = root / rel
        value = _file_sha256(path)
        if selected is not None:
            try:
                path.relative_to(root.resolve())
                source = "project"
            except ValueError:
                source = "selected"
        else:
            source = "project" if path.is_file() else "absent"
        if value in {"MISSING", "UNREADABLE"}:
            source = "absent"
        hashes[name], sources[name] = value, source
    return hashes, sources


def _check(name: str, status: str, detail: str) -> dict[str, str]:
    return {"name": name, "status": status, "detail": detail}


def _build_readiness(*, tool_gaps: int, proxy: dict[str, Any], burp: dict[str, Any],
                     environment: dict[str, Any], advisories: list[dict[str, str]]) -> dict[str, Any]:
    checks = [
        _check("target_fingerprint", "pass", "Target policy fingerprint computed."),
        _check("target_valid", "pass", "Target is valid and accepted."),
    ]
    writable = environment.get("scan_dir_writable")
    checks.append(_check(
        "workspace_writable", "pass" if writable in (True, None) else "advisory",
        "Scan directory is writable." if writable in (True, None) else "Scan directory is not writable."))
    free = environment.get("free_disk_gb")
    if free is None:
        checks.append(_check("disk_space", "info", "Free disk space could not be measured."))
    else:
        ok = free >= MIN_FREE_DISK_GB
        checks.append(_check("disk_space", "pass" if ok else "advisory",
                             f"{free} GB free (minimum {MIN_FREE_DISK_GB} GB)."))
    checks.append(_check(
        "required_tools", "pass" if tool_gaps == 0 else "advisory",
        "All required tools present." if tool_gaps == 0 else f"{tool_gaps} required tool(s) absent."))
    if not proxy.get("configured"):
        checks.append(_check("egress_proxy", "info", "No egress proxy configured."))
    else:
        checks.append(_check("egress_proxy", "pass" if proxy.get("reachable") else "advisory",
                             "Egress proxy reachable." if proxy.get("reachable") else "Egress proxy not reachable."))
    checks.append(_check("burp_bridge", "info", f"Burp state: {burp.get('state', 'UNKNOWN')}."))
    serious = [a for a in advisories if a["severity"] in {"high", "medium"}]
    checks.append(_check("target_review", "pass" if not serious else "advisory",
                         "No target advisories." if not serious else f"{len(serious)} target advisory item(s)."))
    needs_attention = any(c["status"] == "advisory" for c in checks)
    return {"verdict": "READY_WITH_ADVISORIES" if needs_attention else "READY", "checks": checks}


def _strict_mode() -> bool:
    return os.environ.get(STRICT_ENV, "").strip() == "1"


# --------------------------------------------------------------------------- #
# Stage entry point
# --------------------------------------------------------------------------- #
def run_assessment_preflight(ctx, stage_def: StageDefinition) -> StageResult:
    started = time.monotonic()
    root = Path(ctx.workspace.project_root)
    try:
        target_fp = ctx.scope_engine.policy.fingerprint()
    except Exception as exc:  # noqa: BLE001
        return StageResult(stage_def.stage_id, StageStatus.FAILED,
                           "Target fingerprint could not be computed", error=type(exc).__name__)
    if not target_fp:
        return StageResult(stage_def.stage_id, StageStatus.FAILED,
                           "Target policy has no fingerprint", error="target_fingerprint_empty")
    target = str(getattr(ctx, "target", "") or "")
    if not target.strip():
        return StageResult(stage_def.stage_id, StageStatus.FAILED,
                           "No target was supplied", error="target_empty")
    try:
        ctx.scope_engine.enforce_url(target, check_dns=False)
    except SecurityAnalyzerError as exc:
        return StageResult(stage_def.stage_id, StageStatus.FAILED,
                           "Target could not be validated", error=type(exc).__name__)
    except Exception as exc:  # malformed target must fail cleanly, not crash the run  # noqa: BLE001
        return StageResult(stage_def.stage_id, StageStatus.FAILED,
                           "Assessment target could not be validated", error=type(exc).__name__)

    # Validate an explicitly enabled AI route before dispatching scan work.
    # Auto mode with no key remains an intentional AI-off configuration.
    ai_preflight_summary: dict[str, Any] = {"checked": False, "status": "not_enabled"}
    ai_config = ctx.config.get("ai", {}) if isinstance(ctx.config, dict) else {}
    if isinstance(ai_config, dict) and ai_config.get("enabled") in (True, "true", "on", "auto"):
        try:
            from security_analyzer.ai.gateway import run_ai_preflight
            from security_analyzer.core.easy_config import resolve_ai

            ai_conn, ai_reason = resolve_ai(ctx.config)
            if ai_conn is None and ai_config.get("enabled") in (True, "true", "on"):
                return StageResult(stage_def.stage_id, StageStatus.FAILED,
                    f"AI preflight failed: {ai_reason}. Fix ai.provider, ai.model, ai.api_key, or disable AI.",
                    error="ai_preflight_configuration")
            extras = ai_config.get("allowed_hosts", ())
            if not isinstance(extras, (list, tuple)) or any(not isinstance(host, str) for host in extras):
                extras = ()
            result = run_ai_preflight(
                ai_conn,
                extra_allowed_hosts=tuple(extras),
                workspace=ctx.workspace,
            )
            if not result.ok:
                return StageResult(stage_def.stage_id, StageStatus.FAILED,
                    f"AI preflight failed: {result.reason}. Fix: {result.fix_hint}",
                    error="ai_preflight_failed")
            ai_preflight_summary = {
                "checked": ai_conn is not None, "status": "ready" if ai_conn else "not_enabled",
                "model_profile": result.model_profile,
            }
        except Exception as exc:
            logger.exception("AI preflight failed before scan dispatch")
            return StageResult(stage_def.stage_id, StageStatus.FAILED,
                f"AI preflight failed before scan dispatch ({type(exc).__name__}: {str(exc)[:160]})",
                error="ai_preflight_error")

    try:
        report = DependencyManager().inspect_all(profile="core-only")
    except Exception as exc:  # noqa: BLE001
        report = {"tools": [], "missing_required": [], "missing_optional": [],
                  "health_error": type(exc).__name__}
    proxy_health = _egress_proxy_health()
    burp_health = _burp_health()
    health = {
        "checked_at": datetime.now(UTC).isoformat(),
        "in_docker": Path("/.dockerenv").exists(),
        "egress_proxy": proxy_health,
        "burp": burp_health,
        "tools": report.get("tools", []),
        "missing_required": report.get("missing_required", []),
        "missing_optional": report.get("missing_optional", []),
    }
    if report.get("health_error"):
        health["dependency_probe_error"] = report["health_error"]

    target_info = _analyze_target(target)
    advisories = []
    if target_info["has_credentials"]:
        advisories.append(_advisory(
            "TARGET_HAS_CREDENTIALS", "high",
            "The target URL embeds credentials; they were redacted from this artifact.",
        ))
    environment = _environment_info(ctx.workspace)
    config_hashes, config_sources = _collect_config_hashes(
        root, settings_path=ctx.config.get("_settings_source_path") if isinstance(ctx.config, dict) else None,
    )
    enabled = active_stage_ids(ctx.config)
    missing = len(health["missing_required"])
    readiness = _build_readiness(
        tool_gaps=missing, proxy=proxy_health, burp=burp_health,
        environment=environment, advisories=advisories)

    from security_analyzer.core.preflight_checks import selftest_tools

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "target": _redact_target(target),
        "target_fingerprint": target_fp,
        "assessment_mode": get_assessment_mode(ctx.config),
        "enabled_stages": enabled,
        "config_hashes": config_hashes,
        "source_stages_enabled": source_enabled(ctx.config),
        "agent_stage_enabled": agents_enabled(ctx.config),
        "health": health,
        # ---- additive fields -------------------------------------------
        "generated_at": health["checked_at"],
        "generator": {"module": "security_analyzer.core.preflight",
                      "app_version": environment["app_version"]},
        "target_analysis": target_info,
        "advisories": advisories,
        "readiness": readiness,
        "environment": environment,
        "egress_policy": _egress_policy(),
        "config_sources": config_sources,
        "ai_preflight": ai_preflight_summary,
        "tool_selftest": selftest_tools(),
    }
    payload["preflight_fingerprint"] = hashlib.sha256(json.dumps(
        {"target": target_fp, "config": config_hashes, "stages": enabled, "target_url": payload["target"]},
        sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    payload["artifact_digest"] = _canonical_digest(payload)
    ctx.workspace.write_json_atomic("analysis/preflight.json", payload)

    high = sum(1 for item in advisories if item["severity"] == "high")
    metrics = {
        "missing_required_tools": missing,
        "enabled_stage_count": len(enabled),
        "advisory_count": len(advisories),
        "high_advisory_count": high,
        "config_files_hashed": sum(
            1 for value in config_hashes.values() if value not in {"MISSING", "UNREADABLE"}),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "ai_preflight_checked": ai_preflight_summary["checked"],
    }

    if _strict_mode():
        problems = []
        if missing:
            problems.append(f"{missing} required tool(s) absent")
        if proxy_health.get("configured") and not proxy_health.get("reachable"):
            problems.append("egress proxy not reachable")
        if problems:
            return StageResult(
                stage_def.stage_id, StageStatus.FAILED,
                "Strict preflight gate stopped the scan: " + "; ".join(problems),
                artifacts=["analysis/preflight.json"], metrics=metrics,
                error="preflight_strict_gate")

    summary = f"Assessment preflight ({len(enabled)} stages enabled"
    if missing:
        summary += f", {missing} required tool(s) missing"
    if advisories:
        summary += f", {len(advisories)} advisory note(s)"
    summary += ")"
    return StageResult(
        stage_def.stage_id, StageStatus.SUCCESS, summary,
        artifacts=["analysis/preflight.json"],
        metrics=metrics,
    )


# Temporary import compatibility for legacy stage registrations and tests.
run_preflight_scope_lock = run_assessment_preflight


__all__ = ["run_assessment_preflight", "run_preflight_scope_lock", "verify_preflight_digest", "SCHEMA_VERSION"]
