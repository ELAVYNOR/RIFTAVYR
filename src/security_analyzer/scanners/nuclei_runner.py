from __future__ import annotations

from security_analyzer.runtime.binary_resolver import scanner_binary
from security_analyzer.runtime.nuclei_policy import nuclei_excluded_tags, nuclei_tags_for_mode

import hashlib
import ipaddress
import json
import os
import re
import time
import yaml
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.egress import is_trusted_scope_proxy
from security_analyzer.core.nuclei_templates import resolve_nuclei_templates
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.models.finding import Severity
from security_analyzer.runtime.stage_task_journal import append_task_state, latest_task_states, read_jsonl_rows

_SECRET_PATTERN = re.compile(
    r"(?i)(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[_-]?key|token|secret|password)\s*[:=]\s*([^\r\n\"'&;]+)"
)
_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_JWT_PATTERN = re.compile(r"\b[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SENSITIVE_QUERY_NAMES = {
    "token", "access_token", "refresh_token", "id_token", "secret",
    "password", "passwd", "api_key", "apikey", "authorization",
    "session", "sessionid", "sid", "jwt", "code", "email", "mail",
    "phone", "mobile", "user_id", "userid", "account_id", "customer_id",
}


def _redact_text(text: str, limit: int | None = None) -> str:
    if not text:
        return ""
    scrubbed = _SECRET_PATTERN.sub(r"\1: [REDACTED]", str(text))
    scrubbed = _BEARER_PATTERN.sub("Bearer [REDACTED]", scrubbed)
    scrubbed = _JWT_PATTERN.sub("[REDACTED_JWT]", scrubbed)
    return scrubbed if limit is None else scrubbed[:limit]


def _redact_url(raw_url: str) -> str:
    """Remove URL credentials and sensitive query values before persisting evidence."""
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return ""
        host = parsed.hostname.lower().rstrip(".")
        authority = f"[{host}]" if ":" in host else host
        port = parsed.port
        if port:
            authority += f":{port}"
        pairs = []
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            normalized = re.sub(r"[^a-z0-9_]", "", key.lower())
            pairs.append((key, "[REDACTED]" if normalized in _SENSITIVE_QUERY_NAMES else value))

        safe_segments = []
        for segment in (parsed.path or "/").split("/"):
            decoded = unquote(segment)
            if (
                re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", decoded)
                or re.fullmatch(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", decoded)
            ):
                safe_segments.append(quote("[REDACTED]", safe=""))
            else:
                safe_segments.append(segment)

        return urlunsplit((
            parsed.scheme.lower(),
            authority,
            "/".join(safe_segments) or "/",
            urlencode(pairs),
            "",
        ))
    except (TypeError, ValueError):
        return ""


def _map_severity(raw_sev: str) -> str:
    upper = (raw_sev or "info").strip().upper()
    mapping = {
        "CRITICAL": Severity.CRITICAL.value,
        "HIGH": Severity.HIGH.value,
        "MEDIUM": Severity.MEDIUM.value,
        "LOW": Severity.LOW.value,
        "INFO": Severity.INFO.value,
    }
    return mapping.get(upper, Severity.INFO.value)


def _is_ip_allowed_by_scope(ctx: ExecutionContext, raw_ip: str) -> bool:
    if not raw_ip:
        return True
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False
    allowed, _ = ctx.scope_engine._is_ip_permitted(ip_obj)
    return allowed


def _validated_local_proxy(proxy_url: str) -> bool:
    """Only accept the approved loopback or Compose scope-aware proxy."""
    return is_trusted_scope_proxy(proxy_url)


def _config_flag(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in {"false", "0", "no", "off"}
    return bool(value)


def _record_nuclei_exclusions(ctx: ExecutionContext, stage_def: StageDefinition, reason: str) -> tuple[list[str], str]:
    """Durably account for target/template work when Nuclei cannot run."""
    tasks_rel = "analysis/nuclei_tasks.jsonl"
    try:
        inventory = UnifiedEndpointInventory(ctx.workspace)
        nuclei_cfg = ctx.config.get("nuclei", {})
        nuclei_cfg = nuclei_cfg if isinstance(nuclei_cfg, dict) else {}
        check_dns = bool(ctx.config.get("scope", {}).get("check_dns", True))
        urls: list[str] = []
        origins: set[str] = set()
        for record in inventory.all_endpoints():
            if record.reachable is False or record.excluded:
                continue
            parsed = urlsplit(record.canonical_url or record.url)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                origin = f"{parsed.scheme}://{parsed.netloc.rsplit('@', 1)[-1]}/"
                if origin not in origins:
                    origins.add(origin)
                    urls.append(origin)
                urls.append(record.canonical_url or record.url)
        if not urls:
            urls.append(ctx.target)
        templates_dir = resolve_nuclei_templates(ctx.config)
        effective_tags = nuclei_tags_for_mode(ctx.config)
        severities = str(nuclei_cfg.get("severities") or "low,medium,high,critical")
        excluded_tags = nuclei_excluded_tags(nuclei_cfg)
        profile = {
            "templates_dir": str(templates_dir) if templates_dir else "automatic_scan",
            "template_tree_sha256": _template_tree_fingerprint(templates_dir),
            "tags": list(effective_tags), "excluded_tags": list(excluded_tags),
            "severities": severities,
            "automatic_scan": bool(nuclei_cfg.get("automatic_scan", True)),
        }
        profile_id = hashlib.sha256(
            json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        template_inventory = _enumerate_nuclei_templates(
            templates_dir, effective_tags, excluded_tags,
            [value.strip().lower() for value in severities.split(",") if value.strip()],
        )
        unique_urls = []
        seen = set()
        for raw_url in urls:
            decision = ctx.scope_engine.evaluate_url(raw_url, check_dns=check_dns)
            if decision.allowed and decision.normalized_url not in seen:
                seen.add(decision.normalized_url)
                unique_urls.append(decision.normalized_url)
        for target_url in unique_urls:
            target_task_id = hashlib.sha256(f"{target_url}\0{profile_id}".encode()).hexdigest()
            append_task_state(
                ctx.workspace, tasks_rel, scan_id=ctx.workspace.scan_id,
                stage_id=stage_def.stage_id, task_id=target_task_id,
                task_type="nuclei_target_template_profile", target=_redact_url(target_url),
                state="excluded", reason=reason,
                metadata={"template_profile_id": profile_id, "profile": profile},
            )
            for template in template_inventory:
                template_path = str(template["path"])
                template_id = str(template["template_id"])
                task_id = hashlib.sha256(
                    f"{target_url}\0{profile_id}\0{template_path}".encode()
                ).hexdigest()
                template_reason = reason if template["disposition"] == "eligible" else template["reason"]
                append_task_state(
                    ctx.workspace, tasks_rel, scan_id=ctx.workspace.scan_id,
                    stage_id=stage_def.stage_id, task_id=task_id,
                    task_type="nuclei_target_template", target=_redact_url(target_url),
                    state="excluded", reason=template_reason,
                    metadata={"template_profile_id": profile_id, "template_id": template_id,
                              "template_path": template_path, "disposition": template["disposition"]},
                )
        return unique_urls, tasks_rel
    except (AttributeError, OSError, TypeError, ValueError):
        return [], tasks_rel


def _write_excluded_result(
    ctx: ExecutionContext, stage_def: StageDefinition, reason: str,
    status: StageStatus = StageStatus.SKIPPED,
) -> StageResult:
    targets, tasks_rel = _record_nuclei_exclusions(ctx, stage_def, reason)
    ctx.workspace.write_json_atomic("analysis/nuclei_findings.json", {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id, "assessment_mode": get_assessment_mode(ctx.config),
        "generated_at": datetime.now(UTC).isoformat(), "targets_scanned": [],
        "eligible_targets": [_redact_url(url) for url in targets], "findings": [], "notes": [reason],
        "excluded_by_capability_or_policy": True, "task_ledger": tasks_rel,
    })
    return StageResult(
        stage_id=stage_def.stage_id, status=status, summary=reason,
        artifacts=["analysis/nuclei_findings.json", tasks_rel],
        metrics={"targets_total": len(targets), "targets_tested": 0, "targets_excluded": len(targets)},
    )


def _write_empty_result(ctx: ExecutionContext, stage_def: StageDefinition, reason: str,
                        status: StageStatus = StageStatus.PARTIAL) -> StageResult:
    ctx.workspace.write_json_atomic(
        "analysis/nuclei_findings.json",
        {
            "schema_version": "1.0",
            "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id,
            "assessment_mode": get_assessment_mode(ctx.config),
            "generated_at": datetime.now(UTC).isoformat(),
            "targets_scanned": [],
            "findings": [],
            "notes": [reason],
        },
    )
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=reason,
        artifacts=["analysis/nuclei_findings.json"],
        metrics={"targets_total": 0, "targets_tested": 0, "targets_skipped": 0},
    )


def _nuclei_stage_timeout(
    configured_timeout: float, max_scan_duration_sec: float,
    per_host_timeout_sec: float, host_count: int,
) -> float:
    # max_scan_duration_sec is retained in the call signature for compatibility,
    # but is not a stage-wide workload ceiling. The watchdog scales with the
    # number of eligible targets while each target keeps a bounded operation window.
    del max_scan_duration_sec
    return max(1.0, float(configured_timeout),
               max(0.0, float(per_host_timeout_sec)) * max(1, host_count))


def _nuclei_inactivity_timeout(configured_timeout: float) -> float | None:
    return None if float(configured_timeout) <= 0 else float(configured_timeout)


def _enumerate_nuclei_templates(
    root: str | Path | None, include_tags: list[str], exclude_tags: list[str],
    severities: list[str],
) -> list[dict[str, Any]]:
    """Inventory configured template files and classify profile exclusions explicitly."""
    if not root:
        return []
    base = Path(root).resolve()
    if not base.is_dir():
        return []
    include = {str(tag).strip().lower() for tag in include_tags if str(tag).strip()}
    exclude = {str(tag).strip().lower() for tag in exclude_tags if str(tag).strip()}
    severity_filter = {str(value).strip().lower() for value in severities if str(value).strip()}
    inventory: list[dict[str, Any]] = []
    for current, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(name for name in dirs if not (Path(current) / name).is_symlink())
        for name in sorted(files):
            path = Path(current) / name
            if path.is_symlink() or path.suffix.lower() not in {".yaml", ".yml"}:
                continue
            relative = path.relative_to(base).as_posix()
            template_id = relative
            disposition, reason = "eligible", ""
            tags: list[str] = []
            severity = ""
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    document = yaml.safe_load(handle)
                if not isinstance(document, dict):
                    raise ValueError("template document is not a mapping")
                template_id = str(document.get("id") or relative)
                info = document.get("info")
                if isinstance(info, dict):
                    raw_tags = info.get("tags") or []
                    if isinstance(raw_tags, str):
                        tags = [item.strip().lower() for item in raw_tags.split(",") if item.strip()]
                    elif isinstance(raw_tags, list):
                        tags = [str(item).strip().lower() for item in raw_tags if str(item).strip()]
                    severity = str(info.get("severity") or "").strip().lower()
                elif "workflows" not in document:
                    raise ValueError("template metadata is missing")
                if exclude.intersection(tags):
                    disposition, reason = "excluded", "template tag excluded by configured scan profile"
                elif include and not include.intersection(tags):
                    disposition, reason = "excluded", "template does not match configured tag profile"
                elif severity_filter and severity not in severity_filter:
                    disposition, reason = "excluded", "template severity excluded by configured scan profile"
            except Exception as exc:
                disposition, reason = "unsupported", f"template metadata could not be parsed: {type(exc).__name__}"
            inventory.append({
                "template_id": template_id, "path": relative, "tags": tags,
                "severity": severity, "disposition": disposition, "reason": reason,
            })
    return inventory


def _template_tree_fingerprint(root: str | Path | None) -> str:
    """Hash every regular template file so resume keys change when the corpus changes."""
    if not root:
        return "automatic-profile"
    base = Path(root).resolve()
    digest = hashlib.sha256()
    for current, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(name for name in dirs if not (Path(current) / name).is_symlink())
        for name in sorted(files):
            path = Path(current) / name
            if path.is_symlink() or path.suffix.lower() not in {".yaml", ".yml"}:
                continue
            digest.update(path.relative_to(base).as_posix().encode("utf-8", errors="replace"))
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
    return digest.hexdigest()


def run_nuclei_assessment(ctx: ExecutionContext, stage_def: StageDefinition) -> StageResult:
    if not _config_flag(ctx.config.get("nuclei", {}).get("enabled", True)):
        reason = "Nuclei turned off by configuration (nuclei.enabled: false)"
        return _write_excluded_result(ctx, stage_def, reason)

    binary = scanner_binary("nuclei")
    if not binary:
        reason = "nuclei binary is not installed; skipping template vulnerability scan"
        ctx.coverage.record_skipped_check(stage_def.stage_id, "nuclei", reason)
        return _write_excluded_result(ctx, stage_def, reason)

    proxy_url = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
    egress_enforced = os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1"
    if not egress_enforced or not _validated_local_proxy(proxy_url):
        reason = "Nuclei skipped: enforced local scope-aware egress proxy is not configured"
        ctx.coverage.record_skipped_check(stage_def.stage_id, "nuclei_egress", reason)
        return _write_excluded_result(ctx, stage_def, reason, StageStatus.PARTIAL)

    if ctx.resource_governor is None:
        reason = "Nuclei skipped: shared ResourceGovernor is unavailable; unbounded subprocess execution is forbidden"
        ctx.coverage.record_skipped_check(stage_def.stage_id, "nuclei_resource_governor", reason)
        return _write_excluded_result(ctx, stage_def, reason, StageStatus.PARTIAL)

    inventory = UnifiedEndpointInventory(ctx.workspace)
    check_dns = bool(ctx.config.get("scope", {}).get("check_dns", True))
    nuclei_cfg = ctx.config.get("nuclei", {})
    assessment_mode = get_assessment_mode(ctx.config)
    try:
        effective_tags = nuclei_tags_for_mode(nuclei_cfg, assessment_mode)
    except ValueError as exc:
        return _write_empty_result(ctx, stage_def, f"Nuclei skipped: invalid tag policy ({exc})")
    limits = ctx.config.get("limits", {})
    rate_limit = int(nuclei_cfg.get("rate_limit", 25))
    concurrency = int(nuclei_cfg.get("concurrency", 10))
    bulk_size = int(nuclei_cfg.get("bulk_size", 10))
    if rate_limit < 1 or concurrency < 1 or bulk_size < 1:
        raise ValueError("Nuclei rate_limit, concurrency, and bulk_size must be positive integers")
    severities = str(nuclei_cfg.get("severities", "low,medium,high,critical"))
    configured_stage_timeout = float(ctx.config.get("timeouts", {}).get("nuclei_sec", 0))

    resolved_templates = resolve_nuclei_templates(
        nuclei_cfg,
        project_root=ctx.workspace.project_root,
    )
    templates_dir = str(resolved_templates) if resolved_templates else ""
    configured_templates = str(nuclei_cfg.get("templates_dir") or os.environ.get("NUCLEI_TEMPLATES_DIR", "")).strip()
    if configured_templates and not templates_dir:
        reason = (
            "Nuclei skipped: configured templates directory is missing or contains no YAML templates"
        )
        ctx.coverage.record_skipped_check(stage_def.stage_id, "nuclei_templates", reason)
        return _write_empty_result(ctx, stage_def, reason)

    target_urls: list[str] = []
    # Include all reachable, non-excluded endpoints across methods (GET, POST, etc.)
    # so API and JS endpoints added by api_js_intelligence are scanned by Nuclei.
    candidates = [
        r for r in inventory.all_endpoints()
        if r.reachable is not False and not r.excluded
    ]
    # One root URL per origin first, followed by every eligible endpoint.
    ordered_urls: list[str] = []
    seen_origins: set[str] = set()
    for r in candidates:
        parsed_c = urlsplit(r.canonical_url or r.url)
        if parsed_c.scheme in {"http", "https"} and parsed_c.netloc:
            origin = f"{parsed_c.scheme}://{parsed_c.netloc.rsplit('@', 1)[-1]}/"
            if origin not in seen_origins:
                seen_origins.add(origin)
                ordered_urls.append(origin)
    ordered_urls.extend(r.canonical_url or r.url for r in candidates)
    for raw_url in ordered_urls:
        decision = ctx.scope_engine.evaluate_url(raw_url, check_dns=check_dns)
        if not decision.allowed:
            ctx.coverage.record_skipped_check(stage_def.stage_id, "nuclei_target_url", decision.reason)
            continue
        if decision.normalized_url not in target_urls:
            target_urls.append(decision.normalized_url)

    if not target_urls:
        seed_decision = ctx.scope_engine.evaluate_url(ctx.target, check_dns=check_dns)
        if seed_decision.allowed:
            target_urls = [seed_decision.normalized_url]
        else:
            ctx.coverage.record_skipped_check(stage_def.stage_id, "nuclei_seed_url", seed_decision.reason)

    if not target_urls:
        reason = "No DNS-validated in-scope target URLs available for Nuclei"
        ctx.coverage.record_skipped_check(stage_def.stage_id, "nuclei_targets", reason)
        return _write_empty_result(ctx, stage_def, reason)

    hosts_in_scan = {urlsplit(u).hostname for u in target_urls}
    bulk_size = int(nuclei_cfg.get("bulk_size", 10))
    rate_limit = int(nuclei_cfg.get("rate_limit", 25))
    concurrency = int(nuclei_cfg.get("concurrency", 10))

    # A configured value of 0 removes the Nuclei-specific wall-clock deadline.
    # The shared ResourceGovernor remains authoritative for the scan-wide deadline.
    per_host_timeout = float(nuclei_cfg.get("per_host_timeout_sec", 600))
    timeout_sec = _nuclei_stage_timeout(
        configured_stage_timeout,
        0.0,
        per_host_timeout,
        len(target_urls),
    )

    tasks_rel = "analysis/nuclei_tasks.jsonl"
    events_rel = "analysis/nuclei_events.jsonl"
    profile = {
        "templates_dir": templates_dir or "automatic_scan",
        "template_tree_sha256": _template_tree_fingerprint(templates_dir or None),
        "tags": list(effective_tags),
        "excluded_tags": list(nuclei_excluded_tags(nuclei_cfg)),
        "severities": severities,
        "automatic_scan": bool(nuclei_cfg.get("automatic_scan", True)),
    }
    profile_id = __import__("hashlib").sha256(
        json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    template_inventory = _enumerate_nuclei_templates(
        templates_dir or None, effective_tags, nuclei_excluded_tags(nuclei_cfg),
        [value.strip().lower() for value in severities.split(",") if value.strip()],
    )
    latest_tasks = latest_task_states(ctx.workspace, tasks_rel, ctx.workspace.scan_id)
    target_tasks = {}
    run_targets = []
    for target_url in target_urls:
        task_id = __import__("hashlib").sha256(
            f"{target_url}\0{profile_id}".encode("utf-8", errors="replace")
        ).hexdigest()
        target_tasks[target_url] = task_id
        if latest_tasks.get(task_id, {}).get("state") != "completed":
            run_targets.append(target_url)
            previous_attempt = int(latest_tasks.get(task_id, {}).get("attempt") or 0)
            append_task_state(
                ctx.workspace, tasks_rel, scan_id=ctx.workspace.scan_id,
                stage_id=stage_def.stage_id, task_id=task_id,
                task_type="nuclei_target_template_profile", target=_redact_url(target_url),
                state="running", attempt=previous_attempt + 1,
                metadata={"template_profile_id": profile_id, "profile": profile},
            )
    template_task_attempts: dict[tuple[str, str], int] = {}
    template_tasks_excluded = 0
    template_tasks_unsupported = 0
    for target_url in run_targets:
        for template in template_inventory:
            template_id = str(template["template_id"])
            template_key = str(template["path"])
            task_id = __import__("hashlib").sha256(
                f"{target_url}\0{profile_id}\0{template_key}".encode("utf-8", errors="replace")
            ).hexdigest()
            previous = latest_tasks.get(task_id, {})
            attempt = int(previous.get("attempt") or 0) + 1
            if template["disposition"] == "excluded":
                if previous.get("state") != "excluded":
                    append_task_state(
                        ctx.workspace, tasks_rel, scan_id=ctx.workspace.scan_id,
                        stage_id=stage_def.stage_id, task_id=task_id,
                        task_type="nuclei_target_template", target=_redact_url(target_url),
                        state="excluded", attempt=attempt, reason=template["reason"],
                        metadata={"template_profile_id": profile_id, "template_id": template_id,
                                  "template_path": template["path"], "disposition": "profile_excluded"},
                    )
                template_tasks_excluded += 1
                continue
            if template["disposition"] == "unsupported":
                if previous.get("state") != "excluded":
                    append_task_state(
                        ctx.workspace, tasks_rel, scan_id=ctx.workspace.scan_id,
                        stage_id=stage_def.stage_id, task_id=task_id,
                        task_type="nuclei_target_template", target=_redact_url(target_url),
                        state="excluded", attempt=attempt, reason=template["reason"],
                        metadata={"template_profile_id": profile_id, "template_id": template_id,
                                  "template_path": template["path"], "disposition": "unsupported"},
                    )
                template_tasks_unsupported += 1
                continue
            template_task_attempts[(target_url, template_key)] = attempt
            append_task_state(
                ctx.workspace, tasks_rel, scan_id=ctx.workspace.scan_id,
                stage_id=stage_def.stage_id, task_id=task_id,
                task_type="nuclei_target_template", target=_redact_url(target_url),
                state="running", attempt=attempt,
                metadata={"template_profile_id": profile_id, "template_id": template_id,
                          "template_path": template["path"], "tags": template["tags"],
                          "severity": template["severity"]},
            )

    targets_rel = "analysis/.nuclei_targets.txt"
    targets_file = ctx.workspace.write_text_atomic(
        targets_rel, "\n".join(run_targets) + ("\n" if run_targets else "")
    )

    cmd = [
        binary,
        "-l", str(targets_file),
        "-jsonl",
        "-silent",
        "-stats",
        "-stats-interval", "10",
        "-stats-json",
        "-nc",
        "-disable-update-check",
        "-no-interactsh",
        "-max-redirects", "0",
        "-rl", str(rate_limit),
        "-c", str(concurrency),
        "-bs", str(bulk_size),
        "-severity", severities,
        "-timeout", str(max(1, int(per_host_timeout))),
        "-etags", ",".join(nuclei_excluded_tags(nuclei_cfg)),
        "-H", f"User-Agent: {ctx.config.get('limits', {}).get('user_agent', 'SecurityAnalyzer/0.1.0')}",
        "-proxy", proxy_url,
    ]
    if templates_dir:
        cmd.extend(["-t", str(Path(templates_dir).expanduser().resolve())])
    elif nuclei_cfg.get("automatic_scan", True):
        # Wappalyzer-driven template selection: runs only templates relevant to detected
        # technologies instead of the full corpus (which cannot finish at a polite rate).
        cmd.append("-as")
    if effective_tags:
        cmd.extend(["-tags", ",".join(effective_tags)])

    findings: list[dict[str, Any]] = []
    notes: list[str] = []
    if templates_dir and not template_inventory:
        notes.append("No supported Nuclei template files were found in the configured template directory")
    if template_tasks_unsupported:
        notes.append(f"{template_tasks_unsupported} target/template task(s) were excluded because template metadata was unsupported")
    completed = False
    event_path = ctx.workspace.resolve_path(events_rel)
    if not event_path.exists():
        ctx.workspace.write_text_atomic(events_rel, "")
    endpoint_map = {
        (record.canonical_url or record.url): record.endpoint_id
        for record in inventory.all_endpoints()
    }

    def persist_nuclei_event(line: str) -> None:
        try:
            raw_item = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            return
        if not isinstance(raw_item, dict):
            return
        raw_match = str(raw_item.get("matched-at") or "")
        safe_match = _redact_url(raw_match)
        if not safe_match:
            return
        decision = ctx.scope_engine.evaluate_url(safe_match, check_dns=check_dns)
        if not decision.allowed:
            return
        reported_ip = str(raw_item.get("ip") or "")
        if not _is_ip_allowed_by_scope(ctx, reported_ip):
            return
        normalized = parse_nuclei_jsonl([line], endpoint_map)
        if not normalized:
            return
        matched_events["count"] += 1
        ctx.workspace.append_jsonl(
            events_rel,
            {
                "schema_version": "1.0",
                "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id,
                "assessment_mode": assessment_mode,
                "recorded_at": datetime.now(UTC).isoformat(),
                **normalized[0],
            },
        )

    progress_cb = getattr(ctx, "progress_callback", None)
    scan_started = time.monotonic()
    matched_events = {"count": 0}

    def report_progress(line: str) -> None:
        """Turn nuclei's periodic stats (stderr) into the terminal progress line."""
        if progress_cb is None:
            return
        text = line.strip()
        stats: dict[str, Any] = {}
        if text.startswith("{"):
            try:
                loaded = json.loads(text)
                stats = loaded if isinstance(loaded, dict) else {}
            except json.JSONDecodeError:
                return
        else:
            m = re.search(r"Requests:\s*(\d+)/(\d+)\s*\((\d+)%\)", text)
            if not m:
                return
            stats = {"requests": m.group(1), "total": m.group(2), "percent": m.group(3)}
        if "requests" not in stats and "percent" not in stats:
            return
        try:
            percent = int(float(str(stats.get("percent", 0)).strip("% ") or 0))
        except ValueError:
            percent = 0
        elapsed = int(time.monotonic() - scan_started)
        progress_cb({
            "progress_percent": max(1, min(99, percent)),
            "completed": int(float(stats.get("requests", 0) or 0)),
            "planned": int(float(stats.get("total", 0) or 0)),
            "message": (
                f"Nuclei {len(target_urls)} target(s) | req {stats.get('requests', '?')}/{stats.get('total', '?')} "
                f"| matched {stats.get('matched', matched_events['count'])} "
                f"| errors {stats.get('errors', '?')} | {elapsed // 60}m{elapsed % 60:02d}s"
            ),
        })

    inactivity_timeout = _nuclei_inactivity_timeout(
        float(nuclei_cfg.get("inactivity_timeout_sec", 180))
    )
    proc = None
    try:
        if not run_targets:
            completed = all(
                latest_tasks.get(task_id, {}).get("state") == "completed"
                for task_id in target_tasks.values()
            )
            proc = SimpleNamespace(
                returncode=0 if completed else 1, stdout="", stderr="",
                timed_out=False, inactivity_timed_out=False, cancelled=False,
                output_truncated=False, callback_error="",
            )
        else:
            proc = ctx.resource_governor.run_process(
                cmd,
                timeout_sec=timeout_sec,
                cwd=ctx.workspace.project_root,
                inactivity_timeout_sec=inactivity_timeout,
                stdout_line_callback=persist_nuclei_event,
                stderr_line_callback=report_progress,
                capture_stdout=False,
            )
        if proc.timed_out:
            notes.append(f"Nuclei exceeded its configured timeout/resource budget ({timeout_sec:g}s)")
        if proc.inactivity_timed_out:
            if inactivity_timeout is None:
                notes.append("Nuclei inactivity watchdog stopped the process")
            else:
                notes.append(
                    f"Nuclei produced no process output for {inactivity_timeout:g}s; "
                    "inactivity watchdog stopped it"
                )
        if proc.cancelled:
            notes.append("Nuclei was cancelled; streamed partial results were preserved")
        if proc.callback_error:
            notes.append(f"Nuclei streaming callback failed ({proc.callback_error}); streamed results may be incomplete")
        if proc.output_truncated:
            notes.append("Nuclei output exceeded the configured process-output limit; results are incomplete")
        if proc.returncode not in (0,):
            notes.append(
                f"Nuclei exited with non-zero code {proc.returncode}: "
                f"{_redact_text(proc.stderr or 'no stderr output')}"
            )
        completed = (
            proc.returncode == 0
            and not proc.timed_out
            and not proc.inactivity_timed_out
            and not proc.cancelled
            and not proc.output_truncated
            and not proc.callback_error
        )

    except ResourceLimitExceeded as exc:
        notes.append(f"Nuclei stopped by scan-wide resource governor: {exc}")
    except OSError as exc:
        notes.append(f"Nuclei execution failed: {type(exc).__name__}")
    finally:
        targets_file.unlink(missing_ok=True)

    findings = _findings_from_events(ctx, events_rel)
    for target_url, task_id in target_tasks.items():
        previous_attempt = int(latest_tasks.get(task_id, {}).get("attempt") or 0) + 1
        if completed and templates_dir and not template_inventory:
            task_state = "excluded"
            task_reason = "No supported Nuclei template files were found in the configured template directory"
        else:
            task_state = "completed" if completed else "pending_resume"
            task_reason = "" if completed else "; ".join(notes)
        append_task_state(
            ctx.workspace, tasks_rel, scan_id=ctx.workspace.scan_id,
            stage_id=stage_def.stage_id, task_id=task_id,
            task_type="nuclei_target_template_profile", target=_redact_url(target_url),
            state=task_state, attempt=previous_attempt,
            reason=task_reason,
            error_class="" if task_state in {"completed", "excluded"} else "process_incomplete",
            artifact_refs=[events_rel],
            metadata={"template_profile_id": profile_id, "profile": profile},
        )
    template_by_path = {str(row["path"]): row for row in template_inventory}
    for (target_url, template_path), attempt in template_task_attempts.items():
        template = template_by_path[template_path]
        template_id = str(template["template_id"])
        template_task_id = __import__("hashlib").sha256(
            f"{target_url}\0{profile_id}\0{template_path}".encode("utf-8", errors="replace")
        ).hexdigest()
        append_task_state(
            ctx.workspace, tasks_rel, scan_id=ctx.workspace.scan_id,
            stage_id=stage_def.stage_id, task_id=template_task_id,
            task_type="nuclei_target_template", target=_redact_url(target_url),
            state="completed" if completed else "pending_resume", attempt=attempt,
            reason="" if completed else "; ".join(notes),
            error_class="" if completed else "process_incomplete",
            artifact_refs=[events_rel],
            metadata={"template_profile_id": profile_id, "template_id": template_id,
                      "template_path": template_path},
        )
    final_task_states = latest_task_states(ctx.workspace, tasks_rel, ctx.workspace.scan_id)
    completed_target_count = sum(
        1 for task_id in target_tasks.values()
        if final_task_states.get(task_id, {}).get("state") == "completed"
    )
    pending_target_count = sum(
        1 for task_id in target_tasks.values()
        if final_task_states.get(task_id, {}).get("state") in {"pending_resume", "failed", "running"}
    )
    completed = completed_target_count == len(target_tasks)
    completed_template_tasks = sum(
        1 for row in final_task_states.values()
        if row.get("task_type") == "nuclei_target_template" and row.get("state") == "completed"
    )
    pending_template_tasks = sum(
        1 for row in final_task_states.values()
        if row.get("task_type") == "nuclei_target_template"
        and row.get("state") in {"pending_resume", "failed", "running"}
    )
    unique_findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for item in findings:
        key = (item["template_id"], item["location"], item.get("matcher_name", ""))
        if key not in seen_keys:
            seen_keys.add(key)
            unique_findings.append(item)
    findings = unique_findings

    if completed_target_count:
        for url in target_urls:
            task_id = target_tasks.get(url)
            if task_id and final_task_states.get(task_id, {}).get("state") == "completed":
                ctx.coverage.record_target_tested(stage_def.stage_id, url)

    tested = completed_target_count
    skipped = len(target_urls) - tested
    payload = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "assessment_mode": assessment_mode,
        "effective_tags": list(effective_tags),
        "generated_at": datetime.now(UTC).isoformat(),
        "targets_scanned": [_redact_url(url) for url in target_urls],
        "findings": findings,
        "task_ledger": tasks_rel,
        "template_profile": profile,
        "template_inventory": {
            "available": bool(template_inventory),
            "configured_templates": len(template_inventory),
            "eligible_templates": sum(row["disposition"] == "eligible" for row in template_inventory),
            "profile_excluded_templates": sum(row["disposition"] == "excluded" for row in template_inventory),
            "unsupported_templates": sum(row["disposition"] == "unsupported" for row in template_inventory),
            "task_granularity": "target_template" if template_inventory else "target_template_profile",
        },
        "notes": notes,
        "execution": {
            "completed": completed,
            "return_code": getattr(proc, "returncode", None),
            "timeout": bool(getattr(proc, "timed_out", False)),
            "output_truncated": bool(getattr(proc, "output_truncated", False)),
            "cancelled": bool(getattr(proc, "cancelled", False)),
            "inactivity_timed_out": bool(getattr(proc, "inactivity_timed_out", False)),
            "inactivity_timeout_sec": inactivity_timeout,
            "stderr_excerpt": _redact_text(
                getattr(proc, "stderr", "") or "",
                4000,
            ),
            "streamed_events_artifact": events_rel,
            "rate_limit": rate_limit,
            "concurrency": concurrency,
            "bulk_size": bulk_size,
        },
    }
    from security_analyzer.core.stage_quality import attach_quality, build_nuclei_quality  # stage-quality hook
    attach_quality(payload, build_nuclei_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/nuclei_findings.json", payload)

    status = StageStatus.SUCCESS if completed else StageStatus.PARTIAL
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"Nuclei processed {tested}/{len(target_urls)} target URL(s), "
            f"recorded {len(findings)} finding(s)"
            + (f"; {'; '.join(notes)}" if notes else "")
        ),
        artifacts=["analysis/nuclei_findings.json", events_rel, tasks_rel],
        metrics={
            "targets_total": len(target_urls),
            "targets_scheduled": len(run_targets),
            "targets_tested": tested,
            "template_profile_id": profile_id,
            "template_tasks_scheduled": len(template_task_attempts),
            "template_tasks_completed": completed_template_tasks,
            "template_tasks_pending": pending_template_tasks,
            "template_tasks_excluded": template_tasks_excluded,
            "template_tasks_unsupported": template_tasks_unsupported,
            "targets_skipped": skipped,
            "findings": len(findings),
        },
    )


def _findings_from_events(ctx: ExecutionContext, events_rel: str) -> list[dict[str, Any]]:
    try:
        handle = ctx.workspace.resolve_path(events_rel).open("r", encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    with handle:
        for line in handle:
            try:
                ev = json.loads(line)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(ev, dict) or not ev.get("matched-at"):
                continue
            out.append({
                "template_id": str(ev.get("template_id", "unknown")),
                "title": str(ev.get("title", "Nuclei Finding")),
                "severity": str(ev.get("severity", Severity.INFO.value)),
                "category": "nuclei_template_match",
                "location": str(ev["matched-at"]),
                "matcher_name": "",
                "tags": list(ev.get("tags") or []),
                "endpoint_id": str(ev.get("endpoint_id") or ""),
                "extracted_results": list(ev.get("extracted_results") or []),
                "description": str(ev.get("description") or ""),
                "curl_command": "",
                "recovered_from_stream": True,
            })
    return out


def parse_nuclei_jsonl(
    raw_output: str | list[str], endpoint_map: dict[str, str] | None = None
) -> list[dict[str, Any]]:
    """Parse Nuclei JSONL into a minimal, redacted result model.

    Raw request/response blobs are intentionally omitted because they can
    contain cookies, bearer tokens, API keys, and personal data.
    """
    parsed_items: list[dict[str, Any]] = []
    lines = raw_output if isinstance(raw_output, list) else (raw_output or "").splitlines()
    endpoint_map = endpoint_map or {}
    for line in lines:
        candidate = str(line).strip()
        if not candidate:
            continue
        try:
            item = json.loads(candidate)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(item, dict):
            continue
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        matched = _redact_url(str(item.get("matched-at") or ""))
        severity = _map_severity(str(info.get("severity", "info")))
        raw_tags = info.get("tags") or []
        if isinstance(raw_tags, str):
            raw_tags = [tag.strip() for tag in raw_tags.split(",") if tag.strip()]
        raw_extracted = item.get("extracted-results") or []
        if isinstance(raw_extracted, str):
            raw_extracted = [raw_extracted]
        parsed_items.append({
            "template_id": _redact_text(str(item.get("template-id", "unknown"))),
            "host": _redact_url(str(item.get("host") or "")),
            "matched-at": matched,
            "severity": severity,
            "title": _redact_text(str(info.get("name") or item.get("template-id") or "Nuclei Finding")),
            "tags": [
                _redact_text(str(tag))
                for tag in raw_tags
                if isinstance(tag, (str, int, float))
            ],
            "extracted_results": [
                _redact_text(str(value)) for value in raw_extracted
            ],
            "description": _redact_text(str(info.get("description") or "")),
            "endpoint_id": endpoint_map.get(matched, ""),
        })
    return parsed_items