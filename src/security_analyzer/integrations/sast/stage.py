"""Optional pipeline stages for local source intake and source/runtime leads."""
from __future__ import annotations

import logging
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from security_analyzer.core.config_paths import config_dir, config_file
from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.integrations.sast.engine import SourceAnalysisEngine
from security_analyzer.integrations.sast.routes import attach_sources, extract_routes
from security_analyzer.integrations.sast.runner import SafeCommandRunner
from security_analyzer.integrations.sast.source_diff import changed_source_files

_RAN = {"succeeded", "findings"}


def _sast_config(ctx) -> dict:
    root = Path(ctx.workspace.project_root)
    candidate = config_file("settings.yaml", root)
    if candidate.is_file():
        loaded = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
        if isinstance(loaded, dict) and isinstance(loaded.get("sast"), dict):
            raw = dict(loaded["sast"])
            rules = Path(str(raw.get("rules_root", "config/sast/rules")))
            if not rules.is_absolute() and not (root / rules).is_dir():
                raw["rules_root"] = str(config_dir(root) / "sast" / "rules")
            return raw
    cfg = config_file("sast.yaml", root)
    raw = yaml.safe_load(cfg.read_text(encoding="utf-8")) if cfg.is_file() else {}
    return raw if isinstance(raw, dict) else {}


def run_source_intake_analysis(ctx, stage_def) -> StageResult:
    source_config = ctx.config.get("source") if isinstance(ctx.config, dict) else None
    source = source_config.get("path") if isinstance(source_config, dict) else None
    apk_path = ctx.config.get("apk_path") if isinstance(ctx.config, dict) else None
    from security_analyzer.integrations.factory import build_mobile_analyzer
    mobile_results = build_mobile_analyzer(ctx.workspace)(str(apk_path) if apk_path else None)
    if not source:
        if apk_path:
            payload = {
                "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id, "scanners": [], "findings": [],
                "routes": [], "sink_map": {}, "evidence_policy": "candidate_only",
                "mobile": mobile_results or {},
            }
            ctx.workspace.write_json_atomic("analysis/source_intake.json", payload)
            statuses = [item.get("status") for item in (mobile_results or {}).values()]
            status = StageStatus.SUCCESS if statuses and all(value == "SUCCESS" for value in statuses) else StageStatus.PARTIAL
            return StageResult(
                stage_def.stage_id, status,
                "Mobile intake completed" if status == StageStatus.SUCCESS else "APK supplied but no mobile analyzer completed",
                artifacts=["analysis/source_intake.json"],
                metrics={"mobile_tools_total": len(statuses),
                         "mobile_tools_succeeded": statuses.count("SUCCESS")},
            )
        return StageResult(stage_def.stage_id, StageStatus.SKIPPED, "No --source supplied")
    try:
        cfg = _sast_config(ctx)
        timeout = int(cfg.get("timeout_sec", 900))
        root = Path(ctx.workspace.project_root)
        rules = Path(cfg.get("rules_root", "config/sast/rules"))
        rules = rules if rules.is_absolute() else root / rules
        engine = SourceAnalysisEngine(
            ctx.workspace, source,
            rules_root=rules if rules.is_dir() else None,
            runner=SafeCommandRunner(
                timeout_sec=timeout,
            ),
        )
    except (ValueError, OSError, yaml.YAMLError) as exc:
        return StageResult(stage_def.stage_id, StageStatus.FAILED,
                           "Source root or SAST configuration rejected", error=type(exc).__name__)

    enabled = cfg.get("scanners")
    if enabled is not None and (not isinstance(enabled, list) or not all(isinstance(x, str) for x in enabled)):
        return StageResult(stage_def.stage_id, StageStatus.FAILED,
                           "SAST scanner allowlist must be a list of names", error="invalid_scanner_allowlist")
    source_scope = ctx.config.get("source_scope") if isinstance(ctx.config, dict) else None
    source_scope = source_scope if isinstance(source_scope, dict) else {}
    mode = str(source_scope.get("mode") or "full")
    base_ref = source_scope.get("base_ref")
    selected_paths: list[Path] | None = None
    if mode == "diff":
        if not isinstance(base_ref, str) or not base_ref:
            return StageResult(stage_def.stage_id, StageStatus.FAILED,
                               "Source diff scope has no base ref", error="missing_diff_base")
        try:
            selected_paths = changed_source_files(
                engine.source_root, base_ref,
                git_timeout_sec=int(cfg.get("git_timeout_sec", 120)),
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return StageResult(stage_def.stage_id, StageStatus.FAILED,
                               "Could not determine changed source files", error=type(exc).__name__)
        if not selected_paths:
            payload = {
                "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
                "stage_id": stage_def.stage_id, "scanners": [], "findings": [],
                "routes": [], "sink_map": {}, "evidence_policy": "candidate_only",
                "source_scope": {"mode": "diff", "base_ref": base_ref, "files_total": 0},
            }
            payload["mobile"] = mobile_results or {}
            ctx.workspace.write_json_atomic("analysis/source_intake.json", payload)
            mobile_statuses = [item.get("status") for item in (mobile_results or {}).values()]
            mobile_incomplete = bool(apk_path and mobile_statuses) and any(
                value != "SUCCESS" for value in mobile_statuses
            )
            message = f"Diff scope: 0 files changed from {base_ref}; no source files to analyze"
            return StageResult(
                stage_def.stage_id,
                StageStatus.PARTIAL if mobile_incomplete else StageStatus.SUCCESS,
                message + ("; mobile intake incomplete" if mobile_incomplete else ""),
                artifacts=["analysis/source_intake.json"],
                metrics={"source_scope_mode": "diff", "source_files_total": 0,
                         "source_files_analyzed": 0, "targets_total": 1, "targets_tested": 1},
            )

    results, stopped = engine.run_all(
        ctx.resource_governor, timeout_sec=timeout, scanners=enabled, paths=selected_paths,
    )
    routes = extract_routes(engine.source_root, paths=selected_paths)
    findings = attach_sources(engine.merge_findings(results), routes)
    if selected_paths is not None:
        allowed = {path.relative_to(engine.source_root).as_posix() for path in selected_paths}
        findings = tuple(finding for finding in findings if finding.path in allowed)
    sink_map = dict(Counter(f.category for f in findings))
    payload = {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "scanners": [
            {"scanner": r.scanner, "status": r.status, "error_code": r.error_code,
             "findings": len(r.findings), "duration_sec": round(r.duration_sec, 2)}
            for r in results
        ],
        "findings": [finding.to_dict() for finding in findings],
        "routes": routes, "sink_map": sink_map, "evidence_policy": "candidate_only",
        "source_scope": {
            "mode": mode,
            "base_ref": base_ref if mode == "diff" else None,
            "files_total": len(selected_paths) if selected_paths is not None else None,
        },
    }
    payload["mobile"] = mobile_results or {}
    import time as _time
    agentic_enabled = (cfg.get("agentic") or {}).get("enabled", True) is not False
    agentic_state: dict[str, Any] = {"enabled": agentic_enabled, "status": "disabled", "error": "",
                                     "duration_sec": 0.0, "manifest": "", "counts": {}}
    if agentic_enabled:
        _t0 = _time.monotonic()
        try:
            from security_analyzer.integrations.sast.agentic import run_agentic_analysis
            agentic = run_agentic_analysis(
                ctx.workspace, source, scanner_findings=[f.to_dict() | {"path": f.path, "line": f.line} for f in findings],
                reconcile=False)
            partial = bool(agentic.get("errors") or agentic.get("incomplete") or agentic.get("parse_errors"))
            agentic_state.update(status="partial" if partial else "success", counts=agentic["counts"],
                                 manifest="sast/sast_manifest.json")
        except Exception as exc:  # noqa: BLE001 - recorded and reflected in the stage status
            agentic_state.update(status="failed", error=f"{type(exc).__name__}: {str(exc)[:200]}")
        agentic_state["duration_sec"] = round(_time.monotonic() - _t0, 3)
    agentic_state["kind"] = "ai_hypotheses_not_scanner_findings"
    payload["agentic"] = agentic_state
    agentic_incomplete = agentic_state["status"] in {"failed", "partial"}
    from security_analyzer.core.stage_quality import attach_quality, build_source_quality  # stage-quality hook
    attach_quality(payload, build_source_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/source_intake.json", payload)

    ran = [result for result in results if result.status in _RAN]
    mobile_statuses = [item.get("status") for item in (mobile_results or {}).values()]
    mobile_incomplete = bool(apk_path and mobile_statuses) and any(value != "SUCCESS" for value in mobile_statuses)
    incomplete = (
        stopped
        or any(result.status in {"unavailable", "failed"} for result in results)
        or mobile_incomplete
        or agentic_incomplete
    )
    if not ran:
        status, summary = StageStatus.PARTIAL, "No source scanner was available or completed"
    else:
        status = StageStatus.PARTIAL if incomplete else StageStatus.SUCCESS
        summary = f"{len(ran)}/{len(results)} scanner(s) completed"
        if agentic_incomplete:
            summary += f"; agentic SAST {agentic_state['status']}"
    artifact_paths = ["analysis/source_intake.json"]
    artifact_paths.extend(result.artifact_path for result in results if result.artifact_path)
    artifact_paths.extend(engine.last_supply_chain_artifacts)
    artifact_paths = list(dict.fromkeys(artifact_paths))
    return StageResult(
        stage_def.stage_id, status,
        f"{summary}; {len(findings)} candidate finding(s), {len(routes)} route(s)"
        + (f"; diff scope: {len(selected_paths)} files" if selected_paths is not None else ""),
        artifacts=artifact_paths,
        metrics={"candidates": len(findings), "routes": len(routes),
                 "source_scope_mode": mode,
                 "source_files_total": len(selected_paths) if selected_paths is not None else None,
                 "source_files_analyzed": len(selected_paths) if selected_paths is not None else None},
    )


def run_source_runtime_correlation(ctx, stage_def) -> StageResult:
    from security_analyzer.correlation.source_runtime import correlate_routes

    intake = ctx.upstream_artifacts.get("source_intake_analysis", {}).get("analysis/source_intake.json")
    if not isinstance(intake, dict):
        payload = {
            "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
            "stage_id": stage_def.stage_id, "status": "skipped",
            "reason": "source_intake_artifact_unavailable",
            "correlations": [], "unmatched_routes": [],
            "correlations_total": 0, "unmatched_routes_total": 0,
            "correlations_truncated": 0, "unmatched_routes_truncated": 0,
        }
        ctx.workspace.write_json_atomic("analysis/source_runtime_correlation.json", payload)
        return StageResult(
            stage_def.stage_id, StageStatus.SKIPPED,
            "Source intake artifact unavailable; empty correlation artifact persisted",
            artifacts=["analysis/source_runtime_correlation.json"],
            metrics={"correlations": 0, "correlations_total": 0,
                      "unmatched_routes": 0, "input_state": "missing_source_intake"},
        )
    endpoints: list[dict] = []
    try:
        inventory = ctx.workspace.read_json("inventory/unified_endpoints.json")
        endpoints = [item for item in inventory.get("endpoints", []) if isinstance(item, dict)]
    except Exception:
        logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
    timeouts = ctx.config.get("timeouts", {})
    result = correlate_routes(
        intake.get("routes", []), intake.get("findings", []), endpoints,
        window=int(timeouts.get("source_runtime_line_window", 120)),
    )
    payload = {
        "schema_version": "1.0", "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id, "status": "hypothesis_only",
        "correlations": result["correlations"], "unmatched_routes": result["unmatched_routes"],
        "correlations_total": result["correlations_total"],
        "unmatched_routes_total": result["unmatched_routes_total"],
        "correlations_truncated": result["correlations_truncated"],
        "unmatched_routes_truncated": result["unmatched_routes_truncated"],
    }
    from security_analyzer.core.stage_quality import attach_quality, build_correlation_quality  # stage-quality hook
    attach_quality(payload, build_correlation_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("analysis/source_runtime_correlation.json", payload)
    status = (
        StageStatus.PARTIAL
        if not endpoints or result.get("correlations_truncated") or result.get("unmatched_routes_truncated")
        else StageStatus.SUCCESS
    )
    return StageResult(
        stage_def.stage_id, status,
        f"{len(result['correlations'])} source/runtime link(s); all candidates",
        artifacts=["analysis/source_runtime_correlation.json"],
        metrics={
            "targets_total": len(intake.get("routes", [])),
            "targets_tested": len(result["correlations"]),
            "targets_skipped": result["correlations_truncated"] + result["unmatched_routes_truncated"],
            "correlations": len(result["correlations"]),
            "correlations_total": result["correlations_total"],
        },
    )
