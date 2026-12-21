"""Final HTML, PDF, SARIF and run-history export stage."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from security_analyzer import __version__
from security_analyzer.core.stage_registry import StageResult, StageStatus
from security_analyzer.core.workspace import WorkspaceManager
from security_analyzer.reporting.agent_activity_report import AgentActivityReport
from security_analyzer.reporting.coverage_analytics import CoverageAnalytics
from security_analyzer.reporting.html_renderer import HtmlRenderer
from security_analyzer.reporting.run_comparison import RunComparison
from security_analyzer.reporting.run_history import RunHistory
from security_analyzer.reporting.sarif_renderer import SarifRenderer
from security_analyzer.reporting.usage_tracker import UsageTracker


def _material_export_skips(skipped: list[str]) -> list[str]:
    return [item for item in skipped if item != "run_comparison: no baseline"]


def run_report_export_history(ctx, stage_def) -> StageResult:
    workspace = ctx.workspace
    report = workspace.read_json("reports/security_report.json")
    if not isinstance(report, dict):
        raise ValueError("canonical security_report.json must contain an object")
    if report.get("scan_id") != workspace.scan_id:
        raise ValueError("canonical report scan_id does not match active workspace")

    exports: list[dict[str, Any]] = []
    skipped: list[str] = []

    def record(name: str, path: str) -> None:
        exports.append({"name": name, "path": path})

    # Step 6's required order begins with HTML.
    html_content = HtmlRenderer().render(report)
    workspace.write_text_atomic("reports/security_report.html", html_content)
    record("html", "reports/security_report.html")

    # PDF is a conversion of the exact HTML string just persisted above.
    try:
        from security_analyzer.reporting.pdf_renderer import PdfRenderer

        pdf_path = workspace.resolve_path("reports/security_report.pdf")
        PdfRenderer().render(report, pdf_path, html_content=html_content)
        record("pdf", "reports/security_report.pdf")
    except Exception as exc:  # noqa: BLE001 - an optional PDF failure must not block SARIF.
        skipped.append(f"pdf: {type(exc).__name__}: {str(exc)[:200]}")

    # SARIF follows PDF even when PDF conversion is unavailable.
    try:
        sarif = SarifRenderer().render(report)
        workspace.write_json_atomic("reports/security_report.sarif.json", sarif)
        record("sarif", "reports/security_report.sarif.json")
    except Exception as exc:  # noqa: BLE001 - record export failure and continue remaining outputs.
        skipped.append(f"sarif: {type(exc).__name__}: {str(exc)[:200]}")

    try:
        coverage = CoverageAnalytics().summarize(report)
        workspace.write_json_atomic("reports/coverage_summary.json", coverage)
        record("coverage", "reports/coverage_summary.json")
    except Exception as exc:  # noqa: BLE001 - optional analytics must not fail report export.
        skipped.append(f"coverage: {type(exc).__name__}")
    try:
        usage = UsageTracker().summarize(workspace)
        workspace.write_json_atomic("reports/ai_usage.json", usage)
        record("ai_usage", "reports/ai_usage.json")
    except Exception as exc:  # noqa: BLE001 - record optional usage failure and continue.
        skipped.append(f"ai_usage: {type(exc).__name__}")
    try:
        activity = AgentActivityReport().build(workspace)
        workspace.write_json_atomic("reports/agent_activity.json", activity)
        record("agent_activity", "reports/agent_activity.json")
    except Exception as exc:  # noqa: BLE001 - record optional activity failure and continue.
        skipped.append(f"agent_activity: {type(exc).__name__}")

    baseline = getattr(ctx, "baseline_scan_id", None)
    if baseline:
        try:
            baseline_workspace = WorkspaceManager(
                project_root=workspace.project_root,
                output_root_name=str(ctx.config.get("output_root", "output")),
            )
            baseline_workspace.load_scan(str(baseline))
            baseline_report = baseline_workspace.read_json("reports/security_report.json")
            comparison = RunComparison().compare(report, baseline_report)
            workspace.write_json_atomic("reports/run_comparison.json", comparison)
            record("run_comparison", "reports/run_comparison.json")
        except Exception as exc:  # noqa: BLE001 - comparison is optional without a usable baseline.
            skipped.append(f"run_comparison: {type(exc).__name__}")
    else:
        skipped.append("run_comparison: no baseline")

    output_root = Path(str(ctx.config.get("output_root", "output")))
    if not output_root.is_absolute():
        output_root = workspace.project_root / output_root
    try:
        UsageTracker().append_release_ledger(workspace, output_root, release=__version__)
    except Exception as exc:  # noqa: BLE001 - ledger persistence must not block report delivery.
        skipped.append(f"cost_ledger: {type(exc).__name__}")
    try:
        history = RunHistory(output_root).list_runs()
        workspace.write_json_atomic("reports/run_history.json", {"runs": history})
        record("run_history", "reports/run_history.json")
    except Exception as exc:  # noqa: BLE001 - history is supplementary to current exports.
        skipped.append(f"run_history: {type(exc).__name__}")

    manifest = {
        "schema_version": "1.0",
        "scan_id": workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "required_export_order": ["html", "pdf", "sarif"],
        "exports": exports,
        "skipped": skipped,
    }
    from security_analyzer.core.stage_quality import attach_quality, build_export_quality  # stage-quality hook
    attach_quality(manifest, build_export_quality)  # stage-quality hook
    workspace.write_json_atomic("reports/export_manifest.json", manifest)
    artifacts = ["reports/export_manifest.json", *[row["path"] for row in exports]]
    material_skips = _material_export_skips(skipped)
    status = StageStatus.PARTIAL if material_skips else StageStatus.SUCCESS
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"{len(exports)} export(s)"
            + (f", {len(material_skips)} optional item(s) failed or skipped" if material_skips else "")
        ),
        artifacts=artifacts,
        metrics={
            "exports": len(exports),
            "skipped": len(skipped),
            "material_skips": len(material_skips),
        },
    )
