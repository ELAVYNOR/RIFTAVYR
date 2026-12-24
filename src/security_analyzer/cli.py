from __future__ import annotations

import argparse
import contextlib
import importlib.metadata
import importlib.util
import inspect
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from security_analyzer.core.env_loader import load_env_file
from security_analyzer.core.exceptions import SecurityAnalyzerError
from security_analyzer.core.installer.cli_install import add_install_parser, run_install_command
from security_analyzer.core.installer.registry import PROFILES
from security_analyzer.core.stage_registry import DEFAULT_STAGE_DEFINITIONS, STAGE_DEFINITIONS
from security_analyzer.core.workspace import WorkspaceManager
from security_analyzer.main import execute_scan, load_settings, resolve_settings_path, resume_scan, run_doctor
from security_analyzer.ui.runner import print_tui_summary, resolve_ui_mode, run_scan_with_ui
from security_analyzer.utils.redaction import scrub_text


def _version() -> str:
    for distribution in ("riftavyr-scanner", "security-analyzer"):
        try:
            return importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:
            continue
    return "0.2.0"


def _prog_name() -> str:
    invoked = Path(sys.argv[0]).name if sys.argv and sys.argv[0] else ""
    if invoked in {"riftavyr", "attack", "security-analyzer"}:
        return invoked
    return "riftavyr"


def _add_strict_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--strict", action=argparse.BooleanOptionalAction, default=None,
                        help="Live audit watcher: stop at the first step that is not 100%% verified and explain why "
                             "(default: on in an interactive terminal; env RIFTAVYR_STRICT=0/1)")
    parser.add_argument("--audit-level", choices=("strict", "standard"), default="strict",
                        help="strict: warnings also block a step; standard: only blockers block")


def _strict_enabled(args: argparse.Namespace) -> bool:
    if getattr(args, "strict", None) is not None:
        return bool(args.strict)
    env = os.environ.get("RIFTAVYR_STRICT", "").strip().lower()
    if env in {"1", "true", "yes", "on"}:
        return True
    if env in {"0", "false", "no", "off"}:
        return False
    return bool(sys.stdin.isatty() and sys.stdout.isatty() and not getattr(args, "non_interactive", False))


def _with_watcher(inner, holder: dict, args: argparse.Namespace):
    """Wrap on_ready so the strict audit watcher is installed on the orchestrator."""
    def on_ready(orchestrator) -> None:
        if inner is not None:
            inner(orchestrator)
        from riftavyr_audit.stage_watcher import StageWatcher
        from security_analyzer.ui.events import queue_startup_info
        holder["watcher"] = StageWatcher(
            orchestrator,
            interactive=not getattr(args, "non_interactive", False),
            level=getattr(args, "audit_level", "strict"),
            project_root=Path.cwd(),
            announce=lambda label, value: queue_startup_info("audit", label, value),
        ).install()
    return on_ready


def _finish_strict(holder: dict, state, code: int) -> int:
    from riftavyr_audit.stage_watcher import EXIT_STRICT_BLOCKED, print_startup_failure
    watcher = holder.get("watcher")
    if watcher is None:
        print_startup_failure(state)
        return code
    verdict = watcher.final_report()
    return code if verdict == 0 and code in (0, 2) else (EXIT_STRICT_BLOCKED if verdict else code)


def _add_scan_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-u",
        "--target",
        required=True,
        help="Seed target URL to assess (e.g. https://app.example.com)",
    )
    parser.add_argument(
        "--settings",
        type=Path,
        default=Path("config/settings.yaml"),
        help="Pipeline settings and rate-limit config (default: config/settings.yaml)",
    )
    parser.add_argument(
        "--auth-profiles",
        type=Path,
        default=None,
        help="Optional authenticated session/token profiles for multi-role IDOR & JWT checks",
    )
    parser.add_argument(
        "--output-root",
        default=None,
        help="Directory where scan workspaces are stored (default: output)",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        metavar="BASELINE_SCAN_ID",
        help="Prior scan ID to diff new subdomains, endpoints, ports, and findings against",
    )
    parser.add_argument(
        "--source", type=Path, default=None, metavar="PATH",
        help="Local source tree to analyse; enables source analysis stages whose findings remain candidates",
    )
    parser.add_argument("--apk", type=Path, default=None, metavar="PATH",
                        help="Supplied APK for optional JADX/Apktool mobile intake")
    parser.add_argument("--pcap", type=Path, default=None, metavar="PATH",
                        help="Supplied project-local PCAP for optional network_packet_analysis")
    parser.add_argument("--hash-inventory", type=Path, default=None, metavar="PATH",
                        help="Approved project-local offline hash inventory for credential_security_audit")
    parser.add_argument("--fix", action=argparse.BooleanOptionalAction, default=None,
                        help="Remediation stage (default: on). Patches with --source, guidance without; --no-fix disables")
    parser.add_argument("-n", "--non-interactive", action="store_true",
                        help="Headless CI mode: plain output and no interactive prompts")
    parser.add_argument("--yes", action="store_true",
                        help="Record explicit authorization supplied to the host Docker launcher")
    parser.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"),
                        default=None, help="Exit 3 if a confirmed finding meets this severity threshold")
    parser.add_argument("--fail-on-include", nargs="*", choices=("potential", "review"), default=[],
                        help="Also count potential findings or findings needing human review")
    parser.add_argument("--allow-partial", action="store_true",
                        help="Treat partial scan exit code 2 as success")
    parser.add_argument("--scope-mode", choices=("auto", "diff", "full"), default="auto",
                        help="Source file scope: changed files in CI, or the full source tree")
    parser.add_argument("--diff-base", default=None, metavar="REF",
                        help="Git base ref for --scope-mode diff (defaults to CI base or main)")
    parser.add_argument("--mode", choices=("quick", "standard", "deep", "diff"),
                        default=None, help="Scan depth; defaults to riftavyr.yaml (deep)")
    parser.add_argument("--agents", choices=("on", "off", "auto"), default="auto",
                        help="Model-driven agent investigation: auto (default) turns on when the "
                             "API key and model are configured")
    parser.add_argument(
        "--preflight",
        choices=["auto", "off", "core-only", "browser-enabled", "full-scanner"],
        default="auto",
        help="Preflight check before the scan: auto (default) reports missing tools and continues; "
             "a named profile stops if it is not ready",
    )
    parser.add_argument(
        "--ui",
        choices=["auto", "tui", "plain", "off"],
        default=None,
        help="Progress display: auto, plain, or off. Env: RIFTAVYR_UI",
    )
    parser.add_argument("--post-verify", action="store_true",
                        help="After scan, verify every registered stage and required artifact")
    _add_strict_arguments(parser)


def build_parser() -> argparse.ArgumentParser:
    description = (
        "RIFTAVYR — Scope-enforced, evidence-driven web application security pipeline.\n\n"
        "What RIFTAVYR can do:\n"
        "  1. Asset & Subdomain Recon   : Passive/active domain discovery & dangling CNAME takeover checks\n"
        "  2. Endpoint & JS Discovery   : Deduplicated path probing, headless browser crawl, OpenAPI/JS secret mining\n"
        "  3. Auth & Session Auditing   : Multi-role IDOR/BOLA matrix, token refresh, and JWT security checks\n"
        "  4. Non-Destructive Probing   : Read-only parameter reflection/redirect canaries, TLS & security headers\n"
        "  5. Verification & Reporting  : SHA-256 evidence hashing, deduplication, baseline diffing & JSON/MD/HTML reports"
    )
    epilog = (
        "How to run:\n"
        "  riftavyr -u https://example.com/                         Scan with riftavyr.yaml defaults (deep mode)\n"
        "  riftavyr https://example.com/                            Bare URL shorthand\n"
        "  Docker: alias riftavyr='docker compose exec security-analyzer riftavyr'  then use the same commands\n"
        "\n"
        "Options for a scan:\n"
        "  -u, --target URL        Assessment entry URL; discovered subdomains are evaluated under this assessment\n"
        "      --settings FILE     Pipeline settings (default: config/settings.yaml)\n"
        "      --auth-profiles F   Authenticated test identities for IDOR/authorization checks\n"
        "      --output-root DIR   Where scan results are stored (default: output)\n"
        "      --baseline SCAN_ID  Compare against an earlier scan\n"
        "      --preflight MODE    Preflight profile before scanning (default: auto)\n"
        "\n"
        "Other commands:\n"
        "  riftavyr -h | --help | -help                             Show this help message\n"
        "  riftavyr -v | --version                                  Show the version\n"
        "  riftavyr resume --scan-id <SCAN_ID> --stage consolidated_reporting\n"
        "  riftavyr status --scan-id <SCAN_ID>                      Progress and coverage\n"
        "  riftavyr report --scan-id <SCAN_ID>                      Regenerate JSON/MD/HTML reports\n"
        "  riftavyr diff --scan-id <NEW_SCAN_ID> --baseline <OLD_SCAN_ID>\n"
        "  riftavyr stages                                          List all pipeline stages & dependencies\n"
        "  riftavyr doctor --profile full-scanner                   Verify installed tools & environment\n"
        "  riftavyr install --profile full-scanner --native          Install native dependencies\n"
        "  riftavyr cleanup --older-than-days 30 [--execute]        Delete old scans (dry run by default)\n"
        "\n"
        "Reports are written to output/<scan_id>/reports/ (security_report.html / .md / .json).\n"
        "Only scan systems you are explicitly authorized to test."
    )
    parser = argparse.ArgumentParser(
        prog=_prog_name(),
        description=description,
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=(
            f"riftavyr {_version()} (image tag: "
            f"{os.environ.get('RIFTAVYR_VERSION', 'not running in Docker')})"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    doctor_p = sub.add_parser(
        "doctor",
        help="Validate configuration, proxy settings, and external tool readiness",
    )
    doctor_p.add_argument(
        "--profile",
        choices=PROFILES,
        default="core-only",
    )
    doctor_p.add_argument(
        "--settings",
        type=Path,
        default=Path("config/settings.yaml"),
    )
    doctor_p.add_argument("--native", action="store_true", help="Check native dependencies without invoking Docker")
    doctor_p.add_argument("--fix", action="store_true", help="Apply safe local repairs without sudo or apt")
    doctor_p.add_argument("--dry-run", action="store_true", help="Show doctor repairs without changing files")

    add_install_parser(sub)

    attack_p = sub.add_parser(
        "attack",
        help="Start a new authorized security assessment against --target",
    )
    _add_scan_arguments(attack_p)

    scan_p = sub.add_parser(
        "scan",
        help="Alias for 'attack' to start a new authorized assessment",
    )
    _add_scan_arguments(scan_p)

    resume_p = sub.add_parser(
        "resume",
        help="Resume an existing scan; selected stages automatically include prerequisites",
    )
    resume_p.add_argument("--scan-id", required=True)
    resume_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    resume_p.add_argument("--auth-profiles", type=Path, default=None)
    resume_p.add_argument("--output-root", default=None)
    resume_p.add_argument("--ui", choices=["auto", "tui", "plain", "off"], default=None)
    resume_p.add_argument(
        "--baseline",
        default=None,
        metavar="BASELINE_SCAN_ID",
        help="Optional prior scan ID to diff new subdomains, endpoints, ports, and findings against",
    )
    resume_p.add_argument(
        "--source", type=Path, default=None, metavar="PATH",
        help="Local source tree used for this scan's source analysis stages",
    )
    resume_p.add_argument("--apk", type=Path, default=None, metavar="PATH",
                          help="Supplied APK for optional JADX/Apktool mobile intake")
    resume_p.add_argument("--pcap", type=Path, default=None, metavar="PATH",
                          help="Supplied project-local PCAP for optional network_packet_analysis")
    resume_p.add_argument("--hash-inventory", type=Path, default=None, metavar="PATH",
                          help="Approved project-local offline hash inventory for credential_security_audit")
    resume_p.add_argument("-n", "--non-interactive", action="store_true",
                          help="Headless CI mode: plain output and no interactive prompts")
    resume_p.add_argument("--yes", action="store_true",
                          help="Record explicit authorization supplied to the host Docker launcher")
    resume_p.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"), default=None)
    resume_p.add_argument("--fail-on-include", nargs="*", choices=("potential", "review"), default=[])
    resume_p.add_argument("--allow-partial", action="store_true")
    resume_p.add_argument("--scope-mode", choices=("auto", "diff", "full"), default="auto")
    resume_p.add_argument("--diff-base", default=None, metavar="REF")
    resume_p.add_argument("--mode", choices=("quick", "standard", "deep", "diff"),
                          default=None, help="Scan depth used for this resumed scan")
    resume_p.add_argument("--agents", choices=("on", "off", "auto"), default="auto",
                          help="Run model-driven agent investigation (optional stage)")
    _add_strict_arguments(resume_p)
    resume_p.add_argument(
        "--stage",
        action="append",
        default=[],
        metavar="STAGE_ID",
        help="Run a stage and all of its transitive prerequisites; repeatable",
    )

    view_p = sub.add_parser(
        "view",
        help="Open the live/persisted agent dashboard for an existing scan",
    )
    view_p.add_argument("scan_id", help="Existing RIFTAVYR scan ID")
    view_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    view_p.add_argument("--output-root", default=None)

    status_p = sub.add_parser(
        "status",
        help="Show scan stage states, metrics, and coverage summary",
    )
    status_p.add_argument("--scan-id", required=True)
    status_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    status_p.add_argument("--output-root", default=None)

    report_p = sub.add_parser(
        "report",
        help="Regenerate JSON, Markdown, and HTML reports from scan artifacts",
    )
    report_p.add_argument("--scan-id", required=True)
    report_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    report_p.add_argument("--output-root", default=None)
    report_p.add_argument(
        "--baseline",
        default=None,
        metavar="BASELINE_SCAN_ID",
        help="Optional prior scan ID to compute continuous-monitoring deltas in the report",
    )

    diff_p = sub.add_parser(
        "diff",
        help="Compare a scan against a baseline scan to detect newly exposed assets and findings",
    )
    diff_p.add_argument("--scan-id", required=True)
    diff_p.add_argument("--baseline", required=True, metavar="BASELINE_SCAN_ID")
    diff_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    diff_p.add_argument("--output-root", default=None)

    sub.add_parser("init", help="Create the scope and config files for an authorized target")

    fix_p = sub.add_parser("fix", help="Stage remediation patches for confirmed findings in a finished scan")
    fix_p.add_argument("scan_id")
    fix_p.add_argument("--source", type=Path, required=True,
                       help="Local source tree used to anchor proposed fixes")
    fix_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    fix_p.add_argument("--output-root", default=None)

    apply_p = sub.add_parser("apply", help="Apply one staged patch after explicit human approval")
    apply_p.add_argument("scan_id")
    apply_p.add_argument("--finding", required=True)
    apply_p.add_argument("--source", type=Path, required=True)
    apply_p.add_argument("--approve", action="store_true",
                         help="Explicitly approve modification of the real source tree")
    apply_p.add_argument("--actor", required=True, help="Human operator identifier for the audit record")
    apply_p.add_argument("--reason", required=True, help="Reason for approving this patch")
    apply_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    apply_p.add_argument("--output-root", default=None)

    cleanup_p = sub.add_parser(
        "cleanup",
        help="Delete expired scan data and secrets (dry run unless --execute)",
    )
    cleanup_p.add_argument("--older-than-days", type=int, required=True)
    cleanup_p.add_argument("--output-root", default="output")
    cleanup_p.add_argument("--secrets-root", default="secrets")
    cleanup_p.add_argument(
        "--execute",
        action="store_true",
        help="Actually delete. Without this flag nothing is removed.",
    )

    agent_p = sub.add_parser("agent", help="Run the standalone scoped agent engine")
    agent_p.add_argument("target", help="Authorized target URL, domain, or local source path")
    agent_p.add_argument("--mode", choices=("quick", "standard", "deep", "diff"), default="deep")
    agent_p.add_argument("--instruction", default="")

    stages_p = sub.add_parser(
        "stages",
        help="List all registered pipeline stages and their dependencies",
    )
    stages_p.add_argument("--scan-id", default=None,
                          help="List the stages enabled for an existing scan")
    stages_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    stages_p.add_argument("--output-root", default=None)
    verify_p = sub.add_parser("verify", help="Verify every registered stage and its persisted artifacts")
    verify_p.add_argument("--scan-id", required=True)
    verify_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    verify_p.add_argument("--output-root", default=None)
    project_p = sub.add_parser("verify-project", help="Deep repository verification")
    project_p.add_argument("--root", type=Path, default=Path.cwd())
    project_p.add_argument("--run-tests", action="store_true")
    project_p.add_argument("--test-timeout", type=int, default=1800)
    history_p = sub.add_parser("history", help="List assessment history")
    history_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml"))
    history_p.add_argument("--output-root", default=None)
    history_p.add_argument("--limit", type=int, default=None)
    history_p.add_argument("--offset", type=int, default=0)
    compare_p = sub.add_parser("compare", help="Compare current assessment with baseline")
    compare_p.add_argument("--scan-id", required=True); compare_p.add_argument("--baseline", required=True)  # noqa: E702
    compare_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml")); compare_p.add_argument("--output-root", default=None)  # noqa: E702
    export_p = sub.add_parser("export", help="Export assessment with integrity manifest")
    export_p.add_argument("--scan-id", required=True); export_p.add_argument("--destination", type=Path, required=True)  # noqa: E702
    export_p.add_argument("--settings", type=Path, default=Path("config/settings.yaml")); export_p.add_argument("--output-root", default=None)  # noqa: E702
    import_p = sub.add_parser("import", help="Import and verify an assessment archive")
    import_p.add_argument("--archive", type=Path, required=True); import_p.add_argument("--output-root", default="output")  # noqa: E702
    return parser


def _workspace_for_scan(
    scan_id: str,
    settings_path: Path,
    output_root: str | None,
) -> WorkspaceManager:
    settings = load_settings(settings_path)
    selected_root = output_root or str(settings.get("output_root", "output"))
    workspace = WorkspaceManager(output_root_name=selected_root)
    workspace.load_scan(scan_id)
    return workspace


def _build_report_payload(
    workspace: WorkspaceManager,
    baseline_scan_id: str | None = None,
) -> dict[str, Any]:
    from security_analyzer.reporting import ReportBuilder

    sig = inspect.signature(ReportBuilder.__init__)
    if "baseline_scan_id" in sig.parameters:
        return ReportBuilder(
            workspace,
            baseline_scan_id=baseline_scan_id,
        ).build()
    return ReportBuilder(workspace).build()


def _run_verify(args: argparse.Namespace) -> int:
    from riftavyr_audit.runtime_verifier import RuntimeVerifier
    workspace = _workspace_for_scan(args.scan_id, args.settings, args.output_root)
    result = RuntimeVerifier(workspace).verify()
    workspace.write_json_atomic("verification/deep_run_verification.json", result)
    print(f"RIFTAVYR RUN VERIFICATION: {result['status']}")
    for row in result["stages"]:
        print(f"[{row['verification']}] {row['stage_id']} ({row['status']}): {row['detail']}")
    for row in result["checks"]:
        print(f"[{row['status']}] {row['id']}: {row['detail']}")
    print(json.dumps(result["summary"], sort_keys=True))
    return 0 if result["status"] == "PASSED" else 1


def _run_verify_project(args: argparse.Namespace) -> int:
    from riftavyr_audit.project_verifier import ProjectVerifier
    if not 1 <= args.test_timeout <= 86400: raise ValueError("--test-timeout must be 1..86400")  # noqa: E701
    result = ProjectVerifier(args.root).verify(run_tests=args.run_tests, test_timeout=args.test_timeout)
    print(f"RIFTAVYR PROJECT VERIFICATION: {result['status']}")
    for row in result["checks"]: print(f"[{row['status']}] {row['id']}: {row['detail']}")  # noqa: E701
    return 0 if result["status"] == "PASSED" else 1


def _run_history(args: argparse.Namespace) -> int:
    from security_analyzer.reporting.run_history import RunHistory
    settings=load_settings(args.settings); root=args.output_root or str(settings.get("output_root","output"))  # noqa: E702
    rows=RunHistory(root).list_runs(args.limit, offset=args.offset)
    print(json.dumps({"count":len(rows),"assessments":rows},indent=2,sort_keys=True)); return 0  # noqa: E702


def _run_compare(args: argparse.Namespace) -> int:
    from security_analyzer.reporting.run_comparison import RunComparison
    current=_workspace_for_scan(args.scan_id,args.settings,args.output_root)
    baseline=_workspace_for_scan(args.baseline,args.settings,args.output_root)
    result=RunComparison().compare(current.read_json("reports/security_report.json"),baseline.read_json("reports/security_report.json"))
    current.write_json_atomic("reports/run_comparison.json",result)
    print(json.dumps(result,indent=2,sort_keys=True)); return 0  # noqa: E702


def _run_export(args: argparse.Namespace) -> int:
    from security_analyzer.reporting.assessment_state import AssessmentState
    workspace=_workspace_for_scan(args.scan_id,args.settings,args.output_root)
    print(json.dumps(AssessmentState().export(workspace.scan_dir,args.destination),indent=2,sort_keys=True)); return 0  # noqa: E702


def _run_import(args: argparse.Namespace) -> int:
    from security_analyzer.reporting.assessment_state import AssessmentState
    print(json.dumps(AssessmentState().import_archive(args.archive,args.output_root),indent=2,sort_keys=True)); return 0  # noqa: E702


def _run_status(args: argparse.Namespace) -> int:
    workspace = _workspace_for_scan(
        args.scan_id,
        args.settings,
        args.output_root,
    )
    state = workspace.read_json("scan_state.json")
    coverage = (
        workspace.read_json("coverage_summary.json")
        if workspace.coverage_file.is_file()
        else {}
    )
    print(
        json.dumps(
            {
                "scan_id": workspace.scan_id,
                "scan_dir": str(workspace.scan_dir),
                "overall_status": state.get("overall_status", "UNKNOWN"),
                "state": state,
                "coverage": coverage,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _run_report(args: argparse.Namespace) -> int:
    from security_analyzer.reporting import (
        HtmlRenderer,
        MarkdownRenderer,
    )

    workspace = _workspace_for_scan(
        args.scan_id,
        args.settings,
        args.output_root,
    )
    baseline_id = getattr(args, "baseline", None)
    if not baseline_id and workspace.state_file.is_file():
        state = workspace.read_json("scan_state.json")
        baseline_id = str(state.get("baseline_scan_id") or "").strip() or None
    if baseline_id:
        _workspace_for_scan(
            baseline_id,
            args.settings,
            args.output_root,
        )

    payload = _build_report_payload(
        workspace,
        baseline_scan_id=baseline_id,
    )
    workspace.write_json_atomic(
        "reports/security_report.json",
        payload,
    )
    workspace.write_text_atomic(
        "reports/security_report.md",
        MarkdownRenderer().render(payload),
    )
    workspace.write_text_atomic(
        "reports/security_report.html",
        HtmlRenderer().render(payload),
    )
    from security_analyzer.reporting import (
        AgentActivityReport,
        CoverageAnalytics,
        PdfRenderer,
        SarifRenderer,
        UsageTracker,
    )
    workspace.write_json_atomic("reports/security_report.sarif", SarifRenderer().render(payload))
    workspace.write_json_atomic("reports/ai_usage.json", UsageTracker().summarize(workspace))
    workspace.write_json_atomic("reports/agent_activity.json", AgentActivityReport().build(workspace))
    workspace.write_json_atomic("reports/coverage_analytics.json", CoverageAnalytics().summarize(payload))
    try:
        PdfRenderer().render(payload, workspace.resolve_path("reports/security_report.pdf"))
        pdf_status = "generated"
    except RuntimeError as exc:
        pdf_status = str(exc)
    print(
        json.dumps(
            {
                "scan_id": workspace.scan_id,
                "baseline_scan_id": baseline_id,
                "reports": [
                    "reports/security_report.json",
                    "reports/security_report.md",
                    "reports/security_report.html",
                    "reports/security_report.sarif",
                    "reports/ai_usage.json",
                    "reports/agent_activity.json",
                    "reports/coverage_analytics.json",
                ],
                "pdf_status": pdf_status,
                "summary": payload.get("summary", {}),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _run_diff(args: argparse.Namespace) -> int:
    workspace = _workspace_for_scan(
        args.scan_id,
        args.settings,
        args.output_root,
    )
    _workspace_for_scan(
        args.baseline,
        args.settings,
        args.output_root,
    )
    payload = _build_report_payload(
        workspace,
        baseline_scan_id=args.baseline,
    )
    diff_section = payload.get("baseline_diff", {})
    workspace.write_json_atomic(
        "reports/baseline_diff.json",
        diff_section,
    )
    print(
        json.dumps(
            {
                "scan_id": workspace.scan_id,
                "baseline_scan_id": args.baseline,
                "artifact": "reports/baseline_diff.json",
                "baseline_diff": diff_section,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _run_stages(scan_id: str | None = None, settings_path: Path | None = None,
                output_root: str | None = None) -> int:
    payload: list[dict[str, Any]] = []
    definitions = DEFAULT_STAGE_DEFINITIONS
    if scan_id:
        workspace = _workspace_for_scan(
            scan_id, settings_path or Path("config/settings.yaml"), output_root,
        )
        state = workspace.read_json("scan_state.json")
        stage_ids = state.get("stages") if isinstance(state.get("stages"), dict) else {}
        if stage_ids:
            definitions = tuple(definition for definition in STAGE_DEFINITIONS
                                if definition.stage_id in stage_ids)
    for definition in definitions:
        payload.append(
            {
                "stage_id": definition.stage_id,
                "title": definition.title,
                "phase": definition.phase,
                "dependencies": list(definition.dependencies),
                "optional_dependencies": list(definition.optional_dependencies),
                "artifacts": [
                    artifact.relative_path
                    for artifact in definition.artifacts
                ],
            }
        )
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def _prior_scan_dirs(target: str, settings_path: Path | None,
                     output_root: str | None) -> list[Path]:
    """Existing scan folders for this target, oldest first (only real scans with scan_state.json)."""
    settings = load_settings(settings_path)
    if output_root:
        settings["output_root"] = output_root
    root = WorkspaceManager(
        project_root=None, output_root_name=str(settings.get("output_root", "output"))
    ).output_root
    if not root.is_dir():
        return []
    slug = WorkspaceManager.generate_scan_id(target).rsplit("_", 3)[0]
    pattern = re.compile(rf"^{re.escape(slug)}_\d{{8}}_\d{{6}}_[0-9a-f]{{6}}$")
    return sorted(
        d for d in root.iterdir()
        if d.is_dir() and not d.is_symlink() and pattern.match(d.name)
        and (d / "scan_state.json").is_file()
    )


def _pin_resume_settings(args: argparse.Namespace, scan_id: str) -> None:
    """Reuse the mode and agent setting saved when this scan started."""
    root = Path.cwd()
    output_root = Path(str(getattr(args, "output_root", None) or "output")).expanduser()
    if not output_root.is_absolute():
        output_root = root / output_root
    scan_dir = output_root / scan_id
    try:
        saved = json.loads((scan_dir / "meta" / "config_snapshot.json").read_text(encoding="utf-8"))
        config = saved.get("config") if isinstance(saved, dict) else None
    except (OSError, ValueError):
        config = None
    if isinstance(config, dict):
        mode = config.get("scan_mode")
        if mode in {"quick", "standard", "deep", "diff"}:
            args.mode = mode
        agents_cfg = config.get("agents")
        if isinstance(agents_cfg, dict) and "enabled" in agents_cfg:
            args.agents = "on" if agents_cfg.get("enabled") else "off"
    print(f"[riftavyr] resuming {scan_id} with saved mode={getattr(args, 'mode', None)} agents={getattr(args, 'agents', None)}")


def _choose_resume_or_restart(args: argparse.Namespace) -> str | None:
    """Return scan_id to resume, or None to start fresh (old folders are removed on restart)."""
    prior = _prior_scan_dirs(args.target, args.settings, args.output_root)
    if not prior:
        return None  # nothing exists for this URL: no question asked
    latest = prior[-1]
    interactive = sys.stdin.isatty() and not (args.non_interactive or args.yes)
    choice = "r"
    if interactive:
        print(f"\nFound previous output for this URL: {latest.name}")
        while True:
            try:
                answer = input("  [r] Resume where it stopped   [s] Start over (deletes old output)   [q] Quit > ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = "q"
            if answer in {"r", "s", "q"}:
                choice = answer
                break
    if choice == "q":
        raise SystemExit(0)
    if choice == "r":
        _pin_resume_settings(args, latest.name)
        return latest.name
    for old in prior:
        shutil.rmtree(old, ignore_errors=True)
    print(f"Removed old output: {', '.join(d.name for d in prior)}")
    return None


def _install_cancel_handlers() -> None:
    """Convert SIGTERM into an interrupt handled by the pipeline orchestrator."""
    import signal
    import threading

    if threading.current_thread() is not threading.main_thread():
        return

    def raise_interrupt(_signum, _frame):
        raise KeyboardInterrupt

    with contextlib.suppress(ValueError, OSError):
        signal.signal(signal.SIGTERM, raise_interrupt)


_COMMANDS = frozenset({
    "doctor", "install", "init", "scan", "attack", "resume", "status", "view", "report",
    "diff", "fix", "apply", "cleanup", "stages", "verify", "verify-project",
    "history", "compare", "export", "import", "agent",
})


def _normalize_argv(argv: list[str] | None) -> list[str]:
    invoked = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    raw = list(sys.argv[1:] if argv is None else argv)

    if len(raw) >= 2 and raw[0] == "/u":
        raw = ["scan", "--target", raw[1], "--post-verify", *raw[2:]]

    # Accept the single-dash spelling `riftavyr -help` as an alias for --help.
    raw = ["--help" if item == "-help" else item for item in raw]

    # Support direct `attack --target ...` or `attack -h` invocation without repeating `attack`.
    if invoked == "attack" and (not raw or raw[0] not in _COMMANDS):
        return ["attack", *raw]

    # Support bare URL shorthand: `riftavyr https://example.com`.
    if raw and not raw[0].startswith("-") and raw[0] not in _COMMANDS:
        return ["attack", "--target", *raw]

    if raw and raw[0].startswith("-") and raw[0] not in {"-h", "--help", "-v", "--version"}:
        return ["attack", *raw]

    return raw



def _print_startup_info() -> None:
    from security_analyzer.ui.events import STARTUP_INFO

    for _section, label, value in STARTUP_INFO:
        print(f"[riftavyr] {label:<10} : {value}")
    STARTUP_INFO.clear()


def _apply_easy_config(args: argparse.Namespace) -> None:
    """Resolve one-file defaults before invoking the existing scan pipeline."""
    from security_analyzer.core import easy_config

    root = Path.cwd()
    # Only the root .env is loaded.
    load_env_file()
    config = easy_config.load(root)
    if getattr(args, "non_interactive", False):
        args.ui = "plain"
        os.environ["RIFTAVYR_UI"] = "plain"
    warning = easy_config.warn_if_key_file_open(easy_config.find_config(root))
    if warning:
        print(f"[riftavyr] WARNING: {warning}")
    easy_config.apply_env(config)
    burp_note = easy_config.fallback_if_burp_unreachable()
    if burp_note:
        print(f"[riftavyr] {burp_note}; using native browser capture instead")
    scan_config = config.get("scan") or {}
    args.mode = args.mode or scan_config.get("mode", "deep")
    if args.mode not in {"quick", "standard", "deep", "diff"}:
        raise ValueError("scan.mode must be quick, standard, deep, or diff")
    if args.output_root is None:
        args.output_root = str(scan_config.get("output_root") or config.get("output_root") or "output")
    extras = config.get("target_extras") or {}
    if not isinstance(extras, dict):
        raise ValueError("target_extras must be a mapping")
    if args.auth_profiles is None and extras.get("auth_profiles"):
        args.auth_profiles = Path(str(extras["auth_profiles"])).expanduser()
    if args.source is None and extras.get("source_path"):
        args.source = Path(str(extras["source_path"])).expanduser()

    # Build user A / user B identities from .env when no profile file was supplied.
    auth_notes: list[str] = []
    if args.auth_profiles is None:
        auth_out = Path(args.output_root).expanduser()
        if not auth_out.is_absolute():
            auth_out = root / auth_out
        auth_seed = getattr(args, "target", None) or getattr(args, "scan_id", "") or "scan"
        args.auth_profiles, auth_notes = easy_config.auto_auth_profiles(auth_out, str(auth_seed))

    if args.scope_mode == "auto":
        args.scope_mode = "diff" if args.source and os.environ.get("GITHUB_BASE_REF") else "full"
    if args.scope_mode == "diff" and not args.source:
        raise ValueError("--scope-mode diff requires --source")
    if args.scope_mode == "diff" and not args.diff_base:
        args.diff_base = os.environ.get("GITHUB_BASE_REF") or "main"

    ai_on, ai_reason = easy_config.ai_enabled(config)
    if ai_on:
        from security_analyzer.core.preflight_checks import check_environment

        readiness_problems = check_environment(agents="on", config=config)
        readiness_reasons = [problem.what for problem in readiness_problems
                             if "free disk" not in problem.what.lower()]
    else:
        readiness_reasons = [ai_reason]
    agents_ready = ai_on and not readiness_reasons
    readiness_reason = "; ".join(readiness_reasons) if readiness_reasons else ai_reason
    if args.agents == "auto":
        args.agents = "on" if agents_ready else "off"
    elif args.agents == "on" and not agents_ready:
        print(f"[riftavyr] AI requested but unavailable ({readiness_reason}); continuing with AI off")
        args.agents = "off"
    provider = os.environ.get("RIFTAVYR_PROXY_PROVIDER", "native")
    if args.agents == "on" and agents_ready:
        ai_label = f"ON ({ai_reason}; Docker, agent SDK, LLM key and sandbox network ready)"
    elif args.agents == "off" and agents_ready:
        ai_label = "OFF (disabled by --agents off)"
    elif ai_on:
        ai_label = (
            f"investigation OFF ({readiness_reason}); triage/final-review ON ({ai_reason})"
        )
    else:
        ai_label = f"OFF ({readiness_reason})"
    from security_analyzer.ui.events import STARTUP_INFO, queue_startup_info

    STARTUP_INFO.clear()
    queue_startup_info("config", "Mode", args.mode)
    queue_startup_info("config", "AI", ai_label)
    queue_startup_info("config", "Proxy", provider)
    for line in easy_config.describe_sources(config, auth_path=args.auth_profiles):
        label, _, value = line.partition(":")
        queue_startup_info("config", label.strip(), value.strip())
    for note in auth_notes:
        queue_startup_info("config", "Note", note)


def _explain_exit(code: int, state: Any) -> int:
    """Say why a scan ended non-zero and what to run next."""
    if not code or not isinstance(state, dict):
        return code
    error, scan_id = state.get("error"), state.get("scan_id")
    if error:
        print(f"Reason: {scrub_text(str(error))}", file=sys.stderr)
    if scan_id:
        print(f"Next: riftavyr status --scan-id {scan_id}", file=sys.stderr)
    elif error:
        print("Next: riftavyr doctor", file=sys.stderr)
    return code


def _apply_ci_exit_policy(
    scan_code: int,
    state: dict[str, Any],
    *,
    fail_on: str | None,
    include: list[str] | None,
    allow_partial: bool,
    output_root: str | None,
) -> int:
    """Apply the CI severity gate while preserving failure/cancellation codes."""
    if scan_code in {1, 4, 130}:
        return scan_code
    verdict = None
    if fail_on:
        scan_id = str(state.get("scan_id") or "").strip()
        if not scan_id:
            print("[riftavyr] CI gate failed: scan result has no scan_id", file=sys.stderr)
            return 1
        report_root = Path(output_root or "output").expanduser()
        if not report_root.is_absolute():
            report_root = Path.cwd() / report_root
        report_path = report_root / scan_id / "reports" / "security_report.json"
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            if not isinstance(report, dict):
                raise ValueError("report root must be a JSON object")
            from security_analyzer.ci.gate import DEFAULT_GROUPS, OPTIONAL_GROUPS, evaluate_gate

            groups = DEFAULT_GROUPS + tuple(OPTIONAL_GROUPS[name] for name in (include or []))
            verdict = evaluate_gate(report, fail_on, groups)
        except (OSError, json.JSONDecodeError, ValueError, KeyError) as exc:
            print(f"[riftavyr] CI gate failed to read report: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"ci_gate": verdict}, indent=2, sort_keys=True), file=sys.stderr)
        if verdict["failed"]:
            return 3
    if scan_code == 2 and allow_partial:
        return 0
    return scan_code


def _doctor_fixes(*, dry_run: bool) -> list[dict[str, str]]:
    """Apply only local, non-privileged doctor repairs; report manual work."""
    root = Path.cwd()
    results: list[dict[str, str]] = []

    def record(name: str, status: str, detail: str) -> None:
        results.append({"name": name, "status": status, "detail": detail})

    for name in ("output", "secrets"):
        path = root / name
        if name == "secrets" and not path.exists() and not path.is_symlink():
            record(name, "skipped", "not present; private state is created on demand in a protected location")
            continue
        if path.exists() and not path.is_dir():
            record(name, "manual", f"{path} exists but is not a directory")
            continue
        if path.exists() and hasattr(os, "getuid") and path.stat().st_uid != os.getuid():
            record(name, "manual", f"Wrong owner; inspect with ls -ld {name} (doctor never uses sudo)")
            continue
        if path.exists() and stat.S_IMODE(path.stat().st_mode) == 0o700:
            record(name, "skipped", "already exists with mode 0700")
            continue
        record(name, "skipped" if dry_run else "fixed", f"would set {name}/ to mode 0700")
        if not dry_run:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.chmod(0o700)

    config_file = root / "riftavyr.yaml"
    if config_file.is_file() and stat.S_IMODE(config_file.stat().st_mode) & 0o077:
        record("riftavyr.yaml", "skipped" if dry_run else "fixed", "would restrict permissions to 0600")
        if not dry_run:
            config_file.chmod(0o600)

    copies = {
        ".env": ".env.example",
    }
    for destination, source in copies.items():
        dest_path, source_path = root / destination, root / source
        if dest_path.exists():
            record(destination, "skipped", "already exists")
        elif not source_path.is_file():
            record(destination, "manual", f"example file is missing: {source}")
        else:
            record(destination, "skipped" if dry_run else "fixed", f"would copy {source}")
            if not dry_run:
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source_path, dest_path)
                if destination == ".env":
                    dest_path.chmod(0o600)

    example_file = root / "config/example.yaml"
    import yaml as _yaml

    try:
        example_data = (
            _yaml.safe_load(example_file.read_text(encoding="utf-8")) or {}
            if example_file.is_file()
            else {}
        )
    except (OSError, UnicodeError, ValueError, _yaml.YAMLError) as exc:
        example_data = None
        example_error = f"invalid config/example.yaml: {type(exc).__name__}: {exc}"
    else:
        example_error = "example file is missing: config/example.yaml"
    for destination, key in (
        ("riftavyr.yaml", "riftavyr"),
        ("config/auth_profiles.yaml", "auth_profiles"),
    ):
        dest_path = root / destination
        if dest_path.exists():
            record(destination, "skipped", "already exists")
        elif not example_file.is_file() or example_data is None:
            record(destination, "manual", example_error)
        elif not isinstance(example_data, dict) or not isinstance(example_data.get(key), dict):
            record(destination, "manual", f"section '{key}' missing or invalid in config/example.yaml")
        else:
            record(destination, "skipped" if dry_run else "fixed", f"would create from config/example.yaml [{key}]")
            if not dry_run:
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                mode = 0o600 if destination in {"riftavyr.yaml", "config/auth_profiles.yaml"} else 0o644
                try:
                    fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
                except FileExistsError:
                    record(destination, "skipped", "already exists")
                    continue
                with os.fdopen(fd, "w", encoding="utf-8") as output:
                    output.write(_yaml.safe_dump(example_data[key], sort_keys=False))
                dest_path.chmod(mode)

    wordlist = root / "config/wordlists/riftavyr-directories.txt"
    if wordlist.is_file():
        record("wordlist", "skipped", "already present")
    elif dry_run:
        record("wordlist", "skipped", "would run: make wordlists")
    elif (root / "scripts/ops.py").is_file():
        proc = subprocess.run([sys.executable, "scripts/ops.py", "fetch-wordlists"], cwd=root, check=False)
        record("wordlist", "fixed" if proc.returncode == 0 else "manual",
               "wordlist build completed" if proc.returncode == 0 else "build failed; run make wordlists")
    else:
        record("wordlist", "manual", "build with: make wordlists")
    playwright_installed = importlib.util.find_spec("playwright") is not None
    chromium_roots = [Path("/opt/ms-playwright"), Path.home() / ".cache/ms-playwright"]
    chromium_ready = any(
        candidate.is_file()
        for directory in chromium_roots if directory.is_dir()
        for pattern in ("chromium-*/chrome-linux/chrome", "chromium-*/chrome-linux64/chrome")
        for candidate in directory.glob(pattern)
    )
    if chromium_ready:
        record("chromium", "skipped", "Playwright Chromium is installed")
    elif dry_run:
        record("chromium", "skipped", "would run: python -m playwright install chromium")
    elif playwright_installed and (shutil.which("python") or shutil.which("python3")):
        python_bin = shutil.which("python") or shutil.which("python3") or "python3"
        proc = subprocess.run([python_bin, "-m", "playwright", "install", "chromium"], cwd=root, check=False)
        record("chromium", "fixed" if proc.returncode == 0 else "manual",
               "Chromium installed" if proc.returncode == 0 else "install failed; run python -m playwright install chromium")
    else:
        record("chromium", "manual", "install the browser extra, then run: python -m playwright install chromium")
    compose = shutil.which("docker")
    running = False
    if compose:
        check = subprocess.run([compose, "compose", "ps", "--status", "running", "--services"],
                               cwd=root, capture_output=True, text=True, check=False)
        running = check.returncode == 0 and "security-analyzer" in check.stdout.splitlines()
    if running:
        record("containers", "skipped", "scanner stack is already running")
    else:
        record("containers", "skipped" if dry_run else "fixed", "would run: docker compose up -d")
        if not dry_run and compose:
            proc = subprocess.run([compose, "compose", "up", "-d"], cwd=root, check=False)
            if proc.returncode:
                results[-1]["status"] = "manual"
                results[-1]["detail"] = "docker compose up -d failed"
        elif not compose:
            results[-1]["status"] = "manual"
            results[-1]["detail"] = "Docker is not installed; install Docker before starting the stack"

    record("system-packages", "manual", "install manually if needed: sudo apt-get install dnsutils whois")
    record("python-scanners", "manual", "the wheel omits external scanners; use the Docker install for full coverage")
    return results


def _run_fix(args: argparse.Namespace) -> int:
    workspace = _workspace_for_scan(args.scan_id, args.settings, args.output_root)
    from security_analyzer.agents.remediation_stage import prepare_remediation
    result = prepare_remediation(workspace, args.source)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("status") in {"SUCCESS", "PARTIAL"} else 2


def _run_apply(args: argparse.Namespace) -> int:
    if not args.approve:
        raise ValueError("riftavyr apply requires --approve; no source files were changed")
    workspace = _workspace_for_scan(args.scan_id, args.settings, args.output_root)
    from security_analyzer.agents.remediation_stage import apply_approved_replacement
    result = apply_approved_replacement(
        workspace, args.source, args.finding,
        approval_actor=args.actor, approval_reason=args.reason,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    from security_analyzer.core.installer.environment import activate_current_process_path
    activate_current_process_path()
    _raw = list(sys.argv[1:] if argv is None else argv)
    if _raw and _raw[0] == "audit":  # `riftavyr audit project|scan|run ...` -> riftavyr_audit
        from riftavyr_audit.cli import main as audit_main
        return audit_main(_raw[1:])
    if _raw and _raw[0] == "init":
        from security_analyzer.core.init_wizard import main as init_main
        return init_main(_raw[1:], docker_setup=False)
    parser = build_parser()
    normalized_argv = _normalize_argv(argv)
    args = parser.parse_args(normalized_argv)
    if getattr(args, "settings", None) is not None:
        args.settings = resolve_settings_path(args.settings)

    if args.command in {"scan", "attack", "resume"}:
        _install_cancel_handlers()

    try:
        if args.command in {"scan", "attack", "resume"}:
            _apply_easy_config(args)

        if args.command == "agent":
            try:
                from security_analyzer.agent_engine.interface import main as agent_main
            except ImportError as exc:
                print(json.dumps({"error": f"Agent engine unavailable ({exc.name}); install with: pip install 'riftavyr-scanner[agent]'", "error_type": "MissingDependency"}, sort_keys=True), file=sys.stderr)
                return 2

            original_argv = sys.argv
            try:
                sys.argv = ["riftavyr-agent", "--target", args.target, "--non-interactive",
                            "--scan-mode", args.mode]
                if args.instruction:
                    sys.argv.extend(["--instruction", args.instruction])
                agent_main.main()
                return 0
            finally:
                sys.argv = original_argv

        if args.command == "install":
            return run_install_command(args)

        if args.command == "doctor":
            from security_analyzer.core import easy_config
            load_env_file()
            easy_config_config = easy_config.load()
            easy_config.apply_env(easy_config_config)
            easy_config.fallback_if_burp_unreachable()
            report = run_doctor(
                profile=args.profile,
                settings_path=args.settings,
                native_only=args.native or args.profile == "python-runtime",
            )
            if args.dry_run and not args.fix:
                raise ValueError("--dry-run requires --fix")
            if args.fix:
                report["fixes"] = _doctor_fixes(dry_run=args.dry_run)
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0 if report["ready"] else 1

        if args.command in {"scan", "attack"}:
            strict = _strict_enabled(args)
            holder: dict = {}
            ui_mode = "plain" if strict else resolve_ui_mode(args.ui)
            if ui_mode == "off":
                _print_startup_info()
            preflight_profile = None if args.preflight == "off" else args.preflight
            resume_id = _choose_resume_or_restart(args)
            if resume_id:
                code, state = run_scan_with_ui(
                    mode=ui_mode,
                    target=args.target,
                    start=lambda on_ready: resume_scan(
                        scan_id=resume_id,
                        settings_path=args.settings,
                        auth_profiles_path=args.auth_profiles,
                        output_root=args.output_root,
                        baseline_scan_id=args.baseline,
                        source_path=args.source,
                        apk_path=args.apk,
                        pcap_path=args.pcap,
                        hash_inventory_path=args.hash_inventory,
                        scan_mode=args.mode,
                        agents=args.agents,
                        source_scope_mode=args.scope_mode,
                        diff_base=args.diff_base,
                        on_ready=_with_watcher(on_ready, holder, args) if strict else on_ready,
                    ),
                )
            else:
                code, state = run_scan_with_ui(
                    mode=ui_mode,
                    target=args.target,
                    start=lambda on_ready: execute_scan(
                        target=args.target,
                        settings_path=args.settings,
                        auth_profiles_path=args.auth_profiles,
                        output_root=args.output_root,
                        baseline_scan_id=args.baseline,
                        source_path=args.source,
                        apk_path=args.apk,
                        pcap_path=args.pcap,
                        hash_inventory_path=args.hash_inventory,
                        scan_mode=args.mode,
                        agents=args.agents,
                        fix=args.fix,
                        source_scope_mode=args.scope_mode,
                        diff_base=args.diff_base,
                        preflight_profile=preflight_profile,
                        on_ready=_with_watcher(on_ready, holder, args) if strict else on_ready,
                    ),
                )
            if strict:
                code = _finish_strict(holder, state, code)
            elif ui_mode != "off":
                print_tui_summary(state, code, args.output_root)
            else:
                print(json.dumps(state, indent=2, sort_keys=True))
            if args.post_verify and not strict:
                scan_id = state.get("scan_id") if isinstance(state, dict) else None
                if not scan_id:
                    print("[FAILED] post-scan verification: scan_id missing from pipeline result", file=sys.stderr)
                    return 1
                verify_code = _run_verify(argparse.Namespace(scan_id=scan_id, settings=args.settings, output_root=args.output_root))
                if verify_code:
                    code = verify_code
            final_code = _apply_ci_exit_policy(
                code,
                state,
                fail_on=args.fail_on,
                include=args.fail_on_include,
                allow_partial=args.allow_partial,
                output_root=args.output_root,
            )
            return _explain_exit(final_code, state)

        if args.command == "resume":
            requested_stages = set(args.stage) if args.stage else None
            _pin_resume_settings(args, args.scan_id)
            strict = _strict_enabled(args)
            holder: dict = {}
            ui_mode = "plain" if strict else resolve_ui_mode(args.ui)
            if ui_mode == "off":
                _print_startup_info()
            code, state = run_scan_with_ui(
                mode=ui_mode,
                target=args.scan_id,
                start=lambda on_ready: resume_scan(
                    scan_id=args.scan_id,
                    settings_path=args.settings,
                    auth_profiles_path=args.auth_profiles,
                    only_stages=requested_stages,
                    output_root=args.output_root,
                    baseline_scan_id=args.baseline,
                    source_path=args.source,
                    apk_path=args.apk,
                    pcap_path=args.pcap,
                    hash_inventory_path=args.hash_inventory,
                    scan_mode=args.mode,
                    agents=args.agents,
                    source_scope_mode=args.scope_mode,
                    diff_base=args.diff_base,
                    on_ready=_with_watcher(on_ready, holder, args) if strict else on_ready,
                ),
            )
            if strict:
                code = _finish_strict(holder, state, code)
            elif ui_mode != "off":
                print_tui_summary(state, code, args.output_root)
            else:
                print(json.dumps(state, indent=2, sort_keys=True))
            final_code = _apply_ci_exit_policy(
                code,
                state,
                fail_on=args.fail_on,
                include=args.fail_on_include,
                allow_partial=args.allow_partial,
                output_root=args.output_root,
            )
            return _explain_exit(final_code, state)

        if args.command == "view":
            if importlib.util.find_spec("textual") is None:
                print(
                    "The scan dashboard requires the UI extra: "
                    "python -m pip install -e '.[ui]'",
                    file=sys.stderr,
                )
                return 2
            workspace = _workspace_for_scan(args.scan_id, args.settings, args.output_root)
            from security_analyzer.ui.agent_dashboard import AgentDashboardService
            from security_analyzer.ui.tui import run_agent_dashboard

            service = AgentDashboardService(workspace=workspace)
            run_agent_dashboard(service, title=f"RIFTAVYR Scan Dashboard · {args.scan_id}")
            return 0

        if args.command == "status":
            return _run_status(args)

        if args.command == "report":
            return _run_report(args)

        if args.command == "diff":
            return _run_diff(args)

        if args.command == "fix":
            return _run_fix(args)

        if args.command == "apply":
            return _run_apply(args)

        if args.command == "cleanup":
            from security_analyzer.core.retention import cleanup_expired

            summary = cleanup_expired(
                Path(args.output_root),
                Path(args.secrets_root),
                args.older_than_days,
                execute=args.execute,
            )
            # CLI output can land in shared logs. Keep filesystem paths internal.
            print(json.dumps({
                "executed": summary["executed"],
                "max_age_days": summary["max_age_days"],
                "candidate_count": len(summary["candidate_scans"]),
                "affected_count": len(summary["affected_paths"]),
            }, indent=2, sort_keys=True))
            return 0

        if args.command == "stages":
            return _run_stages(args.scan_id, args.settings, args.output_root)
        if args.command == "verify": return _run_verify(args)  # noqa: E701
        if args.command == "verify-project": return _run_verify_project(args)  # noqa: E701
        if args.command == "history": return _run_history(args)  # noqa: E701
        if args.command == "compare": return _run_compare(args)  # noqa: E701
        if args.command == "export": return _run_export(args)  # noqa: E701
        if args.command == "import": return _run_import(args)  # noqa: E701

        parser.error(f"Unsupported command: {args.command}")
        return 2

    except SecurityAnalyzerError as exc:
        print(
            json.dumps(
                {
                    "error": scrub_text(str(exc)),
                    "error_type": type(exc).__name__,
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2

    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(
            json.dumps(
                {
                    "error": scrub_text(str(exc)),
                    "error_type": type(exc).__name__,
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
