"""Command-line entry point for the RIFTAVYR audit.

  riftavyr-audit project [--root .] [--run-tests] [--json out.json] [--non-interactive]
        Step-by-step static audit of the whole repository (stops at the first step that is not 100%).
  riftavyr-audit scan <scan-id> [--output-root output]
        Post-run audit of a finished scan: every stage, artifact hash and execution event.
  riftavyr-audit run -u <url> [riftavyr options...]
        Same as `riftavyr -u <url>` with the live watcher forced on.

Backward compatible: `riftavyr-audit --root . --run-tests` still behaves like `project`.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .project_audit import ProjectAudit, run_gated


def _project(args) -> int:
    interactive = not args.non_interactive and sys.stdin.isatty() and sys.stdout.isatty()
    audit = ProjectAudit(args.root, run_tests=args.run_tests, test_timeout=args.test_timeout)
    print("RIFTAVYR DEEP PROJECT AUDIT - every step must be 100% before the next one runs")
    code, report = run_gated(audit, interactive=interactive)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({"exit_code": code, "steps": report}, indent=2), encoding="utf-8")
    return code


def _scan(args) -> int:
    from security_analyzer.cli import _workspace_for_scan
    from security_analyzer.core.exceptions import SecurityAnalyzerError

    from .runtime_verifier import RuntimeVerifier
    settings = getattr(args, "settings", None) or (
        Path(__file__).resolve().parents[1] / "config" / "settings.yaml"
    )
    try:
        ws = _workspace_for_scan(args.scan_id, Path(settings), args.output_root)
    except (OSError, ValueError, SecurityAnalyzerError) as exc:
        print(f"RIFTAVYR SCAN AUDIT {args.scan_id}: FAILED ({type(exc).__name__}: {exc})")
        return 1
    result = RuntimeVerifier(ws).verify()
    print(f"RIFTAVYR SCAN AUDIT {args.scan_id}: {result['status']}")
    for row in result["stages"]:
        mark = "PASS 100%" if row["verification"] == "PASSED" else row["verification"]
        print(f"  [{mark}] {row['stage_id']} (state={row['status']})" + ("" if row["verification"] == "PASSED" else f"\n      WHY: {row['detail']}"))
    for check in result["checks"]:
        if check["status"] != "PASSED":
            print(f"  [{check['status']}] {check['id']}: {check['detail']}")
    return 0 if result["status"] == "PASSED" else 1


def _run(rest: list[str]) -> int:
    from security_analyzer.cli import main as riftavyr_main
    if rest and rest[0] == "--":
        rest = rest[1:]
    return riftavyr_main([*rest, "--strict", "--audit-level", "strict"])


def main(argv=None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "run":
        return _run(raw[1:])
    parser = argparse.ArgumentParser(prog="riftavyr-audit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command")
    p = sub.add_parser("project", help="Step-by-step static audit of the repository")
    scan = sub.add_parser("scan", help="Audit a finished scan workspace")
    scan.add_argument("scan_id")
    scan.add_argument("--output-root", default=None)
    scan.add_argument("--settings", type=Path, default=None,
                      help="Settings file (default: <project-root>/config/settings.yaml)")
    sub.add_parser("run", help="Run `riftavyr -u URL ...` with the strict live watcher (all following args go to riftavyr)")

    def _add_project_flags(target, *, suppress: bool = False) -> None:
        target.add_argument("--root", type=Path,
                            **({"default": argparse.SUPPRESS} if suppress else {"default": Path.cwd()}))
        target.add_argument("--run-tests", action="store_true",
                            **({"default": argparse.SUPPRESS} if suppress else {}),
                            help="Actually execute pytest.")
        target.add_argument("--test-timeout", type=int,
                            **({"default": argparse.SUPPRESS} if suppress else {"default": 1800}))
        target.add_argument("--json", type=Path,
                            **({"default": argparse.SUPPRESS} if suppress else {"default": None}))
        target.add_argument("--non-interactive", action="store_true",
                            **({"default": argparse.SUPPRESS} if suppress else {}),
                            help="Stop at the first failing step without prompting.")

    # Legacy flags work with or without the subcommand. The subparser must not
    # overwrite values already parsed at the top level (argparse applies the
    # subparser defaults last), hence SUPPRESS defaults there.
    _add_project_flags(p, suppress=True)
    _add_project_flags(parser)
    args = parser.parse_args(raw)
    if not 1 <= args.test_timeout <= 86400:
        parser.error("--test-timeout must be 1..86400")
    if args.command == "scan":
        return _scan(args)
    return _project(args)


if __name__ == "__main__":
    raise SystemExit(main())
