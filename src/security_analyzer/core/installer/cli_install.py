"""Argparse integration helpers for the existing RIFTAVYR CLI.

Wire these helpers into security_analyzer/cli.py; keeping the installer parser here
avoids duplicating installation logic in the main CLI module.
"""
from __future__ import annotations

import argparse

from .platform import detect_platform
from .registry import PROFILES


def default_profile() -> str:
    return "full-scanner" if detect_platform().package_manager == "apt" else "python-runtime"


def add_native_arguments(parser: argparse.ArgumentParser, *, default: str | None = None) -> None:
    parser.add_argument("--profile", choices=PROFILES, default=default)
    parser.add_argument("--yes", action="store_true",
                        help="Skip the install-plan confirmation (sudo may still prompt)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print the plan without changing the system")
    parser.add_argument("--packages-only", action="store_true",
                        help="Install Python packages only; do not claim native readiness")


def add_install_parser(subparsers) -> argparse.ArgumentParser:
    parser = subparsers.add_parser(
        "install", help="Install RIFTAVYR dependencies in a native Python environment",
    )
    add_native_arguments(parser)
    parser.add_argument("--native", action="store_true",
                        help="Install in a native Python environment; never invoke Docker")
    return parser


def run_install_command(args: argparse.Namespace) -> int:
    if not args.native:
        print("Only --native installation is implemented in this installer.")
        return 2
    from .orchestrator import NativeInstaller

    code, _plan = NativeInstaller().install(
        profile=args.profile or default_profile(),
        assume_yes=args.yes,
        dry_run=args.dry_run,
        packages_only=args.packages_only,
    )
    return code
