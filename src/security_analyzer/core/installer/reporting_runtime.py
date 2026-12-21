"""Provision and test the native libraries used by the PDF reporting extra."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from collections.abc import MutableMapping
from pathlib import Path

from .models import InstallResult, InstallStatus


def msys2_root(environment: MutableMapping[str, str] | None = None) -> Path:
    environment = os.environ if environment is None else environment
    override = environment.get("RIFTAVYR_MSYS2_ROOT")
    path = Path(override) if override else Path(environment.get("SystemDrive", "C:") + "\\") / "msys64"
    if not path.is_absolute():
        raise ValueError("RIFTAVYR_MSYS2_ROOT must be an absolute path")
    return path


def prepare_pdf_import(
    *,
    environment: MutableMapping[str, str] | None = None,
    os_name: str | None = None,
    architecture: str | None = None,
) -> None:
    """Use an existing UCRT64 DLL directory without altering the global PATH."""
    environment = os.environ if environment is None else environment
    os_name = os.name if os_name is None else os_name
    architecture = platform.machine() if architecture is None else architecture
    if (
        os_name == "nt"
        and architecture.lower() in {"amd64", "x86_64", "x64"}
        and not environment.get("WEASYPRINT_DLL_DIRECTORIES")
    ):
        directory = msys2_root(environment) / "ucrt64" / "bin"
        if directory.is_dir():
            environment["WEASYPRINT_DLL_DIRECTORIES"] = str(directory)


def render_probe() -> None:
    prepare_pdf_import()
    from weasyprint import HTML

    pdf = HTML(string="<p>RIFTAVYR local PDF check</p>").write_pdf()
    if not isinstance(pdf, bytes) or not pdf.startswith(b"%PDF-"):
        raise RuntimeError("WeasyPrint did not produce a valid PDF")


class ReportingProvisioner:
    @staticmethod
    def _run(argv: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        return subprocess.run(argv, capture_output=True, text=True, check=False,
                              timeout=timeout, shell=False)

    def _probe(self, interpreter: Path) -> tuple[bool, str]:
        command = [
            str(interpreter), "-I", "-c",
            "from security_analyzer.core.installer.reporting_runtime import render_probe; render_probe()",
        ]
        try:
            result = self._run(command, 120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, str(exc)
        return result.returncode == 0, (result.stderr or result.stdout)[-3000:]

    def install(self, interpreter: Path, *, system: str, architecture: str) -> InstallResult:
        ok, detail = self._probe(interpreter)
        if ok:
            return InstallResult("pdf-renderer", InstallStatus.SKIPPED,
                                 "Existing PDF renderer passed an actual rendering check.")
        command: list[str] | None = None
        if system == "darwin":
            brew = shutil.which("brew")
            if not brew:
                candidate = Path("/opt/homebrew/bin/brew" if architecture == "arm64" else "/usr/local/bin/brew")
                if candidate.is_file():
                    brew = str(candidate)
            if brew:
                command = [brew, "install", "pango"]
            else:
                detail = "Install Homebrew for this CPU architecture first. " + detail
        elif system == "windows" and architecture == "amd64":
            try:
                bash = msys2_root() / "usr" / "bin" / "bash.exe"
            except ValueError as exc:
                return InstallResult("pdf-renderer", InstallStatus.FAILED, str(exc))
            if bash.is_file():
                # Use only the existing package database. Never partially update
                # MSYS2 or force a system upgrade from the RIFTAVYR installer.
                command = [
                    str(bash), "--noprofile", "--norc", "-c",
                    "/usr/bin/pacman -S --needed --noconfirm mingw-w64-ucrt-x86_64-pango",
                ]
            else:
                detail = "\n".join((
                    "Install and update MSYS2 UCRT64 first (or set RIFTAVYR_MSYS2_ROOT).",
                    detail,
                ))
        if command is None:
            return InstallResult("pdf-renderer", InstallStatus.FAILED,
                                 "Native PDF libraries are unavailable: " + detail)
        try:
            result = self._run(command, 1800)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return InstallResult("pdf-renderer", InstallStatus.FAILED, str(exc))
        if result.returncode:
            return InstallResult("pdf-renderer", InstallStatus.FAILED,
                                 "Host package installation failed: " + (result.stderr or result.stdout)[-3000:])
        ok, detail = self._probe(interpreter)
        if not ok:
            return InstallResult("pdf-renderer", InstallStatus.FAILED,
                                 "Host package installed but PDF rendering failed: " + detail)
        return InstallResult("pdf-renderer", InstallStatus.SUCCESS,
                             "Host PDF libraries installed and rendering verified.")
