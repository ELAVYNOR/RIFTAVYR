"""Install and launch-verify the Playwright Chromium runtime."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path

from .models import InstallResult, InstallStatus


class BrowserInstallError(RuntimeError):
    pass


class BrowserProvisioner:
    def __init__(self, *, timeout_sec: int = 1800) -> None:
        self.timeout_sec = timeout_sec

    @staticmethod
    def _run(argv: list[str], *, timeout_sec: int, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                argv, capture_output=True, text=True, check=False,
                timeout=timeout_sec, shell=False, env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BrowserInstallError(f"{argv[0]} failed: {type(exc).__name__}: {exc}") from exc

    @staticmethod
    def _playwright_command(interpreter: Path, *args: str) -> list[str]:
        return [str(interpreter), "-m", "playwright", *args]

    def _launch_probe(self, interpreter: Path) -> tuple[bool, str]:
        probe = (
            "from playwright.sync_api import sync_playwright; "
            "p=sync_playwright().start(); "
            "b=p.chromium.launch(headless=True); "
            "page=b.new_page(); page.set_content('<title>riftavyr-check</title>'); "
            "assert page.title() == 'riftavyr-check'; "
            "b.close(); p.stop()"
        )
        try:
            result = self._run(
                [str(interpreter), "-I", "-c", probe],
                timeout_sec=90,
                env=os.environ.copy(),
            )
        except BrowserInstallError as exc:
            return False, str(exc)
        return result.returncode == 0, (result.stderr or result.stdout)[-3000:]

    def install(self, interpreter: Path, *, assume_yes: bool = False,
                apt_dependencies: bool = True) -> InstallResult:
        del assume_yes  # OS dependency installation uses the normal sudo authorization flow.
        if not interpreter.is_file():
            return InstallResult(
                "chromium", InstallStatus.FAILED,
                f"Python interpreter does not exist: {interpreter}",
            )

        already_works, probe_detail = self._launch_probe(interpreter)
        if already_works:
            return InstallResult(
                "chromium", InstallStatus.SKIPPED,
                "Existing Playwright Chromium installation passed a headless launch check.",
                details={"interpreter": str(interpreter)},
            )

        if platform.system() == "Linux" and apt_dependencies:
            # Playwright's install-deps uses the supported Debian/Ubuntu dependency
            # manifest. Run it with privileges only for OS packages, never for browser
            # downloads or the complete RIFTAVYR installer.
            if os.geteuid() == 0:
                deps_command = self._playwright_command(interpreter, "install-deps", "chromium")
            else:
                sudo = shutil.which("sudo")
                if not sudo:
                    return InstallResult(
                        "chromium-system-dependencies", InstallStatus.FAILED,
                        "Chromium OS libraries are missing and sudo is unavailable. "
                        "Install the Playwright Chromium system dependencies as an administrator.",
                    )
                deps_command = [sudo, str(interpreter), "-m", "playwright", "install-deps", "chromium"]

            deps = self._run(deps_command, timeout_sec=self.timeout_sec)
            if deps.returncode:
                detail = (deps.stderr or deps.stdout)[-5000:]
                return InstallResult(
                    "chromium-system-dependencies", InstallStatus.FAILED,
                    f"Playwright could not install Chromium OS dependencies: {detail}",
                )

        browser = self._run(
            self._playwright_command(interpreter, "install", "chromium"),
            timeout_sec=self.timeout_sec,
            env=os.environ.copy(),
        )
        if browser.returncode:
            detail = (browser.stderr or browser.stdout)[-5000:]
            return InstallResult(
                "chromium", InstallStatus.FAILED,
                f"Playwright Chromium download failed: {detail}",
            )

        # Verify an actual headless launch, not merely the presence of a cache folder.
        launch_ok, detail = self._launch_probe(interpreter)
        if not launch_ok:
            hint = (" Install compatible Chromium system libraries with your distribution's package manager."
                    if platform.system() == "Linux" and not apt_dependencies else "")
            return InstallResult(
                "chromium", InstallStatus.FAILED,
                f"Chromium was downloaded but failed its headless launch check: {detail or probe_detail}{hint}",
            )
        return InstallResult(
            "chromium", InstallStatus.SUCCESS,
            "Playwright Chromium installed and headless launch verified.",
            details={"interpreter": str(interpreter)},
        )
