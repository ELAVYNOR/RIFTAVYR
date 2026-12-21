"""Pinned Go tool installation into a RIFTAVYR-owned GOBIN."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .models import DependencySpec, InstallResult, InstallStatus


class GoInstallError(RuntimeError):
    pass


class GoToolInstaller:
    def __init__(self, *, gobin: Path | None = None) -> None:
        self.gobin = gobin or (Path.home() / ".local" / "share" / "riftavyr" / "bin")

    def install(self, spec: DependencySpec, *, timeout_sec: int | None = None) -> InstallResult:
        if spec.kind != "go" or not spec.go_module or not spec.executable:
            raise ValueError(f"{spec.name} is not a complete Go dependency specification.")
        go = shutil.which("go")
        if not go:
            return InstallResult(spec.name, InstallStatus.FAILED, "Go runtime is missing.")
        self.gobin.mkdir(parents=True, exist_ok=True)
        binary = self.gobin / spec.executable
        existing = shutil.which(spec.executable)
        if existing and self._verify(existing, spec, require_version=False):
            return InstallResult(spec.name, InstallStatus.SKIPPED, "Already installed and identity-verified.", existing)
        env = os.environ.copy()
        env["GOBIN"] = str(self.gobin)
        env["PATH"] = f"{self.gobin}{os.pathsep}{env.get('PATH', '')}"
        try:
            proc = subprocess.run(
                [go, "install", spec.go_module], env=env, capture_output=True,
                text=True, check=False, timeout=timeout_sec or spec.install_timeout_sec,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return InstallResult(spec.name, InstallStatus.FAILED, f"Go installation failed: {type(exc).__name__}: {exc}")
        if proc.returncode:
            return InstallResult(
                spec.name, InstallStatus.FAILED,
                f"go install exited {proc.returncode}: {(proc.stderr or proc.stdout)[-4000:]}",
            )
        if not binary.is_file() or not os.access(binary, os.X_OK):
            return InstallResult(spec.name, InstallStatus.FAILED, "Go install completed but executable is missing.")
        if not self._verify(str(binary), spec, require_version=True):
            return InstallResult(spec.name, InstallStatus.FAILED, "Installed binary failed identity/version verification.", str(binary))
        return InstallResult(spec.name, InstallStatus.SUCCESS, "Installed and verified.", str(binary), spec.version)

    @staticmethod
    def _verify(
        binary: str,
        spec: DependencySpec,
        *,
        require_version: bool = False,
    ) -> bool:
        """Verify tool identity; enforce the registry pin only for newly installed binaries.

        Existing compatible binaries may be newer than RIFTAVYR's bootstrap pin and
        must not be silently replaced or downgraded.
        """
        try:
            proc = subprocess.run(
                [binary, *spec.version_args], capture_output=True, text=True,
                check=False, timeout=10, shell=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        output = f"{proc.stdout or ''}\n{proc.stderr or ''}".casefold()
        if proc.returncode != 0 and spec.version_args not in (("-h",), ("--help",)):
            return False
        if spec.verify_identity and not any(marker.casefold() in output for marker in spec.verify_identity):
            return False
        if require_version and spec.version and spec.version_args not in (("-h",), ("--help",)):
            expected = spec.version.casefold().lstrip("v")
            if expected not in output:
                return False
        return bool(output.strip())
