"""APT package installation with explicit privilege and idempotency checks."""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass


class PackageManagerError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    changed: bool = True


class AptPackageManager:
    def __init__(self, *, sudo: str = "sudo", timeout_sec: int = 1800) -> None:
        self.sudo = sudo
        self.timeout_sec = timeout_sec

    @staticmethod
    def _run(argv: list[str], *, timeout_sec: int, env: dict[str, str] | None = None) -> CommandResult:
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, check=False,
                timeout=timeout_sec, shell=False, env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise PackageManagerError(f"Command timed out: {argv[0]}") from exc
        except OSError as exc:
            raise PackageManagerError(f"Could not execute {argv[0]}: {exc}") from exc
        return CommandResult(proc.returncode, proc.stdout[-12000:], proc.stderr[-12000:])

    @staticmethod
    def package_installed(package: str) -> bool:
        dpkg = shutil.which("dpkg-query")
        if not dpkg:
            return False
        result = AptPackageManager._run(
            [dpkg, "-W", "-f=${Status}", package],
            timeout_sec=15,
        )
        return result.returncode == 0 and "install ok installed" in result.stdout

    @staticmethod
    def package_available(package: str) -> bool:
        apt_cache = shutil.which("apt-cache")
        if not apt_cache:
            return False
        result = AptPackageManager._run([apt_cache, "policy", package], timeout_sec=20)
        return result.returncode == 0 and "Candidate: (none)" not in result.stdout and "Candidate:" in result.stdout

    def install(self, packages: list[str], *, assume_yes: bool) -> CommandResult:
        del assume_yes  # APT is always non-interactive after explicit installer confirmation.
        requested = list(dict.fromkeys(packages))
        missing = [item for item in requested if not self.package_installed(item)]
        if not missing:
            return CommandResult(0, "", "", changed=False)
        apt = shutil.which("apt-get")
        if not apt:
            raise PackageManagerError("apt-get is not available.")
        sudo_path = shutil.which(self.sudo)
        if os.geteuid() != 0 and not sudo_path:
            raise PackageManagerError("APT installation requires root or sudo; no privilege escalation was attempted.")
        prefix = [] if os.geteuid() == 0 else [str(sudo_path)]
        if os.geteuid() != 0:
            sudo_check = self._run([str(sudo_path), "-v"], timeout_sec=120)
            if sudo_check.returncode:
                raise PackageManagerError(f"sudo authorization failed: {sudo_check.stderr or sudo_check.stdout}")
        update = self._run([*prefix, apt, "update"], timeout_sec=self.timeout_sec)
        if update.returncode:
            raise PackageManagerError(f"apt-get update failed: {update.stderr or update.stdout}")
        noninteractive_env = os.environ.copy()
        noninteractive_env["DEBIAN_FRONTEND"] = "noninteractive"
        if prefix:
            env_binary = shutil.which("env") or "/usr/bin/env"
            install_argv = [*prefix, env_binary, "DEBIAN_FRONTEND=noninteractive",
                            apt, "install", "-y", "--no-install-recommends", *missing]
        else:
            install_argv = [apt, "install", "-y", "--no-install-recommends", *missing]
        result = self._run(
            install_argv,
            timeout_sec=self.timeout_sec,
            env=noninteractive_env,
        )
        if result.returncode:
            raise PackageManagerError(f"APT package installation failed: {result.stderr or result.stdout}")
        return CommandResult(result.returncode, result.stdout, result.stderr, changed=True)
