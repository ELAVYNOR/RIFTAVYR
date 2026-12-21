"""Shell-free, allowlisted local scanner process runner with disk-spooled output."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from security_analyzer.core.easy_config import scrub_secret_env

_ALLOWED = {"semgrep", "opengrep", "gitleaks", "checkov", "trivy",
            "trufflehog", "bandit", "govulncheck"}

class ScannerUnavailable(RuntimeError):
    pass

class ScannerExecutionError(RuntimeError):
    pass

class SafeCommandRunner:
    def __init__(self, *, timeout_sec: int = 900, max_output_bytes: int | None = None):
        if type(timeout_sec) is not int or not 1 <= timeout_sec <= 86400:
            raise ValueError("timeout_sec must be between 1 and 86400")
        # max_output_bytes is accepted for compatibility but deliberately not
        # enforced: scanner output is spooled to disk instead of being truncated.
        self.timeout_sec = timeout_sec
        self.max_output_bytes = max_output_bytes

    def run(self, executable: str, args: list[str], *, cwd: Path, timeout_sec: int | None = None):
        if executable not in _ALLOWED:
            raise ValueError("Scanner executable is not allowlisted")
        if not cwd.is_dir() or cwd.is_symlink():
            raise ValueError("Source root must be a real directory")
        if any(not isinstance(a, str) or "\x00" in a for a in args):
            raise ValueError("Invalid scanner argument")
        binary = shutil.which(executable)
        if binary is None:
            raise ScannerUnavailable(f"{executable} is not installed")
        timeout = self.timeout_sec if timeout_sec is None else timeout_sec
        if type(timeout) is not int or not 1 <= timeout <= self.timeout_sec:
            raise ValueError("Scanner timeout exceeds the configured SAST timeout ceiling")
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": tempfile.gettempdir(),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "NO_PROXY": "*",
            "no_proxy": "*",
        }
        process = None
        deadline = time.monotonic() + timeout
        with tempfile.TemporaryFile(mode="w+b") as stdout_file, tempfile.TemporaryFile(mode="w+b") as stderr_file:
            try:
                process = subprocess.Popen(
                    [binary, *args], cwd=str(cwd), env=scrub_secret_env(env), shell=False,
                    stdout=stdout_file, stderr=stderr_file, start_new_session=True,
                )
                try:
                    process.wait(timeout=max(0.1, deadline - time.monotonic()))
                except subprocess.TimeoutExpired as exc:
                    raise ScannerExecutionError("Scanner exceeded its execution timeout") from exc
                stdout_file.seek(0)
                stderr_file.seek(0)
                return (
                    process.returncode,
                    stdout_file.read().decode("utf-8", errors="replace"),
                    stderr_file.read().decode("utf-8", errors="replace"),
                )
            except ScannerExecutionError:
                raise
            except OSError as exc:
                raise ScannerExecutionError("Scanner process could not be started") from exc
            finally:
                if process is not None and process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
