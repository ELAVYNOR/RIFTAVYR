"""Local-host script sandbox: the Docker-free twin of ``DockerRuntimeBackend``.

Same ``RuntimeBackend`` contract, so ``SandboxRuntime`` does not care which one
it drives. A script runs as a child Python process with:

* a scrubbed environment (no LLM keys, no Burp token),
* a private scratch directory as cwd (also exported as ``RIFTAVYR_SANDBOX_OUTPUT``),
* CPU-time, address-space, file-size, open-file and core-dump rlimits,
* its own process group so a timeout kills the whole tree,
* no network (``network_mode="none"``) via an unshared network namespace when
  the kernel allows it, otherwise a best-effort in-process socket guard,
* proxy variables only for ``scoped_proxy`` mode.

This is weaker than a container: ``health()`` reports ``isolation`` honestly.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from security_analyzer.core.easy_config import scrub_secret_env
from security_analyzer.runtime.backend import (
    RuntimeExecutionError,
    RuntimeTimeout,
    RuntimeUnavailable,
)

_SAFE_ID = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")
_MAX_OUTPUT_FILE_BYTES = 16 * 1024 * 1024

# Runs the user script with outbound sockets disabled (used only when a network
# namespace cannot be created). Best effort: native code can bypass it.
_NO_NET_BOOTSTRAP = """\
import runpy, socket, sys
def _deny(*a, **k):
    raise PermissionError("network access is disabled in this sandbox")
socket.socket.connect = _deny
socket.socket.connect_ex = _deny
socket.create_connection = _deny
socket.getaddrinfo = _deny
runpy.run_path(sys.argv[1], run_name="__main__")
"""


def _unshare_net_works() -> bool:
    unshare = shutil.which("unshare")
    if unshare is None or not sys.platform.startswith("linux"):
        return False
    try:
        result = subprocess.run([unshare, "-rn", "true"], capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


class LocalRuntimeBackend:
    """Runs sandbox scripts as host subprocesses."""

    def __init__(self, *, proxy_url: str | None = None, python: str | None = None) -> None:
        self.proxy_url = (
            proxy_url or os.environ.get("RIFTAVYR_SANDBOX_LOCAL_PROXY")
            or os.environ.get("SECURITY_ANALYZER_PROXY") or "http://127.0.0.1:3128"
        )
        self.python = python or sys.executable
        self._procs: dict[str, subprocess.Popen] = {}
        self._dirs: dict[str, Path] = {}
        self._logs: dict[str, Path] = {}
        self._started: dict[str, tuple[Any, dict[str, Any]]] = {}
        self._lock = threading.RLock()
        self._netns: bool | None = None

    # -- helpers ---------------------------------------------------------
    def _has_netns(self) -> bool:
        if self._netns is None:
            self._netns = _unshare_net_works()
        return self._netns

    def _env(self, work: Path, network_mode: str) -> dict[str, str]:
        env = scrub_secret_env({**os.environ})
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env.pop(name, None)
        env.update({
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", "PYTHONNOUSERSITE": "1",
            "HOME": str(work), "TMPDIR": str(work), "RIFTAVYR_SANDBOX_OUTPUT": str(work),
        })
        if network_mode == "scoped_proxy":
            for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                env[name] = self.proxy_url
            env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
        return env

    @staticmethod
    def _limits(timeout_sec: int, memory_mb: int):
        import resource

        def apply() -> None:
            os.setsid()
            def cap(which: int, soft: int) -> None:
                try:
                    _, hard = resource.getrlimit(which)
                    resource.setrlimit(which, (soft if hard == resource.RLIM_INFINITY else min(soft, hard), hard))
                except (ValueError, OSError):
                    pass
            cap(resource.RLIMIT_CORE, 0)
            cap(resource.RLIMIT_NOFILE, 256)
            cap(resource.RLIMIT_FSIZE, _MAX_OUTPUT_FILE_BYTES)
            cap(resource.RLIMIT_CPU, timeout_sec + 5)
            if sys.platform.startswith("linux"):  # RLIMIT_AS is unreliable on macOS
                cap(resource.RLIMIT_AS, memory_mb * 1024 * 1024 * 4)
        return apply

    # -- RuntimeBackend contract ----------------------------------------
    def health(self) -> dict[str, Any]:
        ok = sys.platform != "win32" and Path(self.python).exists()
        return {
            "ready": ok, "backend": "local", "docker_cli": False, "daemon": False, "image": True,
            "isolation": "network-namespace" if self._has_netns() else "process-only",
            "image_name": "local-host",
        }

    def create(self, *, session_id: str, script_path: str, network_mode: str,
               timeout_sec: int, memory_mb: int, cpu_count: float, pids_limit: int) -> str:
        del cpu_count, pids_limit  # not enforceable per-process without cgroups
        if sys.platform == "win32":
            raise RuntimeUnavailable("The local sandbox needs Linux, macOS or WSL")
        if not _SAFE_ID.fullmatch(session_id):
            raise ValueError("Invalid runtime session identifier")
        if network_mode not in {"none", "scoped_proxy"}:
            raise ValueError("Unsupported sandbox network mode")
        script = Path(script_path)
        if script.is_symlink() or not script.is_file():
            raise RuntimeExecutionError("Sandbox script is not a regular file")
        work = Path(tempfile.mkdtemp(prefix=f"riftavyr-sbx-{session_id[:12]}-"))
        work.chmod(0o700)
        log = work / ".sandbox.log"
        argv = [self.python, "-I"]
        if network_mode == "none":
            if self._has_netns():
                argv = [shutil.which("unshare") or "unshare", "-rn", self.python, "-I"]
                argv.append(str(script))
            else:
                boot = work / ".bootstrap.py"
                boot.write_text(_NO_NET_BOOTSTRAP, encoding="utf-8")
                argv += [str(boot), str(script)]
        else:
            argv.append(str(script))
        container_id = f"local-{session_id}"
        with self._lock:
            self._dirs[container_id] = work
            self._logs[container_id] = log
            self._started[container_id] = (argv, {
                "cwd": str(work), "env": self._env(work, network_mode),
                "preexec_fn": self._limits(timeout_sec, memory_mb),
            })
        return container_id

    def start(self, container_id: str) -> None:
        with self._lock:
            argv, kwargs = self._started.pop(container_id)
            log = self._logs[container_id]
        try:
            with log.open("wb") as sink:
                proc = subprocess.Popen(argv, stdout=sink, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL, close_fds=True, **kwargs)
        except OSError as exc:
            raise RuntimeExecutionError("Local sandbox process could not be started") from exc
        with self._lock:
            self._procs[container_id] = proc

    def wait(self, container_id: str, timeout_sec: int) -> int:
        with self._lock:
            proc = self._procs.get(container_id)
        if proc is None:
            raise RuntimeExecutionError("Local sandbox process was never started")
        try:
            return proc.wait(timeout=timeout_sec + 5)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeTimeout("Local sandbox operation timed out") from exc

    def logs(self, container_id: str, max_bytes: int) -> str:
        with self._lock:
            log = self._logs.get(container_id)
        if log is None or not log.is_file():
            return ""
        raw = log.read_bytes()
        lines = raw.splitlines(keepends=True)[-500:]
        return b"".join(lines)[-max_bytes:].decode("utf-8", errors="replace")

    def kill(self, container_id: str) -> None:
        with self._lock:
            proc = self._procs.get(container_id)
        if proc is None or proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except OSError:
                pass

    def inspect(self, container_id: str) -> dict[str, Any] | None:
        with self._lock:
            proc = self._procs.get(container_id)
            known = container_id in self._dirs
        if proc is None:  # unknown, or never started, or lost on a host restart
            return {"status": "created", "running": False, "exit_code": None,
                    "oom_killed": False, "error": False} if known else None
        code = proc.poll()
        return {"status": "running" if code is None else "exited", "running": code is None,
                "exit_code": code, "oom_killed": code == -signal.SIGKILL, "error": False}

    def remove(self, container_id: str) -> None:
        self.kill(container_id)
        with self._lock:
            proc = self._procs.pop(container_id, None)
            work = self._dirs.pop(container_id, None)
            self._logs.pop(container_id, None)
            self._started.pop(container_id, None)
        if proc is not None:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)

    def cleanup_session(self, session_id: str) -> None:
        self.remove(f"local-{session_id}")