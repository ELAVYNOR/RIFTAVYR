
"""Hardened Docker CLI backend. Never mounts the Docker socket or project tree."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from typing import Any

from security_analyzer.core.easy_config import scrub_secret_env
from security_analyzer.runtime.backend import (
    RuntimeExecutionError,
    RuntimeTimeout,
    RuntimeUnavailable,
)

_SAFE_ID = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")


class DockerRuntimeBackend:
    def __init__(
        self, *, image: str = "riftavyr-sandbox:py312",
        docker_binary: str = "docker",
        proxy_container: str = "security-analyzer-egress-proxy",
        proxy_url: str = "http://security-analyzer-egress-proxy:3128",
    ) -> None:
        configured_image = os.environ.get("RIFTAVYR_SANDBOX_IMAGE", image)
        configured_proxy = os.environ.get(
            "RIFTAVYR_EGRESS_PROXY_CONTAINER", proxy_container
        )
        if not configured_image or any(ch.isspace() for ch in configured_image):
            raise ValueError("Invalid sandbox image")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", configured_proxy):
            raise ValueError("Invalid egress proxy container name")
        self.image = configured_image
        self.docker_binary = docker_binary
        self.proxy_container = configured_proxy
        self.proxy_url = proxy_url.replace(
            "security-analyzer-egress-proxy", self.proxy_container
        )

    def _run(self, args: list[str], *, timeout: int = 20, input_text: str | None = None,
             check: bool = True) -> subprocess.CompletedProcess:
        if shutil.which(self.docker_binary) is None:
            raise RuntimeUnavailable("Docker CLI is not installed or not on PATH")
        try:
            result = subprocess.run(
                [self.docker_binary, *args], input=input_text, text=True,
                capture_output=True, timeout=timeout, check=False,
                env=scrub_secret_env({**os.environ, "DOCKER_CLI_HINTS": "false"}),
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeTimeout("Docker operation timed out") from exc
        except OSError as exc:
            raise RuntimeUnavailable("Docker CLI could not be started") from exc
        if check and result.returncode != 0:
            # Docker output can contain mount paths, labels and environment details.
            raise RuntimeExecutionError(
                f"Docker operation failed (exit={result.returncode})"
            )
        return result

    def health(self) -> dict[str, Any]:
        if shutil.which(self.docker_binary) is None:
            return {"ready": False, "docker_cli": False, "daemon": False, "image": False}
        daemon = self._run(["info", "--format", "{{.ServerVersion}}"], timeout=8, check=False)
        image = self._run(["image", "inspect", self.image, "--format", "{{.Id}}"],
                          timeout=8, check=False) if daemon.returncode == 0 else None
        return {
            "ready": daemon.returncode == 0 and image is not None and image.returncode == 0,
            "docker_cli": True,
            "daemon": daemon.returncode == 0,
            "image": bool(image is not None and image.returncode == 0),
            "image_name": self.image,
        }

    def create(self, *, session_id: str, script_path: str, network_mode: str,
               timeout_sec: int, memory_mb: int, cpu_count: float,
               pids_limit: int) -> str:
        if not _SAFE_ID.fullmatch(session_id):
            raise ValueError("Invalid runtime session identifier")
        if network_mode not in {"none", "scoped_proxy"}:
            raise ValueError("Unsupported sandbox network mode")
        if "," in script_path or "\x00" in script_path:
            raise ValueError("Sandbox script path contains unsupported mount characters")
        network = "none"
        if network_mode == "scoped_proxy":
            network = f"riftavyr-sbx-net-{session_id}"
            self._run([
                "network", "create", "--driver", "bridge", "--internal",
                "--label", "riftavyr.managed=true",
                "--label", f"riftavyr.session_id={session_id}", network,
            ], timeout=15)
            try:
                self._run(["network", "connect", network, self.proxy_container], timeout=15)
            except Exception:
                self._run(["network", "rm", network], timeout=10, check=False)
                raise
        args = [
            "create", "--name", f"riftavyr-sandbox-{session_id}",
            "--label", "riftavyr.managed=true",
            "--label", f"riftavyr.session_id={session_id}",
            "--network", network,
            "--memory", f"{memory_mb}m",
            "--memory-swap", f"{memory_mb}m",
            "--cpus", str(cpu_count),
            "--pids-limit", str(pids_limit),
            "--ulimit", "core=0:0",
            "--ulimit", "nofile=256:256",
            "--init",
            "--ipc", "private",
            "--cgroupns", "private",
            "--hostname", "riftavyr-agent-sandbox",
            "--restart", "no",
            "--oom-kill-disable=false",
            "--log-driver", "json-file",
            "--log-opt", "max-size=1m",
            "--log-opt", "max-file=1",
            "--read-only",
            "--user", "10001:10001",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m,uid=10001,gid=10001",  # noqa: S108
            "--tmpfs", "/output:rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001",
            "--tmpfs", "/dev/shm:rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001",  # noqa: S108
            "--mount", f"type=bind,src={script_path},dst=/input/entrypoint.py,readonly",
            "--env", "PYTHONDONTWRITEBYTECODE=1",
            "--env", "PYTHONUNBUFFERED=1",
            "--env", "PYTHONNOUSERSITE=1",
            "--env", "HOME=/tmp",
            "--env", "TMPDIR=/tmp",
        ]
        if network_mode == "scoped_proxy":
            args += [
                "--env", f"HTTP_PROXY={self.proxy_url}",
                "--env", f"HTTPS_PROXY={self.proxy_url}",
                "--env", f"http_proxy={self.proxy_url}",
                "--env", f"https_proxy={self.proxy_url}",
                "--env", "NO_PROXY=localhost,127.0.0.1,::1",
                "--env", "no_proxy=localhost,127.0.0.1,::1",
            ]
        args += [self.image, "python", "-I", "/input/entrypoint.py"]
        try:
            result = self._run(args, timeout=20)
        except Exception:
            if network_mode == "scoped_proxy":
                self.cleanup_session(session_id)
            raise
        container_id = result.stdout.strip()
        if not container_id:
            if network_mode == "scoped_proxy":
                self.cleanup_session(session_id)
            raise RuntimeExecutionError("Docker did not return a container identifier")
        return container_id

    def start(self, container_id: str) -> None:
        self._run(["start", container_id], timeout=15)

    def wait(self, container_id: str, timeout_sec: int) -> int:
        result = self._run(["wait", container_id], timeout=timeout_sec + 5)
        try:
            return int(result.stdout.strip())
        except ValueError as exc:
            raise RuntimeExecutionError("Docker returned an invalid exit status") from exc

    def logs(self, container_id: str, max_bytes: int) -> str:
        result = self._run(["logs", "--tail", "500", container_id], timeout=10, check=False)
        raw = (result.stdout + result.stderr).encode("utf-8", errors="replace")
        return raw[-max_bytes:].decode("utf-8", errors="replace")

    def kill(self, container_id: str) -> None:
        self._run(["kill", container_id], timeout=10, check=False)

    def inspect(self, container_id: str) -> dict[str, Any] | None:
        result = self._run(["inspect", container_id], timeout=10, check=False)
        if result.returncode != 0:
            return None
        try:
            payload = json.loads(result.stdout)
            state = payload[0]["State"]
            return {
                "status": str(state.get("Status", "unknown")),
                "running": bool(state.get("Running")),
                "exit_code": state.get("ExitCode"),
                "oom_killed": bool(state.get("OOMKilled")),
                "error": bool(state.get("Error")),
            }
        except (ValueError, KeyError, IndexError, TypeError):
            raise RuntimeExecutionError("Docker returned malformed container state")  # noqa: B904

    def remove(self, container_id: str) -> None:
        result = self._run([
            "inspect", "--format", '{{ index .Config.Labels "riftavyr.session_id" }}',
            container_id,
        ], timeout=10, check=False)
        session_id = result.stdout.strip() if result.returncode == 0 else ""
        self._run(["rm", "-f", container_id], timeout=15, check=False)
        if session_id and _SAFE_ID.fullmatch(session_id):
            self.cleanup_session(session_id)

    def cleanup_session(self, session_id: str) -> None:
        if not _SAFE_ID.fullmatch(session_id):
            return
        network = f"riftavyr-sbx-net-{session_id}"
        self._run(["network", "disconnect", "-f", network, self.proxy_container],
                  timeout=10, check=False)
        self._run(["network", "rm", network], timeout=10, check=False)
