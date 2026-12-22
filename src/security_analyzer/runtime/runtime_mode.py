"""Choose how sandboxed work runs: Docker, the local host, or whichever works.

``RIFTAVYR_AGENT_RUNTIME_BACKEND`` accepts:

* ``auto``   (default) - Docker when the daemon, the sandbox image and the
  isolated network are all ready; otherwise the local host sandbox.
* ``docker`` - strict. Never falls back; an unusable Docker is reported.
* ``local``  - run on this machine, no Docker needed (Linux/macOS/WSL).

``RIFTAVYR_AGENT_ALLOW_LOCAL_FALLBACK=0`` stops ``auto`` from ever choosing the
local host sandbox, for people who want container isolation or nothing.

The local sandbox is NOT a security boundary: agent commands run as the
current user. Scope is still enforced by RIFTAVYR's tool guard and proxy, but
use Docker when you cannot trust the model's output.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

logger = logging.getLogger(__name__)

ENV_BACKEND = "RIFTAVYR_AGENT_RUNTIME_BACKEND"
ENV_ALLOW_FALLBACK = "RIFTAVYR_AGENT_ALLOW_LOCAL_FALLBACK"
VALID_BACKENDS = ("auto", "docker", "local")
_CACHE_TTL_SEC = 60.0

MODE_DOCKER = "docker"
MODE_LOCAL = "local"
MODE_UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class RuntimeChoice:
    mode: str            # docker | local | unavailable
    reason: str          # human readable, safe to print
    requested: str       # what the user asked for: auto | docker | local

    @property
    def is_local(self) -> bool:
        return self.mode == MODE_LOCAL

    @property
    def is_docker(self) -> bool:
        return self.mode == MODE_DOCKER

    @property
    def usable(self) -> bool:
        return self.mode in (MODE_DOCKER, MODE_LOCAL)


_cache: dict[tuple[str, str, bool], tuple[float, RuntimeChoice]] = {}
_cache_lock = threading.Lock()


def requested_backend(explicit: str | None = None) -> str:
    value = (explicit or os.environ.get(ENV_BACKEND) or "auto").strip().lower()
    if value not in VALID_BACKENDS:
        raise ValueError(
            f"Invalid {ENV_BACKEND}={value!r} (choose one of: {', '.join(VALID_BACKENDS)})"
        )
    return value


def local_fallback_allowed() -> bool:
    return os.environ.get(ENV_ALLOW_FALLBACK, "1").strip().lower() not in {"0", "false", "no", "off"}


def local_status() -> tuple[bool, str]:
    if sys.platform == "win32":
        return False, "the local sandbox needs Linux, macOS or WSL (not native Windows)"
    return True, "ok"


def _image_present_cli(image: str) -> tuple[bool, str]:
    binary = shutil.which("docker")
    if binary is None:
        return False, "docker CLI not found"
    try:
        info = subprocess.run([binary, "info", "--format", "{{.ServerVersion}}"],
                              capture_output=True, text=True, timeout=8, check=False)
        if info.returncode != 0:
            return False, "Docker daemon is not reachable"
        found = subprocess.run([binary, "image", "inspect", image],
                               capture_output=True, text=True, timeout=8, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False, "Docker did not answer in time"
    if found.returncode != 0:
        return False, f"Docker image '{image}' is not built"
    return True, "ok"


def docker_status(image: str, *, require_network: bool = True) -> tuple[bool, str]:
    """Is Docker fully usable for the agent sandbox? Returns (ok, reason)."""
    try:
        from security_analyzer.agent_engine.runtime.docker_connection import (
            DockerConnectionError,
            connect_docker,
        )
    except ImportError:
        ok, reason = _image_present_cli(image)
        if not ok:
            return False, reason
    else:
        try:
            client = connect_docker(timeout_sec=3)
        except DockerConnectionError:
            return False, "Docker daemon is not reachable"
        except Exception as exc:  # noqa: BLE001 - never crash the selector
            return False, f"Docker check failed ({type(exc).__name__})"
        try:
            try:
                client.images.get(image)
            except Exception:  # noqa: BLE001 - ImageNotFound / APIError
                return False, (
                    f"Docker image '{image}' is not built "
                    "(build it: docker build -t riftavyr-sandbox:py312 deploy/sandbox)"
                )
        finally:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                logger.debug("docker client close failed", exc_info=True)
    if (require_network
            and not os.environ.get("RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK")
            and os.environ.get("RIFTAVYR_ALLOW_OPEN_SANDBOX") != "1"):
        return False, ("the isolated sandbox network is not set "
                       "(RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK)")
    return True, "ok"


def _decide(requested: str, image: str, require_network: bool) -> RuntimeChoice:
    if requested == "local":
        ok, why = local_status()
        return (RuntimeChoice(MODE_LOCAL, "local host sandbox (requested)", requested)
                if ok else RuntimeChoice(MODE_UNAVAILABLE, why, requested))
    docker_ok, docker_why = docker_status(image, require_network=require_network)
    if requested == "docker":
        return (RuntimeChoice(MODE_DOCKER, "Docker sandbox (requested)", requested)
                if docker_ok else RuntimeChoice(MODE_UNAVAILABLE, f"Docker unavailable: {docker_why}", requested))
    if docker_ok:
        return RuntimeChoice(MODE_DOCKER, "Docker sandbox", requested)
    if not local_fallback_allowed():
        return RuntimeChoice(
            MODE_UNAVAILABLE,
            f"Docker unavailable: {docker_why}; local fallback is disabled ({ENV_ALLOW_FALLBACK}=0)",
            requested,
        )
    local_ok, local_why = local_status()
    if not local_ok:
        return RuntimeChoice(MODE_UNAVAILABLE,
                             f"Docker unavailable: {docker_why}; local sandbox unavailable: {local_why}",
                             requested)
    return RuntimeChoice(MODE_LOCAL, f"Docker unavailable ({docker_why}); using the local host sandbox",
                         requested)


def resolve_runtime_mode(image: str = "riftavyr-sandbox:py312", *, requested: str | None = None,
                         require_network: bool = True, use_cache: bool = True) -> RuntimeChoice:
    """Resolve the backend once and reuse it so every stage agrees."""
    want = requested_backend(requested)
    key = (want, image, require_network)
    now = time.monotonic()
    if use_cache:
        with _cache_lock:
            hit = _cache.get(key)
            if hit and now - hit[0] < _CACHE_TTL_SEC:
                return hit[1]
    choice = _decide(want, image, require_network)
    with _cache_lock:
        _cache[key] = (now, choice)
    logger.info("Sandbox backend: %s (%s)", choice.mode, choice.reason)
    return choice


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()
