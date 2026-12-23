# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Hardened RIFTAVYR Docker sandbox client.

The SDK container lifecycle is preserved, but agent containers receive no
network-administration/raw-socket capabilities, mandatory cgroup limits,
read-only root filesystems, and only a configured Docker-internal network.
Scanner binaries and raw-socket operations remain in RIFTAVYR's governed host
tool gateway, not inside the agent sandbox.

Pinned to ``openai-agents==0.14.6``. Bumping the SDK requires re-merging the
parent container-creation body.
"""

from __future__ import annotations

import contextlib
import logging
import os
import uuid
from typing import Any, cast

from agents.sandbox.errors import ExposedPortUnavailableError
from agents.sandbox.manifest import Manifest
from agents.sandbox.sandboxes.docker import (
    DockerSandboxClient,
    DockerSandboxSession,
    _build_docker_volume_mounts,
    _docker_port_key,
    _manifest_requires_fuse,
    _manifest_requires_sys_admin,
)
from agents.sandbox.session.sandbox_session import SandboxSession
from agents.sandbox.types import ExposedPortEndpoint
from docker import errors as docker_errors  # type: ignore[import-untyped, unused-ignore]
from docker.models.containers import Container  # type: ignore[import-untyped, unused-ignore]
from docker.types import LogConfig  # type: ignore[import-untyped, unused-ignore]
from docker.types import Mount as DockerSDKMount  # type: ignore[import-untyped, unused-ignore]
from docker.utils import parse_repository_tag  # type: ignore[import-untyped, unused-ignore]
from requests.exceptions import RequestException

logger = logging.getLogger(__name__)


_SANDBOX_NETWORK_ENV = "RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK"


def _sandbox_network() -> str | None:
    value = os.environ.get(_SANDBOX_NETWORK_ENV, "").strip()
    return value or None


def _apply_sandbox_network(create_kwargs: dict[str, Any]) -> None:
    network = _sandbox_network()
    if network:
        create_kwargs["network"] = network
        create_kwargs.pop("network_mode", None)
        create_kwargs.pop("ports", None)
    else:
        # Never inherit Docker's default bridge (which normally has internet egress).
        create_kwargs["network_mode"] = "none"
        create_kwargs.pop("network", None)
        create_kwargs.pop("ports", None)


def _validate_internal_sandbox_network(docker_client: Any, network_name: str) -> None:
    """Require a pre-created internal network with the approved egress proxy attached."""
    try:
        network = docker_client.networks.get(network_name)
        network.reload()
        attrs = network.attrs or {}
    except Exception as exc:
        raise RuntimeError("Configured agent sandbox network is unavailable") from exc
    if attrs.get("Internal") is not True:
        raise RuntimeError("Agent sandbox network must be Docker-internal")
    expected_proxy = os.environ.get(
        "RIFTAVYR_AGENT_EGRESS_PROXY_CONTAINER", "security-analyzer-egress-proxy"
    )
    attached = attrs.get("Containers") or {}
    if not any(
        isinstance(item, dict) and item.get("Name") == expected_proxy
        for item in attached.values()
    ):
        raise RuntimeError("Approved egress proxy is not attached to the agent sandbox network")


def _apply_resource_limits(create_kwargs: dict[str, Any]) -> None:
    """Apply bounded cgroup limits; malformed or excessive overrides fail closed."""
    import math
    import re

    def bounded_size(name: str, default: str, minimum: int, maximum: int) -> str:
        value = os.environ.get(name, default).strip().lower()
        match = re.fullmatch(r"([1-9][0-9]*)(k|m|g)?", value)
        if not match:
            raise ValueError(f"Invalid {name}")
        multiplier = {None: 1, "k": 1024, "m": 1024**2, "g": 1024**3}[match.group(2)]
        size = int(match.group(1)) * multiplier
        if not minimum <= size <= maximum:
            raise ValueError(f"{name} is outside the allowed resource range")
        return value

    mem_limit = bounded_size(
        "RIFTAVYR_AGENT_SANDBOX_MEM_LIMIT", "1g", 64 * 1024**2, 8 * 1024**3
    )
    shm_size = bounded_size(
        "RIFTAVYR_AGENT_SANDBOX_SHM_SIZE", "256m", 16 * 1024**2, 1024**3
    )
    cpus_raw = os.environ.get("RIFTAVYR_AGENT_SANDBOX_CPUS", "1.0").strip()
    try:
        cpus = float(cpus_raw)
    except ValueError as exc:
        raise ValueError("Invalid RIFTAVYR_AGENT_SANDBOX_CPUS") from exc
    if not math.isfinite(cpus) or not 0.1 <= cpus <= 4.0:
        raise ValueError("RIFTAVYR_AGENT_SANDBOX_CPUS must be between 0.1 and 4")
    pids_raw = os.environ.get("RIFTAVYR_AGENT_SANDBOX_PIDS_LIMIT", "128").strip()
    try:
        pids_limit = int(pids_raw)
    except ValueError as exc:
        raise ValueError("Invalid RIFTAVYR_AGENT_SANDBOX_PIDS_LIMIT") from exc
    if not 16 <= pids_limit <= 512:
        raise ValueError("RIFTAVYR_AGENT_SANDBOX_PIDS_LIMIT must be between 16 and 512")

    create_kwargs["mem_limit"] = mem_limit
    create_kwargs["shm_size"] = shm_size
    create_kwargs["nano_cpus"] = int(cpus * 1_000_000_000)
    create_kwargs["pids_limit"] = pids_limit


def _apply_log_limits(create_kwargs: dict[str, Any]) -> None:
    """Apply bounded Docker json-file log rotation; unbounded logs are forbidden."""
    import re

    max_size = os.environ.get("RIFTAVYR_AGENT_SANDBOX_LOG_MAX_SIZE", "10m").strip().lower()
    if not re.fullmatch(r"[1-9][0-9]*(?:k|m|g)?", max_size):
        raise ValueError("RIFTAVYR_AGENT_SANDBOX_LOG_MAX_SIZE must be a bounded size")
    max_file_raw = os.environ.get("RIFTAVYR_AGENT_SANDBOX_LOG_MAX_FILE", "2").strip() or "2"
    try:
        max_file = int(max_file_raw)
    except ValueError as exc:
        raise ValueError("Invalid RIFTAVYR_AGENT_SANDBOX_LOG_MAX_FILE") from exc
    if not 1 <= max_file <= 5:
        raise ValueError("RIFTAVYR_AGENT_SANDBOX_LOG_MAX_FILE must be between 1 and 5")
    create_kwargs["log_config"] = LogConfig(
        type=LogConfig.types.JSON,
        config={"max-size": max_size, "max-file": str(max_file)},
    )


def _apply_run_labels(create_kwargs: dict[str, Any]) -> None:
    run_id = os.getenv("RIFTAVYR_AGENT_RUN_ID")
    if not run_id:
        return
    labels = create_kwargs.setdefault("labels", {})
    if not isinstance(labels, dict):
        return
    labels["riftavyr-ai-run-id"] = run_id
    run_type = os.getenv("RIFTAVYR_AGENT_RUN_TYPE")
    if run_type:
        labels["riftavyr-ai-run-type"] = run_type


class RiftavyrAgentDockerSandboxSession(DockerSandboxSession):
    sandbox_network: str = ""

    async def _resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:
        try:
            self._container.reload()
        except docker_errors.APIError as e:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_reload_failed",
                    "network": self.sandbox_network,
                },
                cause=e,
            ) from e

        attrs = getattr(self._container, "attrs", {}) or {}
        networks = attrs.get("NetworkSettings", {}).get("Networks", {})
        endpoint = networks.get(self.sandbox_network) or {}
        ip = endpoint.get("IPAddress") or endpoint.get("GlobalIPv6Address")
        if not isinstance(ip, str) or not ip:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_not_on_network",
                    "network": self.sandbox_network,
                },
            )
        host = f"[{ip}]" if ":" in ip else ip
        return ExposedPortEndpoint(host=host, port=port, tls=False)


class RiftavyrAgentDockerSandboxClient(DockerSandboxClient):
    # Host directories to bind-mount into the container, set by the docker
    # backend before ``create()``. Each item is ``{source, target, read_only}``.
    riftavyr_agent_bind_mounts: list[dict[str, Any]] | None = None

    async def _create_container(
        self,
        image: str,
        *,
        manifest: Manifest | None = None,
        exposed_ports: tuple[int, ...] = (),
        session_id: uuid.UUID | None = None,
    ) -> Container:
        # ----- BEGIN VERBATIM COPY of DockerSandboxClient._create_container -----
        # SDK ref: src/agents/sandbox/sandboxes/docker.py:1434-1477 (v0.14.6).
        if not self.image_exists(image):
            repo, tag = parse_repository_tag(image)
            self.docker_client.images.pull(repo, tag=tag or None, all_tags=False)

        assert self.image_exists(image)
        environment: dict[str, str] | None = None
        if manifest:
            environment = await manifest.environment.resolve()
        # RIFTAVYR Agent delta from the SDK body: drop ``entrypoint`` override and
        # supply ``tail -f /dev/null`` as ``command`` so the image's
        # ENTRYPOINT (``docker-entrypoint.sh``) runs setup, then ``exec
        # "$@"`` becomes ``exec tail -f /dev/null`` for the keep-alive.
        create_kwargs: dict[str, Any] = {
            "image": image,
            "detach": True,
            "command": ["tail", "-f", "/dev/null"],
            "environment": environment,
        }
        if manifest is not None:
            docker_mounts = _build_docker_volume_mounts(
                manifest,
                session_id=session_id,
            )
            if docker_mounts:
                create_kwargs["mounts"] = docker_mounts
            if _manifest_requires_fuse(manifest) or _manifest_requires_sys_admin(manifest):
                raise RuntimeError(
                    "Agent sandbox manifests requiring SYS_ADMIN/FUSE are denied by the default isolation policy"
                )
        if exposed_ports:
            create_kwargs["ports"] = {
                _docker_port_key(port): ("127.0.0.1", None) for port in exposed_ports
            }
        # ----- END VERBATIM COPY -----

        # Agent code does not receive network-administration or raw-socket
        # capabilities. Network scanners execute through the governed host gateway.
        create_kwargs["cap_drop"] = ["ALL"]
        create_kwargs["security_opt"] = list(create_kwargs.get("security_opt") or [])
        if "no-new-privileges:true" not in create_kwargs["security_opt"]:
            create_kwargs["security_opt"].append("no-new-privileges:true")
        create_kwargs["read_only"] = True
        create_kwargs["init"] = True
        create_kwargs["tmpfs"] = {
            "/tmp": "rw,noexec,nosuid,nodev,size=128m",  # noqa: S108
            "/run": "rw,noexec,nosuid,nodev,size=16m",
            "/home/scanner": "rw,noexec,nosuid,nodev,size=128m,uid=1000,gid=1000,mode=0700",
        }

        extra_hosts = create_kwargs.setdefault("extra_hosts", {})
        extra_hosts["host.docker.internal"] = "host-gateway"

        network_name = _sandbox_network()
        if network_name:
            _validate_internal_sandbox_network(self.docker_client, network_name)
        _apply_sandbox_network(create_kwargs)
        # Device passthrough is intentionally disabled for autonomous agents.
        _apply_resource_limits(create_kwargs)
        _apply_log_limits(create_kwargs)
        _apply_run_labels(create_kwargs)

        # RIFTAVYR Agent injection: read-only local source trees, sorted shallowest-first.
        bind_mounts = self.riftavyr_agent_bind_mounts or ()
        if bind_mounts:
            mounts = create_kwargs.setdefault("mounts", [])
            for spec in sorted(bind_mounts, key=lambda s: str(s["target"]).count("/")):
                mounts.append(
                    DockerSDKMount(
                        target=spec["target"],
                        source=spec["source"],
                        type="bind",
                        read_only=spec.get("read_only", False),
                    )
                )

        logger.debug(
            "Creating sandbox container: image=%s cap_drop=%s exposed_ports=%s",
            image,
            create_kwargs["cap_drop"],
            list(exposed_ports),
        )
        container = self.docker_client.containers.create(**create_kwargs)
        logger.info(
            "Sandbox container created: id=%s image=%s",
            container.short_id if hasattr(container, "short_id") else "?",
            image,
        )
        return container

    async def create(self, **kwargs: Any) -> SandboxSession:
        session = await super().create(**kwargs)
        network = _sandbox_network()
        inner = session._inner
        if network and isinstance(inner, DockerSandboxSession):
            inner.__class__ = RiftavyrAgentDockerSandboxSession
            cast("RiftavyrAgentDockerSandboxSession", inner).sandbox_network = network
        return session

    async def delete(self, session: SandboxSession) -> SandboxSession:
        container_id = getattr(getattr(session._inner, "state", None), "container_id", None)
        if container_id:
            # Best-effort kill: NotFound/APIError cover a gone or unhappy
            # container. RequestException covers a torn-down daemon socket —
            # containers.get() -> inspect_container raises requests'
            # ConnectionError, which is a sibling of docker.errors.APIError
            # under requests.RequestException (not a subclass), so it escapes
            # an APIError-only suppress and surfaces a full traceback even
            # though this teardown is meant to be best-effort.
            with contextlib.suppress(
                docker_errors.NotFound, docker_errors.APIError, RequestException
            ):
                self.docker_client.containers.get(container_id).kill()
        return await super().delete(session)
