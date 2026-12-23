# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Local-host sandbox backend: the agent session without Docker.

Wraps the SDK's ``UnixLocalSandboxClient``. The agent's prompts, tools and
skills all speak in terms of ``/workspace``; in Docker that is a real path.
Here the workspace is an ordinary directory (a private temp dir by default),
so this session transparently maps the logical ``/workspace`` prefix to the
real directory for commands and file operations, and maps it back in command
output so the agent keeps seeing ``/workspace`` paths.

There is no container isolation: commands run as the current user. Pick the
Docker backend when that is not acceptable.
"""
from __future__ import annotations

import logging
import os
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agents.sandbox.manifest import Manifest

logger = logging.getLogger(__name__)

LOGICAL_ROOT = "/workspace"
ENV_LOCAL_WORKSPACE = "RIFTAVYR_AGENT_LOCAL_WORKSPACE_DIR"

# "/workspace" as a whole path token: not part of "/opt/workspace", "/workspaces", "./workspace".
_LOGICAL_TOKEN = re.compile(r"(?<![\w.\-/])/workspace(?![\w.\-])")

if sys.platform == "win32":  # pragma: no cover
    raise ImportError("The local sandbox backend needs Linux, macOS or WSL")

from agents.sandbox.sandboxes.unix_local import (  # noqa: E402
    UnixLocalSandboxClient,
    UnixLocalSandboxClientOptions,
    UnixLocalSandboxSession,
)
from agents.sandbox.types import ExecResult  # noqa: E402


class RiftavyrLocalSandboxSession(UnixLocalSandboxSession):
    """UnixLocal session that understands the logical ``/workspace`` root."""

    def _manifest_base_dir(self) -> Path:
        # Local sources are explicit absolute host paths chosen by the user; the SDK
        # default (current directory) would reject any source outside it.
        return Path("/")

    def _host_root(self) -> str:
        return str(Path(self.state.manifest.root))

    def _to_host_text(self, text: str) -> str:
        root = self._host_root()
        return _LOGICAL_TOKEN.sub(lambda _m: root, text)

    def _to_logical_bytes(self, data: bytes) -> bytes:
        if not data:
            return data
        raw = self._host_root()
        out = data.replace(raw.encode(), LOGICAL_ROOT.encode())
        try:
            resolved = str(Path(raw).resolve())
        except OSError:
            resolved = raw
        if resolved != raw:
            out = out.replace(resolved.encode(), LOGICAL_ROOT.encode())
        return out

    def _prepare_exec_command(self, *command: str | Path, shell: bool | list[str],
                              user: Any) -> list[str]:
        parts = super()._prepare_exec_command(*command, shell=shell, user=user)
        return [self._to_host_text(part) for part in parts]

    async def _exec_internal(self, *command: str | Path, timeout: float | None = None) -> ExecResult:
        result = await super()._exec_internal(*command, timeout=timeout)
        return ExecResult(
            stdout=self._to_logical_bytes(result.stdout),
            stderr=self._to_logical_bytes(result.stderr),
            exit_code=result.exit_code,
        )

    def normalize_path(self, path: Path | str, *, for_write: bool = False) -> Path:
        text = str(path).replace("\\", "/")
        if text == LOGICAL_ROOT or text.startswith(LOGICAL_ROOT + "/"):
            path = Path(self._host_root() + text[len(LOGICAL_ROOT):])
        return super().normalize_path(path, for_write=for_write)


def _adopt(session: Any) -> Any:
    inner = getattr(session, "_inner", None)
    if isinstance(inner, UnixLocalSandboxSession) and not isinstance(inner, RiftavyrLocalSandboxSession):
        inner.__class__ = RiftavyrLocalSandboxSession
    return session


class RiftavyrLocalSandboxClient(UnixLocalSandboxClient):
    async def create(self, **kwargs: Any) -> Any:
        return _adopt(await super().create(**kwargs))

    async def resume(self, state: Any) -> Any:
        return _adopt(await super().resume(state))


def _prepare_manifest(manifest: Manifest) -> Manifest:
    """Honour RIFTAVYR_AGENT_LOCAL_WORKSPACE_DIR; otherwise the SDK makes a private temp dir."""
    chosen = os.environ.get(ENV_LOCAL_WORKSPACE, "").strip()
    if not chosen:
        return manifest
    root = Path(chosen).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    return manifest.model_copy(update={"root": str(root)}, deep=True)


async def local_backend(
    *,
    image: str,
    manifest: Manifest,
    exposed_ports: tuple[int, ...],
    bind_mounts: list[dict[str, Any]] | None = None,
) -> tuple[Any, Any]:
    """Bring up a host-backed session. ``image`` and ``bind_mounts`` do not apply here.

    Local sources arrive as manifest ``LocalDir`` entries (the backend registers
    without bind-mount support), so they are copied into the workspace.
    """
    del image, bind_mounts
    client = RiftavyrLocalSandboxClient()
    options = UnixLocalSandboxClientOptions(exposed_ports=exposed_ports)
    session = await client.create(options=options, manifest=_prepare_manifest(manifest))
    await session.start()
    logger.warning(
        "Agent sandbox is running on the LOCAL HOST (no container isolation). "
        "Set RIFTAVYR_AGENT_RUNTIME_BACKEND=docker for isolated execution."
    )
    return client, session
