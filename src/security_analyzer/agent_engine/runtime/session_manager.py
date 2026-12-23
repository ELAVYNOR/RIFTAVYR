# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Per-scan sandbox session lifecycle."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import io
import logging
import os
import sys
import tarfile
import time
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from agents.sandbox import FileMode, Permissions
from agents.sandbox.entries import BaseEntry, LocalDir
from agents.sandbox.manifest import Environment, Manifest

from ai_agent.engine.agent_engine.config import load_settings
from security_analyzer.agent_engine.runtime.backends import backend_supports_bind_mounts, get_backend
from security_analyzer.agent_engine.runtime.deferred_session import DeferredSandboxClient, DeferredSandboxSession
from security_analyzer.agent_engine.runtime.proxy_handle import ProxyBootstrapHandle
from security_analyzer.integrations.proxy.burp_client import BurpBackend

if TYPE_CHECKING:
    from collections.abc import Awaitable

    from agents.sandbox.session import BaseSandboxSession

    from security_analyzer.agent_engine.runtime.status import StatusSink


logger = logging.getLogger(__name__)


_DISABLE_PROXY_ENV = "RIFTAVYR_AGENT_DISABLE_PROXY"


_SESSION_CACHE: dict[str, dict[str, Any]] = {}

# Manifest root inside the container; entry keys hang off this path.
_WORKSPACE_ROOT = "/workspace"

_PROTECTED_METADATA_NAMES = (".git", ".agents", ".codex")

# Extra files travel as one tar archive: a single upload plus one extraction
# inside the sandbox, instead of several round trips per file.
_EXTRA_FILE_ARCHIVE_REL = ".riftavyr-ai-extra-files.tar"
_EXTRA_FILE_ARCHIVE = f"{_WORKSPACE_ROOT}/{_EXTRA_FILE_ARCHIVE_REL}"
_EXTRA_FILE_EXTRACT_TIMEOUT_S = 120
_EXTRA_FILE_MODE = 0o644


def _host_identity_env() -> dict[str, str]:
    # Read the platform through a local so it is not narrowed to whichever OS is
    # type-checking: comparing sys.platform directly makes one of these branches
    # statically dead, and which one flips between Linux and macOS.
    platform_name: str = sys.platform
    if platform_name != "linux":
        return {}
    # Bind-mount ownership only needs mapping on Linux, where the container uid
    # must match the host's.
    return {"RIFTAVYR_AGENT_HOST_UID": str(os.getuid()), "RIFTAVYR_AGENT_HOST_GID": str(os.getgid())}


def _proxy_env(proxy_url: str, *, enabled: bool) -> dict[str, str]:
    if not enabled:
        return {_DISABLE_PROXY_ENV: "1"}
    return {
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "ALL_PROXY": proxy_url,
        "NO_PROXY": "localhost,127.0.0.1",
    }


def _validated_workspace_subdir(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("workspace_subdir must be a normalized relative path")
    candidate = PurePosixPath(value)
    if (
        candidate.is_absolute()
        or not candidate.parts
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        raise ValueError("workspace_subdir must remain beneath /workspace")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("workspace_subdir contains control characters")
    return candidate.as_posix()


def build_bind_mounts(local_sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bind_mounts: list[dict[str, Any]] = []
    for src in local_sources:
        raw_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not raw_subdir or not host_path:
            continue
        ws_subdir = _validated_workspace_subdir(raw_subdir)
        resolved = Path(host_path).expanduser().resolve(strict=True)
        target = f"{_WORKSPACE_ROOT}/{ws_subdir}"
        read_only = src.get("read_only", True)
        if not isinstance(read_only, bool):
            raise ValueError("local source read_only must be a boolean")
        if not read_only:
            raise PermissionError(
                "Host source mounts are read-only; use the isolated /workspace for generated files"
            )
        bind_mounts.append({"source": str(resolved), "target": target, "read_only": True})
        if src.get("protect_metadata") and not read_only:
            bind_mounts.extend(_metadata_mounts(resolved, target))
    return bind_mounts


def build_manifest_entries(local_sources: list[dict[str, Any]]) -> dict[str | Path, BaseEntry]:
    entries: dict[str | Path, BaseEntry] = {}
    for src in local_sources:
        raw_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not raw_subdir or not host_path:
            continue
        ws_subdir = _validated_workspace_subdir(raw_subdir)
        entries[ws_subdir] = LocalDir(
            src=Path(host_path).expanduser().resolve(strict=True),
            permissions=Permissions(
                owner=FileMode.READ | FileMode.EXEC,
                group=FileMode.READ | FileMode.EXEC,
                other=FileMode.NONE,
            ),
        )
    return entries


def _extra_file_rel_path(workspace_path: str) -> str | None:
    """Validate an extra-file target path and return it relative to /workspace.

    Only absolute paths under the workspace root are accepted; anything else
    (including ``..`` traversal segments) is rejected so callers cannot place
    orchestrator-provided content outside the sandbox workspace.
    """
    prefix = f"{_WORKSPACE_ROOT}/"
    if not workspace_path.startswith(prefix):
        return None
    rel = workspace_path[len(prefix) :].strip("/")
    if not rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    # Control characters would let a path break out of the single line it is
    # rendered on in the agent task, so the path is rejected rather than escaped.
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in rel):
        return None
    return rel


def _source_root_rels(local_sources: list[dict[str, Any]] | None) -> list[str]:
    """Workspace-relative roots the local sources occupy (e.g. ``["repo"]``)."""
    if not local_sources:
        return []
    return [
        str(src.get("workspace_subdir") or "").strip("/")
        for src in local_sources
        if src.get("workspace_subdir") and src.get("source_path")
    ]


def _collides_with_source_root(rel: str, source_roots: list[str]) -> bool:
    """True when an extra-file path would land on or inside a source tree.

    An exact match would replace the whole source tree with one file (a
    manifest ``entries`` key collision); a path nested under a source root
    would race the source upload; a path that is an ancestor of a source root
    would shadow the directory the source materializes into.
    """
    for root in source_roots:
        if not root:
            continue
        if rel == root or rel.startswith(f"{root}/") or root.startswith(f"{rel}/"):
            return True
    return False


def _extra_file_content(extra_file: dict[str, Any]) -> bytes | None:
    content = extra_file.get("content")
    if isinstance(content, bytes | bytearray):
        return bytes(content)
    if isinstance(content, str):
        return content.encode("utf-8")
    return None


def build_extra_file_archive(
    extra_files: list[dict[str, Any]],
    local_sources: list[dict[str, Any]] | None = None,
) -> bytes | None:
    """Pack extra files into one tar archive rooted at ``/workspace``.

    Each item is ``{"workspace_path": "/workspace/<rel>", "content": bytes|str}``
    and becomes a regular-file member at ``<rel>``. Extracting the archive as
    the sandbox user (see ``stage_extra_files``) leaves every file owned by
    that user, so the agent can edit it and create siblings. Invalid items —
    including paths that collide with a ``local_sources`` tree or with an
    earlier extra file — are skipped with a warning. Returns ``None`` when no
    valid file remains.
    """
    source_roots = _source_root_rels(local_sources)
    placed: list[str] = [_EXTRA_FILE_ARCHIVE_REL]
    buffer = io.BytesIO()
    mtime = int(time.time())
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for extra_file in extra_files:
            rel, content = _validated_extra_file(extra_file, source_roots + placed)
            if rel is None or content is None:
                continue
            placed.append(rel)
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            info.mode = _EXTRA_FILE_MODE
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(content))
    if len(placed) == 1:
        return None
    return buffer.getvalue()


def _validated_extra_file(
    extra_file: dict[str, Any], taken: list[str]
) -> tuple[str | None, bytes | None]:
    rel = _extra_file_rel_path(str(extra_file.get("workspace_path") or ""))
    content = _extra_file_content(extra_file)
    if rel is None or content is None:
        logger.warning(
            "Skipping invalid extra file entry (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    if _collides_with_source_root(rel, taken):
        logger.warning(
            "Skipping extra file colliding with a local source tree or an "
            "earlier extra file (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    return rel, content


async def stage_extra_files(session: BaseSandboxSession, archive: bytes) -> None:
    """Upload ``archive`` and unpack it under ``/workspace`` as the sandbox user.

    ``--no-same-owner`` keeps ownership with the extracting user even where
    the session runs as root, so the agent user can always write the files.
    """
    await session.write(Path(_EXTRA_FILE_ARCHIVE), io.BytesIO(archive))
    result = await session.exec(
        "sh",
        "-c",
        'tar --no-same-owner -xf "$1" -C "$2" && rm -f -- "$1"',
        "sh",
        _EXTRA_FILE_ARCHIVE,
        _WORKSPACE_ROOT,
        timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S,
    )
    if not result.ok():
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"unpacking extra files in the sandbox failed (exit {result.exit_code}): {stderr}"
        )


def _metadata_mounts(tree: Path, target: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for name in _PROTECTED_METADATA_NAMES:
        metadata = tree / name
        if not metadata.is_dir() and not metadata.is_file():
            continue
        if not metadata.resolve().is_relative_to(tree):
            continue
        mounts.append({"source": str(metadata), "target": f"{target}/{name}", "read_only": True})
        gitdir = _gitdir_from_pointer(metadata) if metadata.is_file() else None
        if gitdir is not None and gitdir.exists() and gitdir.is_relative_to(tree):
            relative = gitdir.relative_to(tree).as_posix()
            mounts.append(
                {"source": str(gitdir), "target": f"{target}/{relative}", "read_only": True}
            )
    return mounts


def _gitdir_from_pointer(git_file: Path) -> Path | None:
    try:
        content = git_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in content.splitlines():
        prefix, _, value = line.partition(":")
        if prefix.strip() == "gitdir" and value.strip():
            candidate = Path(value.strip()).expanduser()
            if not candidate.is_absolute():
                candidate = git_file.parent / candidate
            return candidate.resolve()
    return None


async def _resolve_extra_file_archive(
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    local_sources: list[dict[str, Any]],
) -> bytes | None:
    files = await extra_files if inspect.isawaitable(extra_files) else extra_files
    return build_extra_file_archive(files, local_sources) if files else None


async def create_or_reuse(
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    status_sink: StatusSink | None = None,
    defer: bool = False,
    proxy: bool = True,
    proxy_upstream: str | None = None,
) -> dict[str, Any]:
    """Return the existing session bundle for ``scan_id`` or create a new one.

    Each ``local_sources`` entry exposes its host ``source_path`` at
    ``/workspace/<workspace_subdir>`` inside the container.

    Each ``extra_files`` entry (``{"workspace_path": "/workspace/<rel>",
    "content": bytes | str}``) lands as a regular, agent-writable file at its
    ``workspace_path`` on every backend: the files are uploaded as one archive
    and unpacked inside the sandbox right after bring-up. ``extra_files`` may
    also be an awaitable resolving to that list: provisioning starts at once and
    the files are awaited only when the sandbox is ready to receive them.

    ``proxy=False`` brings the sandbox up without network proxy variables and
    leaves its proxy backend unavailable. Burp is externally managed; RIFTAVYR
    never starts a sidecar or creates a pass-through network route.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    cached = _SESSION_CACHE.get(scan_id)
    if cached is not None:
        logger.info("Reusing existing sandbox session for scan %s", scan_id)
        return cached

    from security_analyzer.runtime.runtime_mode import resolve_runtime_mode

    settings = load_settings()
    configured = (settings.runtime.backend or "auto").strip()
    if configured.lower() in ("auto", "docker", "local"):
        choice = resolve_runtime_mode(image, requested=configured)
        if not choice.usable:
            raise RuntimeError(f"Agent sandbox unavailable: {choice.reason}")
        backend_name, is_local, reason = choice.mode, choice.is_local, choice.reason
    else:  # a custom backend added through register_backend(); used exactly as named
        backend_name, is_local, reason = configured, False, "custom registered backend"
    backend = get_backend(backend_name)
    if proxy and backend_name == "docker":
        sandbox_network = os.environ.get("RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK", "").strip()
        if not sandbox_network:
            raise RuntimeError(
                "Agent sandbox proxy mode requires RIFTAVYR_AGENT_DOCKER_SANDBOX_NETWORK "
                "to name a Docker-internal network with the approved egress proxy attached"
            )

    if backend_supports_bind_mounts(backend_name):
        bind_mounts = build_bind_mounts(local_sources)
        entries: dict[str | Path, BaseEntry] = {}
    else:
        bind_mounts = []
        entries = build_manifest_entries(local_sources)

    # Burp is host-managed; every network client in the sandbox uses the
    # host-gateway listener. The host Burp listener must upstream to RIFTAVYR's
    # scope-enforcing egress proxy.
    # Docker reaches the host through the host-gateway name; a local sandbox is on the host.
    default_proxy = (
        os.environ.get("SECURITY_ANALYZER_PROXY") or "http://127.0.0.1:8080"
        if is_local else "http://host.docker.internal:8080"
    )
    container_proxy_url = os.environ.get("RIFTAVYR_BURP_PROXY", default_proxy) if proxy else ""
    manifest = Manifest(
        entries=entries,
        environment=Environment(
            value={
                "PYTHONUNBUFFERED": "1",
                "HOST_GATEWAY": "127.0.0.1" if is_local else "host.docker.internal",
                **_host_identity_env(),
                **_proxy_env(container_proxy_url, enabled=proxy),
            },
        ),
    )
    exposed_ports: tuple[int, ...] = ()

    logger.info(
        "Creating sandbox session for scan %s (backend=%s, image=%s, reason=%s)",
        scan_id,
        backend_name,
        image,
        reason,
    )
    if report is not None:
        report(f"Sandbox: {backend_name}")

    async def _bring_up_inner() -> tuple[Any, Any]:
        report("Starting sandbox container")
        client, session = await _create_or_discard(
            backend(
                image=image,
                manifest=manifest,
                exposed_ports=exposed_ports,
                bind_mounts=bind_mounts,
            )
        )
        try:
            extra_file_archive = await _resolve_extra_file_archive(extra_files, local_sources)
            if extra_file_archive is not None:
                report("Placing workspace files")
                await stage_extra_files(session, extra_file_archive)
        except BaseException:
            await _discard_session(client, session)
            raise
        return client, session

    async def _bring_up() -> tuple[Any, Any]:
        startup_timeout = float(load_settings().runtime.sandbox_startup_timeout_sec)
        try:
            return await asyncio.wait_for(_bring_up_inner(), timeout=startup_timeout)
        except TimeoutError as exc:
            raise TimeoutError(
                f"Agent sandbox startup exceeded {startup_timeout:g}s"
            ) from exc

    def _proxy_backend() -> ProxyBootstrapHandle | None:
        if not proxy:
            return None
        return ProxyBootstrapHandle(BurpBackend())

    if defer:
        bring_up = asyncio.create_task(_bring_up(), name=f"sandbox-bring-up-{scan_id}")
        deferred = DeferredSandboxSession(
            bring_up,
            manifest=manifest,
            exposed_ports=exposed_ports,
        )

        bundle = {
            "client": DeferredSandboxClient(deferred),
            "session": deferred,
            "proxy_backend": _proxy_backend(),
        }
        _SESSION_CACHE[scan_id] = bundle
        logger.info("Sandbox session for scan %s deferred and cached", scan_id)
        return bundle

    client, session = await _bring_up()
    bundle = {
        "client": client,
        "session": session,
        "proxy_backend": _proxy_backend(),
    }
    _SESSION_CACHE[scan_id] = bundle
    logger.info("Sandbox session for scan %s ready and cached", scan_id)
    return bundle


_DISCARD_TASKS: set[asyncio.Task[None]] = set()


async def _create_or_discard(create: Awaitable[tuple[Any, Any]]) -> tuple[Any, Any]:
    pending = asyncio.ensure_future(create)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        discard = asyncio.create_task(_discard_when_created(pending))
        _DISCARD_TASKS.add(discard)
        discard.add_done_callback(_DISCARD_TASKS.discard)
        raise


async def _discard_when_created(create: asyncio.Future[tuple[Any, Any]]) -> None:
    with contextlib.suppress(BaseException):
        client, session = await create
        await _discard_session(client, session)


async def _discard_session(client: Any, session: Any) -> None:
    """Best-effort teardown of a session that never made it into the cache."""
    try:
        await client.delete(session)
    except Exception:  # noqa: BLE001
        logger.warning("Discarding a half-started sandbox session failed", exc_info=True)


async def cleanup(scan_id: str) -> None:
    """Tear down ``scan_id``'s container and drop its cache entry.

    Best-effort: any error during ``client.delete`` is logged and
    swallowed. We never want a cleanup failure to prevent the next
    scan from starting; the worst case is a stranded container that
    Docker's normal reaping will catch on next ``docker prune``.
    """
    bundle = _SESSION_CACHE.pop(scan_id, None)
    if bundle is None:
        logger.debug("cleanup(%s): no cached session", scan_id)
        return

    proxy_backend = bundle.get("proxy_backend")
    if proxy_backend is not None:
        try:
            await proxy_backend.aclose()
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): proxy_backend.aclose() raised", scan_id, exc_info=True)

    client = bundle["client"]
    try:
        await client.delete(bundle["session"])
        logger.info("Cleaned up sandbox session for scan %s", scan_id)
    except Exception:
        logger.exception(
            "cleanup(%s): client.delete raised; container may need manual reaping",
            scan_id,
        )

    docker_client = getattr(client, "docker_client", None)
    if docker_client is not None:
        try:
            docker_client.close()
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): docker_client.close() raised", scan_id, exc_info=True)
