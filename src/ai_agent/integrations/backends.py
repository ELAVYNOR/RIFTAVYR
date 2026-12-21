"""Internal execution backends the central API can dispatch to (interactive agent runtime)."""
from __future__ import annotations

import threading
from typing import Any, Awaitable, Callable, Mapping

from ai_agent.contracts.common import ProjectIdentity
from ai_agent.core.errors import InvalidRequestError, RegistryError

__all__ = ["Backend", "register_backend", "get_backend", "backend_names", "dispatch_backend", "AGENTS_SDK"]

Backend = Callable[..., Awaitable[Any]]
AGENTS_SDK = "agents_sdk"
_BACKENDS: dict[str, Backend] = {}
_LOCK = threading.RLock()


async def _agents_sdk(**kwargs: Any) -> Any:
    from ai_agent.engine.agent_engine.core.runner import run_riftavyr_agent_scan

    return await run_riftavyr_agent_scan(**kwargs)


def register_backend(name: str, backend: Backend, *, replace: bool = False) -> None:
    with _LOCK:
        if name in _BACKENDS and not replace:
            raise RegistryError(f"backend {name!r} already registered")
        _BACKENDS[name] = backend


def get_backend(name: str) -> Backend:
    with _LOCK:
        backend = _BACKENDS.get(name)
    if backend is None:
        raise InvalidRequestError(f"unknown AI Agent backend {name!r}")
    return backend


def backend_names() -> list[str]:
    with _LOCK:
        return sorted(_BACKENDS)


async def dispatch_backend(project: ProjectIdentity | str, name: str, **kwargs: Any) -> Any:
    identity = project if isinstance(project, ProjectIdentity) else ProjectIdentity(str(project))
    identity.validate()
    return await get_backend(name)(**kwargs)


register_backend(AGENTS_SDK, _agents_sdk)
