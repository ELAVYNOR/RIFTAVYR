"""Runtime binding for project capabilities (scanners, scope, evidence) used by the engine.

AI Agent never imports a project. Modules migrated into ai_agent.engine resolve locally first;
everything else is resolved through the resolver a project binds.
"""
from __future__ import annotations

import importlib
import importlib.util
from types import ModuleType
from typing import Any, Callable

__all__ = ["HostNotBoundError", "bind", "load", "module", "project_name", "qito_controller"]

Resolver = Callable[[str], ModuleType]
_resolver: Resolver | None = None
_project_name = ""
_qito_factory: Callable[[], Any] | None = None


class HostNotBoundError(ImportError):
    pass


def bind(resolver: Resolver, *, project: str = "", qito: Callable[[], Any] | None = None) -> None:
    """Bind a project: its resolver, application identity and optional QITO controller."""
    global _resolver, _project_name, _qito_factory
    _resolver, _project_name, _qito_factory = resolver, project, qito


def project_name() -> str:
    return _project_name


def qito_controller() -> Any | None:
    return _qito_factory() if _qito_factory is not None else None


def _local(module: str) -> ModuleType | None:
    if not (module == "agent_engine" or module.startswith("agent_engine.")):
        return None
    target = f"ai_agent.engine.{module}"
    try:
        if importlib.util.find_spec(target) is None:
            return None
    except (ImportError, ValueError):
        return None
    return importlib.import_module(target)


def _project(module: str) -> ModuleType:
    if _resolver is None:
        raise HostNotBoundError(f"no project is bound; cannot load {module or '<root>'}")
    return _resolver(module)


def module(name: str) -> ModuleType:
    return _local(name) or _project(name)


def load(module: str, name: str) -> Any:
    """Equivalent of ``from <module> import <name>``: ai_agent first, then the bound project."""
    local = _local(module)
    if local is not None and hasattr(local, name):
        return getattr(local, name)
    sub = _local(f"{module}.{name}" if module else name)
    if sub is not None:
        return sub
    owner = _project(module)
    try:
        return getattr(owner, name)
    except AttributeError:
        return _project(f"{module}.{name}" if module else name)
