"""Stable public interface of AI Agent. Projects use this module (or a client built on it) only."""
from __future__ import annotations

import asyncio
import threading
from typing import Any, Callable, Mapping

from ai_agent.contracts.common import (AIRequest, AIResponse, Budget, ContextRef, ModelPreference, ProjectIdentity,
                                       StatusRecord, TaskType)
from ai_agent.contracts.project import ProjectRegistration
from ai_agent.core.errors import *  # noqa: F401,F403
from ai_agent.core.errors import LifecycleError
from ai_agent.integrations.backends import AGENTS_SDK, backend_names, dispatch_backend, register_backend
from ai_agent.integrations.completion import (ConnectionSpec, TextCompletion, base_url_from_endpoint, complete_text,
                                              complete_text_sync)
from ai_agent.integrations.connection import complete_with_connection
from ai_agent.integrations.sync_bridge import default_bridge, run_sync
from ai_agent.main import AIAgentApp

__all__ = [
    "initialize", "shutdown", "get_app", "register_project", "execute_task", "execute_agent", "execute_specialist",
    "reason", "plan", "generate_structured", "triage", "final_review", "remediate", "probe_providers", "get_status", "cancel",
    "get_usage", "complete_with_connection", "run_interactive", "register_backend", "backend_names", "execute_task_sync", "lease_app", "AppLease",
    "complete_text", "complete_text_sync", "base_url_from_endpoint", "ConnectionSpec", "TextCompletion", "AGENTS_SDK", "AIRequest", "AIResponse", "ProjectIdentity", "TaskType", "Budget", "ContextRef", "ModelPreference",
    "ProjectRegistration", "StatusRecord",
]

_app: AIAgentApp | None = None
_lock = asyncio.Lock()
_pending_projects: dict[str, ProjectRegistration] = {}
_registration_lock = threading.RLock()


def _register_pending(target: AIAgentApp) -> None:
    with _registration_lock:
        registrations = tuple(_pending_projects.values())
    for registration in registrations:
        target.register_project(registration, replace=True)


class _Shared:
    """One application per distinct configuration, shared by every lease on it."""

    def __init__(self) -> None:
        self.app: AIAgentApp | None = None
        self.resources: Any = None
        self.refs = 0
        self.lock = threading.Lock()


_shared: dict[str, _Shared] = {}
_shared_lock = threading.RLock()  # guards dict/refcount only; never held across start or stop


class AppLease:
    """Reference to a centrally owned application. The last release stops it."""

    def __init__(self, key: str, entry: _Shared) -> None:
        self._key, self._entry, self._released = key, entry, False

    @property
    def app(self) -> AIAgentApp:
        if self._released or self._entry.app is None:
            raise LifecycleError("application lease has been released")
        return self._entry.app

    @property
    def resources(self) -> Any:
        return self._entry.resources

    def release(self, *, wait: bool = True) -> None:
        with _shared_lock:
            if self._released:
                return
            self._released = True
            self._entry.refs -= 1
            if self._entry.refs > 0:
                return
            if _shared.get(self._key) is self._entry:
                del _shared[self._key]
            app = self._entry.app
        if app is None:
            return
        if wait:
            default_bridge().run(app.stop())
        else:  # safe from finalizers, including ones running on the bridge thread
            default_bridge().submit(app.stop())


def lease_app(key: str, build: Callable[[], tuple[Any, Mapping[str, Any], Any]]) -> AppLease:
    """Lease the application for `key`, starting it once on the sync bridge loop.

    `build` returns (config, app keyword arguments, resources shared with every lease).
    Requests on a leased application must run on the sync bridge loop.
    """
    with _shared_lock:
        entry = _shared.setdefault(key, _Shared())
        entry.refs += 1
    lease = AppLease(key, entry)
    try:
        with entry.lock:
            if entry.app is None:
                config, kwargs, resources = build()
                app = default_bridge().run(AIAgentApp(config, **kwargs).start())
                entry.resources, entry.app = resources, app
                _register_pending(app)
    except BaseException:
        lease.release(wait=False)
        raise
    return lease


def get_app() -> AIAgentApp:
    if _app is None or not _app.ready:
        raise LifecycleError("AI Agent is not initialized; call ai_agent.api.initialize() first")
    return _app


async def initialize(config: Any = None, **kwargs: Any) -> AIAgentApp:
    global _app
    async with _lock:
        if _app is not None and _app.ready:
            return _app
        _app = await AIAgentApp(config, **kwargs).start()
        _register_pending(_app)
        return _app


async def shutdown() -> None:
    global _app
    async with _lock:
        app, _app = _app, None
    if app is not None:
        await app.stop()


def register_project(registration: ProjectRegistration, *, app: AIAgentApp | None = None) -> None:
    if app is not None:
        app.register_project(registration, replace=True)
        return
    with _registration_lock:
        _pending_projects[registration.project] = registration
        targets = [_app]
    with _shared_lock:
        targets.extend(entry.app for entry in _shared.values())
    for target in targets:
        if target is not None and target.ready:
            target.register_project(registration, replace=True)


def _project(value: ProjectIdentity | str) -> ProjectIdentity:
    return value if isinstance(value, ProjectIdentity) else ProjectIdentity(str(value))


async def execute_task(request: AIRequest, *, app: AIAgentApp | None = None) -> AIResponse:
    return await (app or get_app()).execute(request)


async def _submit(task: TaskType, project: ProjectIdentity | str, app: AIAgentApp | None, **fields: Any) -> AIResponse:
    return await execute_task(AIRequest(project=_project(project), task_type=task, **fields), app=app)


async def execute_agent(project: ProjectIdentity | str, agent_id: str, *, app: AIAgentApp | None = None, **fields: Any) -> AIResponse:
    return await _submit(TaskType.AGENT, project, app, agent_id=agent_id, **fields)


async def execute_specialist(project: ProjectIdentity | str, agent_id: str, *, app: AIAgentApp | None = None, **fields: Any) -> AIResponse:
    return await _submit(TaskType.SPECIALIST, project, app, agent_id=agent_id, **fields)


async def reason(project: ProjectIdentity | str, prompt: str, *, app: AIAgentApp | None = None, **fields: Any) -> AIResponse:
    return await _submit(TaskType.REASONING, project, app, prompt=prompt, **fields)


async def plan(project: ProjectIdentity | str, prompt: str, *, app: AIAgentApp | None = None, **fields: Any) -> AIResponse:
    return await _submit(TaskType.PLANNING, project, app, prompt=prompt, **fields)


async def generate_structured(project: ProjectIdentity | str, prompt: str, output_schema: Mapping[str, Any], *,
                              app: AIAgentApp | None = None, **fields: Any) -> AIResponse:
    return await _submit(TaskType.STRUCTURED, project, app, prompt=prompt, output_schema=output_schema, **fields)


async def triage(project: ProjectIdentity | str, prompt: str, *, app: AIAgentApp | None = None, **fields: Any) -> AIResponse:
    return await _submit(TaskType.TRIAGE, project, app, prompt=prompt, **fields)


async def final_review(project: ProjectIdentity | str, prompt: str, *, app: AIAgentApp | None = None, **fields: Any) -> AIResponse:
    return await _submit(TaskType.FINAL_REVIEW, project, app, prompt=prompt, **fields)


async def remediate(project: ProjectIdentity | str, prompt: str, *, app: AIAgentApp | None = None, **fields: Any) -> AIResponse:
    return await _submit(TaskType.REMEDIATION, project, app, prompt=prompt, **fields)


async def probe_providers(*, app: AIAgentApp | None = None) -> dict[str, Any]:
    target = app or get_app()
    return {"healthy": await target.providers.health(), "unavailable": dict(target.providers.unavailable)}


def get_status(request_id: str, *, app: AIAgentApp | None = None) -> StatusRecord | None:
    return (app or get_app()).status(request_id)


def cancel(request_id: str, *, project: str, app: AIAgentApp | None = None) -> bool:
    """Cancel an in-flight request owned by this project."""
    return (app or get_app()).cancel(request_id, project=project)


def get_usage(*, app: AIAgentApp | None = None, project: str | None = None, run_id: str | None = None,
              request_id: str | None = None, task_type: TaskType | None = None) -> dict[str, Any]:
    target = app or get_app()
    assert target.usage is not None
    return target.usage.summary(project=project, run_id=run_id, request_id=request_id, task_type=task_type)


async def run_interactive(project: ProjectIdentity | str, *, backend: str = AGENTS_SDK, **kwargs: Any) -> Any:
    """Dispatch interactive/streaming agent execution to a registered internal backend."""
    return await dispatch_backend(project, backend, **kwargs)


def execute_task_sync(request: AIRequest, *, app: AIAgentApp | None = None, timeout: float | None = None) -> AIResponse:
    """Blocking adapter for synchronous callers; never creates a second application."""
    return run_sync(execute_task(request, app=app), timeout)
