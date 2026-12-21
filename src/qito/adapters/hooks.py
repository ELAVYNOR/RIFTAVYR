"""Application-scoped dependency-injection registry. QITO never imports an application.

Inside ``application_scope(app)`` only that application's hooks are visible; outside any
scope the default ("*") hooks apply, so legacy direct callers keep working.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Awaitable, Callable, Iterator, Mapping

DEFAULT = "*"
_H: dict[str, dict[str, Any]] = {}
_APP: ContextVar[str | None] = ContextVar("qito_application", default=None)
_OVR: ContextVar[Mapping[str, int] | None] = ContextVar("qito_limits_override", default=None)


@contextmanager
def application_scope(app: str | None) -> Iterator[None]:
    token = _APP.set(app or None)
    try:
        yield
    finally:
        _APP.reset(token)


def current_app() -> str | None:
    return _APP.get()


@contextmanager
def limits_override(context_window: int | None = None, output_limit: int | None = None) -> Iterator[None]:
    ovr = {k: v for k, v in (("context_window", context_window), ("output_limit", output_limit)) if v}
    token = _OVR.set(ovr or None)
    try:
        yield
    finally:
        _OVR.reset(token)


def get_override() -> Mapping[str, int] | None:
    return _OVR.get()


def _set(name: str, fn: Any, app: str) -> None:
    bucket = _H.setdefault(app, {})
    if fn is None:
        bucket.pop(name, None)
    else:
        bucket[name] = fn


def _get(name: str) -> Any:
    return _H.get(_APP.get() or DEFAULT, {}).get(name)


def _call(name: str, *args: Any, default: Any = None) -> Any:
    fn = _get(name)
    if fn is None:
        return default
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001 - optional adapters must never break optimization
        return default


def set_limits_resolver(fn: Callable[[str], Mapping[str, Any] | None] | None, app: str = DEFAULT) -> None:
    _set("limits", fn, app)


def set_profile_resolver(fn: Callable[[str], Mapping[str, Any] | None] | None, app: str = DEFAULT) -> None:
    _set("profile", fn, app)


def set_compactor(fn: Callable[..., Awaitable[bool]] | None, app: str = DEFAULT) -> None:
    _set("compactor", fn, app)


def set_overflow_detector(fn: Callable[[BaseException], bool] | None, app: str = DEFAULT) -> None:
    _set("overflow", fn, app)


def set_live_bus_provider(fn: Callable[[], Any] | None, app: str = DEFAULT) -> None:
    _set("live", fn, app)


def set_price_resolver(fn: Callable[[str, int], float | None] | None, app: str = DEFAULT) -> None:
    _set("price", fn, app)


def resolve_limits(model: str) -> Mapping[str, Any] | None:
    return _call("limits", model)


def resolve_profile(model: str) -> Mapping[str, Any] | None:
    return _call("profile", model)


def get_compactor() -> Callable[..., Awaitable[bool]] | None:
    return _get("compactor")


def is_app_overflow(exc: BaseException) -> bool:
    return bool(_call("overflow", exc, default=False))


def get_live_bus() -> Any:
    return _call("live")


def resolve_price(model: str, input_tokens: int) -> float | None:
    return _call("price", model, input_tokens)
