"""Application adapter interface: apps inject behavior; QITO imports nothing from them."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

from ..contracts import TaskType
from . import hooks


@dataclass(frozen=True)
class ApplicationAdapter:
    name: str
    task_map: Mapping[str, TaskType] = field(default_factory=dict)
    limits: Callable[[str], Mapping[str, Any] | None] | None = None      # provider capability interface
    profile: Callable[[str], Mapping[str, Any] | None] | None = None     # static capability profile
    compactor: Callable[..., Awaitable[bool]] | None = None
    overflow_detector: Callable[[BaseException], bool] | None = None
    live_bus: Callable[[], Any] | None = None                            # event integration
    price: Callable[[str, int], float | None] | None = None              # optional pricing

    def classify_task(self, task: Any) -> TaskType:
        if isinstance(task, TaskType):
            return task
        key = str(task or "").strip().lower()
        if key in self.task_map:
            return TaskType(self.task_map[key])
        try:
            return TaskType(key)
        except ValueError:
            return TaskType.GENERAL


_ADAPTERS: dict[str, ApplicationAdapter] = {}


def register_adapter(adapter: ApplicationAdapter, *, default: bool = False) -> None:
    """Register under its own name; ``default=True`` also serves unscoped legacy callers."""
    if _ADAPTERS.get(adapter.name) is adapter and not default:
        return
    _ADAPTERS[adapter.name] = adapter
    for app in ((adapter.name, hooks.DEFAULT) if default else (adapter.name,)):
        hooks.set_limits_resolver(adapter.limits, app)
        hooks.set_profile_resolver(adapter.profile, app)
        hooks.set_compactor(adapter.compactor, app)
        hooks.set_overflow_detector(adapter.overflow_detector, app)
        hooks.set_live_bus_provider(adapter.live_bus, app)
        hooks.set_price_resolver(adapter.price, app)


def get_adapter(name: str) -> ApplicationAdapter | None:
    return _ADAPTERS.get(name)
