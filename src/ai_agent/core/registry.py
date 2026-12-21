"""Small thread-safe keyed registry shared by every AI Agent subsystem."""
from __future__ import annotations

import threading
from typing import Generic, Iterator, TypeVar

from ai_agent.core.errors import AIAgentError, RegistryError

T = TypeVar("T")


class Registry(Generic[T]):
    def __init__(self, kind: str) -> None:
        self.kind = kind
        self._items: dict[str, T] = {}
        self._lock = threading.RLock()

    def register(self, key: str, item: T, *, replace: bool = False) -> T:
        if not isinstance(key, str) or not key.strip():
            raise RegistryError(f"{self.kind} key must be a non-empty string")
        with self._lock:
            if key in self._items and not replace:
                raise RegistryError(f"{self.kind} {key!r} is already registered")
            self._items[key] = item
        return item

    def get(self, key: str) -> T | None:
        with self._lock:
            return self._items.get(key)

    def require(self, key: str, exc: type[AIAgentError] = RegistryError) -> T:
        item = self.get(key)
        if item is None:
            raise exc(f"{self.kind} {key!r} is not registered")
        return item

    def keys(self) -> list[str]:
        with self._lock:
            return list(self._items)

    def values(self) -> list[T]:
        with self._lock:
            return list(self._items.values())

    def __contains__(self, key: object) -> bool:
        with self._lock:
            return key in self._items

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def __iter__(self) -> Iterator[str]:
        return iter(self.keys())
