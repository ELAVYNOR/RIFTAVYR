import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class QueueState:
    running: int


class RequestQueue:
    """Tracks running requests per provider so shutdown can drain them. No caps."""

    def __init__(self) -> None:
        self._running: dict[str, int] = {}

    def state(self, provider: str) -> QueueState:
        return QueueState(self._running.get(provider, 0))

    @property
    def total(self) -> int:
        return sum(self._running.values())

    @asynccontextmanager
    async def slot(self, provider: str) -> AsyncIterator[None]:
        await asyncio.sleep(0)
        self._running[provider] = self._running.get(provider, 0) + 1
        try:
            yield
        finally:
            self._running[provider] -= 1
