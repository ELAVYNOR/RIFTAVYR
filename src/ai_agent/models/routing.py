"""The canonical model ranking decision used by the async and sync routers."""
from __future__ import annotations

from typing import Callable, Iterable, TypeVar

__all__ = ["rank"]

T = TypeVar("T")


def rank(items: Iterable[T], *, complexity: str, quality: Callable[[T], int], cost: Callable[[T], float],
         local: Callable[[T], bool], offline: Callable[[T], bool] = lambda item: False) -> list[T]:
    """Rank models without preferring lower-quality models at equal cost."""
    pool = list(items)
    if complexity == "low":
        return sorted(pool, key=lambda i: (cost(i), not local(i), -quality(i)))
    real = sorted((i for i in pool if not offline(i)), key=lambda i: (-quality(i), cost(i)))
    return real + [i for i in pool if offline(i)]
