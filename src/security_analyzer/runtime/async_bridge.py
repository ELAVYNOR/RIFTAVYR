"""Run an async gateway call from sync or async callers (single shared helper)."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor


def run_coro_sync(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


__all__ = ["run_coro_sync"]
