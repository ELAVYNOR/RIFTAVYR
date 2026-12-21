"""One background event loop that lets synchronous callers use the asynchronous AI Agent safely."""
from __future__ import annotations

import asyncio
import atexit
import concurrent.futures
import logging
import threading
from typing import Any, Coroutine, TypeVar

__all__ = ["SyncBridge", "run_sync", "default_bridge"]

T = TypeVar("T")


class SyncBridge:
    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def _ensure(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is None or self._loop.is_closed() or self._thread is None or not self._thread.is_alive():
                loop = asyncio.new_event_loop()
                ready = threading.Event()

                def runner() -> None:
                    asyncio.set_event_loop(loop)
                    ready.set()
                    loop.run_forever()

                thread = threading.Thread(target=runner, name="ai-agent-sync-bridge", daemon=True)
                thread.start()
                ready.wait()
                self._loop, self._thread = loop, thread
            return self._loop

    def submit(self, coro: Coroutine[Any, Any, T]) -> "concurrent.futures.Future[T]":
        """Schedule on the bridge loop without blocking; cancelling the future cancels the task."""
        return asyncio.run_coroutine_threadsafe(coro, self._ensure())

    def run(self, coro: Coroutine[Any, Any, T], timeout: float | None = None) -> T:
        loop = self._ensure()
        if threading.current_thread() is self._thread:
            coro.close()
            raise RuntimeError("run_sync cannot be called from the AI Agent bridge loop; await the coroutine instead")
        future = asyncio.run_coroutine_threadsafe(coro, loop)  # context variables are copied to the loop
        try:
            return future.result(timeout)
        except concurrent.futures.TimeoutError as exc:
            future.cancel()
            raise TimeoutError("AI Agent request timed out") from exc
        except BaseException:
            future.cancel()
            raise

    def close(self) -> None:
        with self._lock:
            loop, thread, self._loop, self._thread = self._loop, self._thread, None, None
        if loop is not None and not loop.is_closed():
            async def _drain() -> None:
                current = asyncio.current_task()
                pending = [t for t in asyncio.all_tasks() if t is not current]
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                await loop.shutdown_asyncgens()

            if thread is not None and thread.is_alive() and threading.current_thread() is not thread:
                try:
                    asyncio.run_coroutine_threadsafe(_drain(), loop).result(timeout=5)
                except (concurrent.futures.TimeoutError, concurrent.futures.CancelledError, RuntimeError) as exc:
                    logging.getLogger(__name__).warning("AI Agent bridge drain incomplete: %s", type(exc).__name__)
            loop.call_soon_threadsafe(loop.stop)
            if thread is not None and threading.current_thread() is not thread:
                thread.join(timeout=5)
            if not loop.is_running():
                loop.close()


_DEFAULT = SyncBridge()
atexit.register(_DEFAULT.close)


def default_bridge() -> SyncBridge:
    return _DEFAULT


def run_sync(coro: Coroutine[Any, Any, T], timeout: float | None = None) -> T:
    return _DEFAULT.run(coro, timeout)
