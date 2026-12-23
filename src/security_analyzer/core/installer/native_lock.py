"""Cross-platform process locks; POSIX behavior remains flock-compatible."""
from __future__ import annotations

import errno
import os
import sys
import time
from collections.abc import Callable
from typing import Any, cast


def lock_fd(fd: int, *, blocking: bool = True) -> None:
    if sys.platform != "win32":
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        return
    import msvcrt

    position = os.lseek(fd, 0, os.SEEK_CUR)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        while True:
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError as exc:
                if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                    raise
                if not blocking:
                    raise BlockingIOError(errno.EAGAIN, "File lock is held") from exc
                time.sleep(0.05)
    finally:
        os.lseek(fd, position, os.SEEK_SET)


def unlock_fd(fd: int) -> None:
    if sys.platform != "win32":
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)
        return
    import msvcrt

    position = os.lseek(fd, 0, os.SEEK_CUR)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.lseek(fd, position, os.SEEK_SET)


def windows_process_alive(pid: int) -> bool:
    """Query liveness without sending a signal or requesting termination rights."""
    import ctypes
    from ctypes import wintypes

    win_dll = cast(Callable[..., Any], ctypes.WinDLL)  # type: ignore[attr-defined]
    kernel = win_dll("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    # SYNCHRONIZE only: no rights to alter or terminate the process.
    handle = kernel.OpenProcess(0x00100000, False, pid)
    if not handle:
        # ERROR_INVALID_PARAMETER is Windows' response for a nonexistent PID.
        # Access denied or an unknown error must not clear an active claim.
        get_last_error = cast(Callable[[], int], ctypes.get_last_error)  # type: ignore[attr-defined]
        return get_last_error() != 87
    try:
        # WAIT_OBJECT_0 means the process has exited. Unknown statuses are
        # conservatively treated as alive.
        return kernel.WaitForSingleObject(handle, 0) != 0
    finally:
        kernel.CloseHandle(handle)
