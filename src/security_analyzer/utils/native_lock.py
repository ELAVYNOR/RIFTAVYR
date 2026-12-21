"""Compatibility imports for the shared native process-lock implementation."""
from security_analyzer.core.installer.native_lock import lock_fd, unlock_fd, windows_process_alive

__all__ = ["lock_fd", "unlock_fd", "windows_process_alive"]
