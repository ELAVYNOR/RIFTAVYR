# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Launch the interactive terminal interface."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import argparse


logger = logging.getLogger(__name__)


class InteractiveSetupUnavailableError(RuntimeError):
    """Raised when the interactive TUI cannot be launched."""


class InteractiveInterfaceExitedError(RuntimeError):
    """Raised when the TUI process dies after it was up (no terminal, killed)."""


async def run_tui(args: argparse.Namespace) -> None:
    """Interactive Go TUI launch is disabled; use the headless CLI."""
    raise InteractiveSetupUnavailableError(
        "The interactive Go TUI is disabled. Supply a target and run with --non-interactive."
    )


__all__ = [
    "InteractiveInterfaceExitedError",
    "InteractiveSetupUnavailableError",
    "run_tui",
]
