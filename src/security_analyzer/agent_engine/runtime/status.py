# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Startup phase reporting."""

from __future__ import annotations

from collections.abc import Callable

StatusSink = Callable[[str], None]
