# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Local web viewer for RIFTAVYR Agent runs.

Serves a prebuilt single-page app that renders a run (live or finished) read
directly from the run's on-disk files. No cloud dependency, no file picker.
"""

from __future__ import annotations

from security_analyzer.agent_engine.interface.viewer.server import serve

__all__ = ["serve"]
