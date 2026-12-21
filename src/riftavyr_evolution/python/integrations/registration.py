"""RIFTAVYR Evolution capabilities registered with AI Agent."""
from __future__ import annotations

import threading
from typing import Any, Mapping

from ai_agent.api import register_project
from ai_agent.contracts.project import ProjectCapabilities, ProjectRegistration

PROJECT = "riftavyr_evolution"
_LOCK = threading.RLock()


class _TelemetryAdapter:
    def emit(self, event: str, fields: Mapping[str, Any]) -> None:
        import logging

        logging.getLogger("riftavyr_evolution.ai_telemetry").info("%s %r", event, dict(fields))


def build_capabilities() -> ProjectCapabilities:
    # Evolution has no shared monetary-budget API in this tree. Its existing
    # per-operation limits remain project-owned; do not claim a fake allocation.
    from qito import EVOLUTION_ADAPTER

    return ProjectCapabilities(telemetry=_TelemetryAdapter(), qito_adapter=EVOLUTION_ADAPTER)


def ensure_registered() -> None:
    with _LOCK:
        register_project(ProjectRegistration(project=PROJECT, capabilities=build_capabilities()))


def reset_for_tests() -> None:
    """Kept as a stable helper for isolated registration tests."""
    return None
