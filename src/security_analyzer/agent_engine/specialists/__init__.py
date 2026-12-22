"""Security Analyzer's project-specific specialist adapters.

The coordinator, registry and execution entry point are owned by AI Agent. Their legacy
names resolve here to the same objects, loaded on first use to avoid import cycles.
"""
from __future__ import annotations

import importlib

from security_analyzer.agent_engine.specialists.stage_hook import maybe_run_specialists
from security_analyzer.ai.triage import SpecialistUnavailable, make_ai_runner

_CENTRAL = "ai_agent.engine.agent_engine.specialists."
_MOVED = {"SpecialistCoordinator": "coordinator", "run_specialists": "coordinator", "default_registry": "registry"}

__all__ = ["SpecialistUnavailable", "make_ai_runner", "maybe_run_specialists", *_MOVED]


def __getattr__(name: str) -> object:
    if name not in _MOVED:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(importlib.import_module(_CENTRAL + _MOVED[name]), name)
