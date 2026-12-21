"""Moved to ai_agent.engine.intelligence.context_budget. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.engine.intelligence import context_budget as _moved

sys.modules[__name__] = _moved
