"""Moved to ai_agent.engine.agents.budget_pause. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.engine.agents import budget_pause as _moved

sys.modules[__name__] = _moved
