"""Moved to ai_agent.engine.intelligence.task_budgeting. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.engine.intelligence import task_budgeting as _moved

sys.modules[__name__] = _moved
