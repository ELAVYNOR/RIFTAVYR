"""Moved to ai_agent.planning.task_decomposer. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.planning import task_decomposer as _moved

sys.modules[__name__] = _moved
