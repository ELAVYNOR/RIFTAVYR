"""Moved to ai_agent.integrations.qito.context_diet. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.integrations.qito import context_diet as _moved

sys.modules[__name__] = _moved
