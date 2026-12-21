"""Moved to ai_agent.models.capabilities. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.models import capabilities as _moved

sys.modules[__name__] = _moved
