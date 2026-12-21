"""Moved to ai_agent.models.pricing. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.models import pricing as _moved

sys.modules[__name__] = _moved
