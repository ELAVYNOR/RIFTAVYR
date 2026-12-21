"""Moved to ai_agent.models.price_overrides. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.models import price_overrides as _moved

sys.modules[__name__] = _moved
