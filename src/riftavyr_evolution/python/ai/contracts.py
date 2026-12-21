"""Moved to ai_agent.contracts.model_io. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.contracts import model_io as _moved

sys.modules[__name__] = _moved
