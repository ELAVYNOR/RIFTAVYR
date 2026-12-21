"""Moved to ai_agent.verification.response. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.verification import response as _moved

sys.modules[__name__] = _moved
