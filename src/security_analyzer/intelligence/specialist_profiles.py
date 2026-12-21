"""Moved to ai_agent.planning.specialist_profiles. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.planning import specialist_profiles as _moved

sys.modules[__name__] = _moved
