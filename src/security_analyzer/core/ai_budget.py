"""Moved to ai_agent.governance.ai_budget. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.governance import ai_budget as _moved

sys.modules[__name__] = _moved
