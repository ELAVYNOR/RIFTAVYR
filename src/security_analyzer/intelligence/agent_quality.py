"""Moved to ai_agent.engine.intelligence.agent_quality. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.engine.intelligence import agent_quality as _moved

sys.modules[__name__] = _moved
