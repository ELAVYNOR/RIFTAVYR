"""Moved to ai_agent.engine.agent_runtime.contracts. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.engine.agent_runtime import contracts as _moved

sys.modules[__name__] = _moved
