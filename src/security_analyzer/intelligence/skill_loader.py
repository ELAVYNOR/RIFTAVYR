"""Moved to ai_agent.engine.intelligence.skill_loader. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.engine.intelligence import skill_loader as _moved

sys.modules[__name__] = _moved
