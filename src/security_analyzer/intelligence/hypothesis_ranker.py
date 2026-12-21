"""Moved to ai_agent.engine.intelligence.hypothesis_ranker. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.engine.intelligence import hypothesis_ranker as _moved

sys.modules[__name__] = _moved
