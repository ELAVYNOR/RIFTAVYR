"""Moved to ai_agent.engine.evolution.guard."""
import sys

import ai  # noqa: F401

from ai_agent.engine.evolution import guard as _moved

sys.modules[__name__] = _moved
