"""Moved to ai_agent.engine.evolution.schema."""
import sys

import ai  # noqa: F401

from ai_agent.engine.evolution import schema as _moved

sys.modules[__name__] = _moved
