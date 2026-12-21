"""Moved to ai_agent.models.provider_catalog. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.models import provider_catalog as _moved

sys.modules[__name__] = _moved
