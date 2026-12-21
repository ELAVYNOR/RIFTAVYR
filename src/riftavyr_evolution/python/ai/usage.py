"""Moved to ai_agent.governance.ledger. Compatibility alias: both import paths return the same module."""
import sys

from ai_agent.governance import ledger as _moved

sys.modules[__name__] = _moved
