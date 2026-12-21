"""Moved to qito.governance. Compatibility alias: both import paths return the same module."""
import sys

from qito import governance as _moved

sys.modules[__name__] = _moved
