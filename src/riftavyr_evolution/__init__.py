"""RIFTAVYR Evolution package.

Evolution modules import each other as top-level packages (`ai`, `integrations`, ...). Importing
this package makes them resolvable from an installed distribution; it is the only place that does.
"""
import sys
from pathlib import Path

_PYTHON = str(Path(__file__).resolve().parent / "python")
if _PYTHON not in sys.path:
    sys.path.append(_PYTHON)
