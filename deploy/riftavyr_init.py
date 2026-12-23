#!/usr/bin/env python3
"""Deployment-path alias for the canonical RIFTAVYR init wizard.

All logic now lives in scripts/ops.py riftavyr-init. This file exists only so
`deploy/riftavyr_init.py` keeps working for anyone already calling it directly;
it does not duplicate the wizard, so the two paths can never drift again.
"""
from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts"))

from ops import main  # noqa: E402  (import after sys.path fix-up, by design)

if __name__ == "__main__":
    raise SystemExit(main(["riftavyr-init", *sys.argv[1:]]))
