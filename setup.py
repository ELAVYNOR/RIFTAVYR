"""Setuptools shim. All package metadata lives in pyproject.toml.

It only makes sure the egg-info output directory named in setup.cfg exists, so building or installing from
a checkout writes generated metadata under build/ instead of into src/.
"""
from pathlib import Path

from setuptools import setup

base = Path(__file__).resolve().parent
for part in ("build", "egg-info"):
    base = base / part
    if base.is_symlink():
        raise RuntimeError("Refusing linked metadata directory")
    base.mkdir(exist_ok=True)
setup()
