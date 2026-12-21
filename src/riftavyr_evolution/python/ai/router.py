"""Backward-compatible Evolution router import."""

import sys

from integrations import sync_router

sys.modules[__name__] = sync_router
