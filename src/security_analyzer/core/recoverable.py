"""Named exception groups, so call sites say what can fail instead of `Exception`."""
from __future__ import annotations

import json
import sqlite3

import requests

from security_analyzer.core.exceptions import ScopeViolationError

# Reading / hashing / writing a workspace artifact.
IO_ERRORS: tuple[type[BaseException], ...] = (OSError, ValueError, json.JSONDecodeError)

# One governed HTTP replay (scope check + network + response handling).
REPLAY_ERRORS: tuple[type[BaseException], ...] = (
    ScopeViolationError, PermissionError, requests.RequestException, OSError, ValueError, KeyError,
)

# Evidence / inventory store (sqlite-backed) operations and bad record shapes.
STORE_ERRORS: tuple[type[BaseException], ...] = (
    sqlite3.Error, OSError, ValueError, KeyError, TypeError,
)

# Durability metadata (checkpoints, manifests, lineage) must never abort a scan.
DURABILITY_ERRORS: tuple[type[BaseException], ...] = IO_ERRORS + (KeyError, TypeError)
