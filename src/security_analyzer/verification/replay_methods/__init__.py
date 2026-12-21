"""Registry of safe replay methods by vulnerability class (Step 3.3).

Extends poc_replayer.py from ~7 confirmable classes to the full set listed
in the plan. Each entry defines its confirmed/refuted/inconclusive rule and
the control it uses; all of them reuse verification_toolbox.py's primitives
under the hood so scope and approval checks are identical everywhere.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from security_analyzer.verification.verification_toolbox import VerificationOutcome


@dataclass(frozen=True, slots=True)
class ReplayMethodSpec:
    category: str
    run: Callable[..., VerificationOutcome]
    control_description: str


REGISTERED_CLASSES: tuple[str, ...] = (
    "reflected_xss", "stored_xss", "sql_injection", "nosql_injection", "ssrf",
    "open_redirect", "mass_assignment", "jwt_flaws", "session_fixation",
    "csrf", "path_traversal", "race_condition", "workflow_step_skipping", "idor_bola",
)

_REGISTRY: dict[str, ReplayMethodSpec] = {}
_BUILTINS_LOADED = False


def _load_builtins() -> None:
    global _BUILTINS_LOADED
    if _BUILTINS_LOADED:
        return
    from security_analyzer.verification.replay_methods import injection_and_misc, jwt_ssrf, xss  # noqa: F401

    _BUILTINS_LOADED = True


def register(spec: ReplayMethodSpec) -> None:
    _REGISTRY[spec.category] = spec


def get(category: str) -> ReplayMethodSpec | None:
    _load_builtins()
    return _REGISTRY.get(category)


def registered_class_count() -> int:
    """Step 3.3 'done when': at least 12 classes can reach 'confirmed'."""
    _load_builtins()
    return len(_REGISTRY)
