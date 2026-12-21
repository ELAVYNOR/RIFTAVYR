"""Single-source assessment-mode parsing for RIFTAVYR runtime boundaries."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from security_analyzer.core.exceptions import ConfigurationError

VALID_ASSESSMENT_MODES = frozenset({"active", "inactive"})
DEFAULT_ASSESSMENT_MODE = "active"


def get_assessment_mode(config: Mapping[str, Any] | None) -> str:
    """Return the validated assessment mode; missing configuration defaults safe."""
    if config is None:
        return DEFAULT_ASSESSMENT_MODE
    if not isinstance(config, Mapping):
        raise ConfigurationError("settings must be a mapping when reading assessment.mode")
    assessment = config.get("assessment", {})
    if not isinstance(assessment, Mapping):
        raise ConfigurationError("settings.assessment must be a mapping")
    mode = assessment.get("mode", DEFAULT_ASSESSMENT_MODE)
    if not isinstance(mode, str) or mode not in VALID_ASSESSMENT_MODES:
        raise ConfigurationError("assessment.mode must be 'active' or 'inactive'")
    return mode


def safe_mode_enabled(config: Mapping[str, Any] | None) -> bool:
    """True only when the authoritative assessment mode is active."""
    return get_assessment_mode(config) == "active"
