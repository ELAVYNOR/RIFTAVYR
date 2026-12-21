"""Compatibility-aware contract validation for Markdown security skills."""
from __future__ import annotations

REQUIRED_SECTIONS = (
    "purpose", "supported", "prerequisite", "required input", "methodology",
    "expected output", "evidence", "failure", "stop condition", "remediation",
)
STRICT_MARKER = "<!-- riftavyr-skill-contract: 1 -->"


def validate_skill(text: str) -> list[str]:
    """Return missing contract fields without rewriting legacy Markdown."""
    low = text.casefold()
    return [section for section in REQUIRED_SECTIONS if section not in low]


def validate_skill_contract(text: str) -> dict[str, object]:
    """Validate new versioned skills strictly; report legacy gaps without breaking them."""
    missing = validate_skill(text)
    strict = STRICT_MARKER in text.casefold()
    if strict and missing:
        status = "invalid"
    elif missing:
        status = "legacy_compatible"
    else:
        status = "valid"
    return {
        "status": status,
        "valid": status != "invalid",
        "strict_contract": strict,
        "missing_sections": missing,
        "reason": (
            "versioned skill is missing required contract sections"
            if status == "invalid"
            else "legacy Markdown retained; missing contract sections are reported for migration"
            if status == "legacy_compatible"
            else ""
        ),
    }
