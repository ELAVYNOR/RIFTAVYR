"""Context-overflow detection shared by QITO and Agent Engine."""
from __future__ import annotations

import re

# Provider SDKs do not expose one common exception type. Match known provider
# codes/messages in addition to RIFTAVYR's canonical detector.
_OVERFLOW_PATTERNS = (
    re.compile(r"\bcontext_length_exceeded\b", re.IGNORECASE),
    re.compile(r"\bmax(?:imum)?_?context_?(?:length|window)\b", re.IGNORECASE),
    re.compile(r"context.{0,40}(?:length|window|limit|token)", re.IGNORECASE),
    re.compile(r"(?:length|window|token).{0,40}(?:context|exceed|limit)", re.IGNORECASE),
    re.compile(r"too many tokens", re.IGNORECASE),
    re.compile(r"prompt is too long", re.IGNORECASE),
)


def is_overflow(exc: BaseException) -> bool:
    """Recognize context overflow across SDK exceptions and plain exceptions."""
    text = " ".join(
        str(value) for value in (
            exc,
            getattr(exc, "code", None),
            getattr(exc, "type", None),
            getattr(exc, "body", None),
            getattr(exc, "message", None),
        ) if value is not None
    )
    if any(pattern.search(text) for pattern in _OVERFLOW_PATTERNS):
        return True

    from ..adapters import is_app_overflow
    return is_app_overflow(exc)
