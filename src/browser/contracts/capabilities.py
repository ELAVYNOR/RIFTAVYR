from dataclasses import dataclass
from enum import StrEnum


class CapabilitySupport(StrEnum):
    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    UNKNOWN = "unknown"


CAPABILITY_NAMES: tuple[str, ...] = (
    "text_generation",
    "streaming",
    "structured_output",
    "attachments",
    "conversation_continuation",
    "usage_reporting",
    "cancellation",
    "tool_calling",
)


@dataclass(frozen=True, slots=True)
class CapabilityDeclaration:
    name: str
    support: CapabilitySupport
    evidence: str | None = None
    verified_at: str | None = None
    verified_version: str | None = None
