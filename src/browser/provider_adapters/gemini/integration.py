from dataclasses import dataclass
from datetime import date

from browser.contracts.states import IntegrationStatus

REASON = "no approved subscription-backed third-party integration verified"


@dataclass(frozen=True, slots=True)
class IntegrationReport:
    application: str
    connection_mode: str
    status: IntegrationStatus
    reason: str
    checked_on: date
    recheck_after: date
    references: tuple[str, ...]


# Google's AI Ultra pilot (ends 2027-01-09) covers only named apps; this package is not one.
GEMINI_SUBSCRIPTION = IntegrationReport(
    application="gemini",
    connection_mode="subscription",
    status=IntegrationStatus.UNAVAILABLE,
    reason=REASON,
    checked_on=date(2026, 12, 16),
    recheck_after=date(2027, 1, 9),
    references=(
        "https://blog.google/innovation-and-ai/technology/developers-tools/"
        "google-ai-ultra-eligible-coding-agents/",
        "https://github.com/google-gemini/gemini-cli/blob/main/docs/resources/faq.md",
    ),
)
