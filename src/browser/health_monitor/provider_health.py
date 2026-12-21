from dataclasses import dataclass
from datetime import UTC, datetime


@dataclass(frozen=True, slots=True)
class HealthSnapshot:
    consecutive_failures: int = 0
    last_error_code: str | None = None
    last_success_at: datetime | None = None
    last_failure_at: datetime | None = None


class ProviderHealthMonitor:
    def __init__(self) -> None:
        self._items: dict[str, HealthSnapshot] = {}

    def snapshot(self, provider: str) -> HealthSnapshot:
        return self._items.get(provider, HealthSnapshot())

    def success(self, provider: str) -> None:
        previous = self.snapshot(provider)
        self._items[provider] = HealthSnapshot(
            last_success_at=datetime.now(UTC), last_failure_at=previous.last_failure_at
        )

    def failure(self, provider: str, code: str) -> None:
        previous = self.snapshot(provider)
        self._items[provider] = HealthSnapshot(
            previous.consecutive_failures + 1,
            code,
            previous.last_success_at,
            datetime.now(UTC),
        )
