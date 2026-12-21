import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from browser.contracts.errors import ProviderUnavailable, RateLimited


def parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    text = value.strip()
    if text.isdigit():
        return float(text)
    try:
        moment = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return max(0.0, (moment - datetime.now(UTC)).total_seconds())


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_attempts: int = 3
    base_seconds: float = 1.0
    max_seconds: float = 60.0
    jitter: Callable[[float, float], float] = random.uniform

    def should_retry(self, error: BaseException, attempt: int) -> bool:
        if attempt >= self.max_attempts:
            return False
        return isinstance(error, (RateLimited, ProviderUnavailable)) and error.retryable

    def delay(self, attempt: int, retry_after: float | None = None) -> float:
        backoff = self.jitter(0.0, min(self.max_seconds, self.base_seconds * 2 ** (attempt - 1)))
        return backoff if retry_after is None else max(retry_after, backoff)
