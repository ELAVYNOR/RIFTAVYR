import time
from collections.abc import Callable

from browser.contracts.errors import AuthenticationRequired


class ProviderGate:
    """Per-provider rate-limit cooldown and pause-for-user-action."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._until: dict[str, float] = {}
        self._paused: dict[str, str] = {}

    def cool_down(self, provider: str, seconds: float) -> None:
        until = self._clock() + seconds
        self._until[provider] = max(until, self._until.get(provider, 0.0))

    def remaining(self, provider: str) -> float:
        return max(0.0, self._until.get(provider, 0.0) - self._clock())

    def pause(self, provider: str, reason: str) -> None:
        self._paused[provider] = reason

    def resume(self, provider: str) -> None:
        self._paused.pop(provider, None)

    def blocked_reason(self, provider: str) -> str | None:
        return self._paused.get(provider)

    def check(self, provider: str) -> None:
        reason = self._paused.get(provider)
        if reason is not None:
            raise AuthenticationRequired(f"{provider} is paused: {reason}; call connect()")
