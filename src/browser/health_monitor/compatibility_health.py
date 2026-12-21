from browser.contracts.errors import CompatibilityError


class CompatibilityHealth:
    """An adapter that no longer matches its application stays stopped until restart."""

    def __init__(self) -> None:
        self._failed: dict[str, str] = {}

    def mark_failed(self, provider: str, reason: str) -> None:
        self._failed[provider] = reason

    def failure(self, provider: str) -> str | None:
        return self._failed.get(provider)

    def check(self, provider: str) -> None:
        reason = self._failed.get(provider)
        if reason is not None:
            raise CompatibilityError(f"{provider} is incompatible: {reason}")
