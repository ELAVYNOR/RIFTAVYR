from browser.contracts.errors import (
    AuthenticationRequired,
    ExecutionUnknown,
    PolicyBlocked,
    ProviderError,
    ProviderUnavailable,
    RateLimited,
)
from browser.scheduler.retry_policy import parse_retry_after


def map_error(status: int, code: str | None, retry_after: str | None = None) -> ProviderError:
    """Only the status and machine code are kept; response text is never echoed."""
    detail = f"ChatGPT request failed (status={status}, code={code or 'unknown'})"
    if status == 429 or code == "subscription_sharing_usage_limit_exceeded":
        return RateLimited(
            detail + "; see https://chatgpt.com/settings/usage",
            retry_after=parse_retry_after(retry_after),
            retryable=code != "subscription_sharing_usage_limit_exceeded",
        )
    if status == 401:
        return AuthenticationRequired(detail)
    if status == 403:
        return PolicyBlocked(detail)
    if status == 503 or code == "subscription_sharing_usage_unavailable":
        return ProviderUnavailable(detail, retry_after=parse_retry_after(retry_after))
    if status >= 500:
        return ExecutionUnknown(detail)
    return ProviderError(detail)
