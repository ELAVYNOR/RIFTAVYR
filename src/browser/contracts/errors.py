class BrowserError(Exception):
    code = "BROWSER_ERROR"


class ConfigurationError(BrowserError):
    code = "CONFIGURATION_ERROR"


class ProviderError(BrowserError):
    code = "PROVIDER_ERROR"

    def __init__(
        self, message: str = "", *, retry_after: float | None = None, retryable: bool = True
    ) -> None:
        super().__init__(message)
        self.retry_after = retry_after
        self.retryable = retryable


class AuthenticationRequired(ProviderError):
    code = "AUTHENTICATION_REQUIRED"


class ProviderUnavailable(ProviderError):
    code = "PROVIDER_UNAVAILABLE"


class BrowserUIChanged(ProviderUnavailable):
    code = "BROWSER_UI_CHANGED"


class ComposerNotFound(BrowserUIChanged):
    code = "COMPOSER_NOT_FOUND"


class PageUnavailable(ProviderUnavailable):
    code = "CHATGPT_PAGE_UNAVAILABLE"


class RateLimited(ProviderError):
    code = "RATE_LIMITED"


class UnsupportedCapability(ProviderError):
    code = "UNSUPPORTED_CAPABILITY"


class PolicyBlocked(ProviderError):
    code = "POLICY_BLOCKED"


class HumanVerificationRequired(PolicyBlocked):
    code = "HUMAN_VERIFICATION_REQUIRED"


class ResponseIncomplete(ProviderError):
    code = "RESPONSE_INCOMPLETE"


class ResponseInterrupted(ResponseIncomplete):
    code = "RESPONSE_INTERRUPTED"


class BrowserProcessError(BrowserError):
    code = "BROWSER_PROCESS_ERROR"


class BrowserContextError(BrowserError):
    code = "BROWSER_CONTEXT_ERROR"


class ProfileLocked(BrowserError):
    code = "PROFILE_LOCKED"


class AuthorizationDenied(ProviderError):
    code = "AUTHORIZATION_DENIED"


class InsufficientScope(AuthorizationDenied):
    code = "INSUFFICIENT_SCOPE"


class IntegrationNotAvailable(ProviderError):
    code = "INTEGRATION_NOT_AVAILABLE"


class ExecutionTimeout(ProviderError):
    code = "TIMEOUT"


class OAuthValidationError(BrowserError):
    code = "OAUTH_VALIDATION_ERROR"


class SecretStoreError(BrowserError):
    code = "SECRET_STORE_ERROR"


class InvalidRequest(BrowserError):
    code = "INVALID_REQUEST"


class DuplicateRequest(BrowserError):
    code = "DUPLICATE_REQUEST"


class StorageError(BrowserError):
    code = "STORAGE_ERROR"


class ResponseInvalid(ProviderError):
    code = "RESPONSE_INVALID"


class ExecutionUnknown(ProviderError):
    code = "EXECUTION_UNKNOWN"


class ConversationMappingMissing(ExecutionUnknown):
    code = "CONVERSATION_MAPPING_MISSING"


class SubmissionNotConfirmed(ExecutionUnknown):
    code = "SUBMISSION_NOT_CONFIRMED"


class AttachmentInvalid(InvalidRequest):
    code = "ATTACHMENT_INVALID"


class AttachmentNotConfirmed(ExecutionUnknown):
    code = "ATTACHMENT_NOT_CONFIRMED"


class ExecutionCancelled(ProviderError):
    code = "CANCELLED"


class ShuttingDown(BrowserError):
    code = "SHUTTING_DOWN"


class CompatibilityError(ProviderError):
    code = "COMPATIBILITY_FAILURE"


class ConversationIsolationError(BrowserError):
    code = "CONVERSATION_ISOLATION_ERROR"
