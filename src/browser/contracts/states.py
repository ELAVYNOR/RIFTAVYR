from enum import StrEnum


class ConnectionStatus(StrEnum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    AUTHENTICATION_REQUIRED = "authentication_required"
    UNAVAILABLE = "unavailable"
    POLICY_BLOCKED = "policy_blocked"


class SessionStatus(StrEnum):
    CREATED = "created"
    ACTIVE = "active"
    CLOSED = "closed"
    EXPIRED = "expired"
    FAILED = "failed"


class ExecutionStatus(StrEnum):
    CREATED = "created"
    VALIDATED = "validated"
    PROVIDER_RESOLVED = "provider_resolved"
    AUTHORIZATION_CHECKED = "authorization_checked"
    DISPATCHED = "dispatched"
    WAITING = "waiting"
    RESPONSE_RECEIVED = "response_received"
    NORMALIZED = "normalized"
    RESPONSE_VALIDATED = "response_validated"
    COMPLETED = "completed"
    INVALID_REQUEST = "invalid_request"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    AUTHENTICATION_REQUIRED = "authentication_required"
    AUTHORIZATION_DENIED = "authorization_denied"
    POLICY_BLOCKED = "policy_blocked"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    RESPONSE_INCOMPLETE = "response_incomplete"
    RESPONSE_INVALID = "response_invalid"
    EXECUTION_UNKNOWN = "execution_unknown"
    RESEND_AUTHORIZED = "resend_authorized"
    CANCELLED = "cancelled"
    INTERNAL_ERROR = "internal_error"


class IntegrationStatus(StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    UNAVAILABLE = "unavailable"
    BLOCKED = "blocked"


_PATH = (
    ExecutionStatus.CREATED,
    ExecutionStatus.VALIDATED,
    ExecutionStatus.PROVIDER_RESOLVED,
    ExecutionStatus.AUTHORIZATION_CHECKED,
    ExecutionStatus.DISPATCHED,
    ExecutionStatus.WAITING,
    ExecutionStatus.RESPONSE_RECEIVED,
    ExecutionStatus.NORMALIZED,
    ExecutionStatus.RESPONSE_VALIDATED,
    ExecutionStatus.COMPLETED,
    ExecutionStatus.RESEND_AUTHORIZED,
)
FAILURE_STATES = frozenset(ExecutionStatus) - frozenset(_PATH)


def can_transition(current: ExecutionStatus, target: ExecutionStatus) -> bool:
    if current is ExecutionStatus.RESEND_AUTHORIZED:
        return target is ExecutionStatus.CREATED
    if current in FAILURE_STATES or current is ExecutionStatus.COMPLETED:
        return False
    if target in FAILURE_STATES:
        return True
    return _PATH.index(target) == _PATH.index(current) + 1
