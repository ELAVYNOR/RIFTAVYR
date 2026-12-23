from dataclasses import dataclass
from enum import StrEnum


class AuthState(StrEnum):
    NOT_CONNECTED = "not_connected"
    CONNECTED = "connected"
    EXPIRED = "expired"
    REVOKED = "revoked"
    REFRESHING = "refreshing"
    REAUTHORIZATION_REQUIRED = "reauthorization_required"
    INTEGRATION_NOT_AVAILABLE = "integration_not_available"
    SECRET_STORE_UNAVAILABLE = "secret_store_unavailable"  # noqa: S105


@dataclass(frozen=True, slots=True)
class AuthStatus:
    provider: str
    state: AuthState
    detail: str | None = None
    scopes: tuple[str, ...] = ()
