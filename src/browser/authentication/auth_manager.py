import asyncio
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

import httpx
from pydantic import SecretStr

from browser.authentication.auth_status import AuthState, AuthStatus
from browser.authentication.oauth_client import (
    REQUEST_TTL,
    AuthorizationRequest,
    OAuthClient,
    OAuthConfig,
)
from browser.contracts.errors import (
    AuthenticationRequired,
    ConfigurationError,
    IntegrationNotAvailable,
    OAuthValidationError,
    SecretStoreError,
)
from browser.security.file_lock import exclusive_file_lock
from browser.security.secret_manager import SecretManager, TokenSet

EXPIRY_SKEW = timedelta(seconds=30)


class AuthStrategy(Protocol):
    provider_id: str

    def availability(self) -> AuthStatus | None: ...

    def oauth_config(self) -> OAuthConfig | None: ...


class AuthManager:
    def __init__(
        self,
        strategies: Mapping[str, AuthStrategy],
        secrets: SecretManager,
        *,
        http: httpx.AsyncClient | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock_dir: Path | None = None,
    ) -> None:
        self._lock_dir = lock_dir
        self._refreshing: set[str] = set()
        self._strategies = {k.strip().lower(): v for k, v in strategies.items()}
        self._secrets = secrets
        self._http = http
        self._clock = clock
        self._revoked: set[str] = set()
        self._locks: dict[str, asyncio.Lock] = {}
        self._pending: dict[str, tuple[str, datetime]] = {}

    def has_strategy(self, provider: str) -> bool:
        return provider.strip().lower() in self._strategies

    def status(self, provider: str) -> AuthStatus:
        key = provider.strip().lower()
        strategy = self._strategy(key)
        unavailable = strategy.availability()
        if unavailable is not None:
            return unavailable
        if key in self._refreshing:
            return AuthStatus(key, AuthState.REFRESHING, "Token refresh in progress")
        try:
            marker = self._secrets.load_record(self._marker(key))
        except SecretStoreError as exc:
            return AuthStatus(key, AuthState.SECRET_STORE_UNAVAILABLE, str(exc))
        if marker or key in self._revoked:
            state = AuthState(marker.get("state", AuthState.REVOKED.value))
            return AuthStatus(
                key, state, marker.get("action") or "Authorization revoked; reconnect required"
            )
        try:
            tokens = self._secrets.load_tokens(key)
        except SecretStoreError as exc:
            return AuthStatus(key, AuthState.SECRET_STORE_UNAVAILABLE, str(exc))
        if tokens is None:
            return AuthStatus(key, AuthState.NOT_CONNECTED)
        if self._is_expired(tokens) and tokens.refresh_token is None:
            return AuthStatus(key, AuthState.EXPIRED, "Token expired", tokens.scopes)
        return AuthStatus(key, AuthState.CONNECTED, scopes=tokens.scopes)

    def begin(self, provider: str) -> AuthorizationRequest:
        request = self._client(provider).start()
        now = self._clock()
        self._pending = {s: v for s, v in self._pending.items() if now - v[1] <= REQUEST_TTL}
        self._pending[request.state] = (provider.strip().lower(), now)
        return request

    async def complete(
        self, provider: str, request: AuthorizationRequest, callback: Mapping[str, str]
    ) -> AuthStatus:
        key = provider.strip().lower()
        client = self._client(key)
        pending = self._pending.get(request.state)
        if pending is None or pending[0] != key:
            raise OAuthValidationError("Authorization request is unknown or already used")
        code = client.parse_callback(request, callback)
        if self._pending.pop(request.state, None) is None:
            raise OAuthValidationError("Authorization request is unknown or already used")
        tokens = await client.exchange_code(request, code)
        self._secrets.save_tokens(key, tokens)
        self._revoked.discard(key)
        self._secrets.delete_record(self._marker(key))
        return AuthStatus(key, AuthState.CONNECTED, scopes=tokens.scopes)

    async def get_access_token(self, provider: str) -> SecretStr:
        key = provider.strip().lower()
        async with self._locks.setdefault(key, asyncio.Lock()):
            if self._secrets.load_record(self._marker(key)):
                return await self._access_token(provider)
            tokens = self._secrets.load_tokens(key)
            if tokens is not None and not self._is_expired(tokens):
                return tokens.access_token
            if self._lock_dir is None:
                return await self._access_token(provider)
            async with exclusive_file_lock(self._lock_dir / f"{key}.refresh.lock"):
                return await self._access_token(provider)

    async def _access_token(self, provider: str) -> SecretStr:
        key = provider.strip().lower()
        client = self._client(key)
        marker = self._secrets.load_record(self._marker(key))
        if marker:
            raise AuthenticationRequired(marker.get("action") or f"{key} reauthorization required")
        tokens = self._secrets.load_tokens(key)
        if tokens is None:
            raise AuthenticationRequired(f"{key} is not connected")
        if self._is_expired(tokens):
            if tokens.refresh_token is None:
                self._secrets.delete_tokens(key)
                self._mark(key, AuthState.EXPIRED, "Authorization expired; sign in again")
                raise AuthenticationRequired(f"{key} authorization expired")
            self._refreshing.add(key)
            try:
                tokens = await client.refresh(tokens)
            except AuthenticationRequired:
                self._secrets.delete_tokens(key)
                self._revoked.add(key)
                self._mark(
                    key,
                    AuthState.REVOKED,
                    "Authorization was revoked or the refresh token was rejected; "
                    "run the interactive sign-in again",
                )
                raise
            finally:
                self._refreshing.discard(key)
            self._secrets.save_tokens(key, tokens)
        return tokens.access_token

    def require_reauthorization(self, provider: str, action: str) -> None:
        """Pauses the provider until the user completes the stated action."""
        key = provider.strip().lower()
        self._strategy(key)
        self._mark(key, AuthState.REAUTHORIZATION_REQUIRED, action)

    def authorization_restored(self, provider: str) -> None:
        """Clears persisted reauthorization state after an adapter completes OAuth."""
        key = provider.strip().lower()
        self._strategy(key)
        self._secrets.delete_record(self._marker(key))
        self._revoked.discard(key)

    @staticmethod
    def _marker(key: str) -> str:
        return f"{key}:reauth"

    def _mark(self, key: str, state: AuthState, action: str) -> None:
        record = {"state": state.value, "action": action, "at": self._clock().isoformat()}
        json.dumps(record)
        self._secrets.save_record(self._marker(key), record)

    async def disconnect(self, provider: str) -> bool:
        """Logs out and returns whether the provider confirmed revocation.

        Local token material is deleted even when revocation is unsupported or fails.
        """
        key = provider.strip().lower()
        strategy = self._strategy(key)
        if strategy.availability() is not None:
            return False
        revoked = False
        try:
            tokens = self._secrets.load_tokens(key)
        except SecretStoreError:
            tokens = None
        config = strategy.oauth_config()
        if tokens is not None and config is not None:
            try:
                revoked = await OAuthClient(config, http=self._http, clock=self._clock).revoke(
                    tokens
                )
            except Exception:  # noqa: BLE001
                revoked = False
        self._secrets.delete_tokens(key)
        self._secrets.delete_record(self._marker(key))
        self._pending = {s: v for s, v in self._pending.items() if v[0] != key}
        self._revoked.discard(key)
        return revoked

    def _client(self, provider: str) -> OAuthClient:
        strategy = self._strategy(provider.strip().lower())
        unavailable = strategy.availability()
        if unavailable is not None:
            raise IntegrationNotAvailable(unavailable.detail or "integration not available")
        config = strategy.oauth_config()
        if config is None:
            raise IntegrationNotAvailable("no OAuth configuration")
        return OAuthClient(config, http=self._http, clock=self._clock)

    def _strategy(self, key: str) -> AuthStrategy:
        try:
            return self._strategies[key]
        except KeyError:
            raise ConfigurationError(f"No authentication strategy for: {key}") from None

    def _is_expired(self, tokens: TokenSet) -> bool:
        return tokens.expires_at is not None and tokens.expires_at <= self._clock() + EXPIRY_SKEW
