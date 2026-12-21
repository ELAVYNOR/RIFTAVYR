import base64
import hashlib
import hmac
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
from pydantic import SecretStr

from browser.contracts.errors import (
    AuthenticationRequired,
    AuthorizationDenied,
    InsufficientScope,
    OAuthValidationError,
    ProviderUnavailable,
    RateLimited,
)
from browser.security.secret_manager import TokenSet

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
REQUEST_TTL = timedelta(minutes=10)


def _require_https(url: str, label: str) -> None:
    if urlsplit(url).scheme != "https":
        raise OAuthValidationError(f"{label} must use https")


@dataclass(frozen=True, slots=True)
class OAuthConfig:
    provider_id: str
    client_id: str
    authorize_url: str
    token_url: str
    redirect_uri: str
    scopes: tuple[str, ...]
    required_scopes: tuple[str, ...] = ()
    revoke_url: str | None = None
    issuer: str | None = None
    audience: str | None = None
    extra_params: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.client_id:
            raise OAuthValidationError("client_id is required")
        _require_https(self.authorize_url, "authorize_url")
        _require_https(self.token_url, "token_url")
        if self.revoke_url:
            _require_https(self.revoke_url, "revoke_url")
        parts = urlsplit(self.redirect_uri)
        loopback_http = parts.scheme == "http" and parts.hostname in _LOOPBACK
        if parts.scheme != "https" and not loopback_http:
            raise OAuthValidationError("redirect_uri must be https or loopback http")
        if parts.fragment:
            raise OAuthValidationError("redirect_uri must not contain a fragment")


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    url: str
    state: str
    nonce: str
    code_verifier: SecretStr = field(repr=False)
    redirect_uri: str
    created_at: datetime


def make_code_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def validate_claims(
    claims: Mapping[str, Any],
    *,
    issuer: str | None,
    audience: str | None,
    nonce: str | None,
    now: datetime,
) -> None:
    if issuer is not None and claims.get("iss") != issuer:
        raise OAuthValidationError("Token issuer mismatch")
    if audience is not None:
        aud = claims.get("aud")
        values = aud if isinstance(aud, list) else [aud]
        if audience not in values:
            raise OAuthValidationError("Token audience mismatch")
    exp = claims.get("exp")
    if not isinstance(exp, int | float) or datetime.fromtimestamp(exp, UTC) <= now:
        raise OAuthValidationError("Token expired")
    if nonce is not None and not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise OAuthValidationError("Token nonce mismatch")


class OAuthClient:
    def __init__(
        self,
        config: OAuthConfig,
        *,
        http: httpx.AsyncClient | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.config = config
        self._http = http
        self._clock = clock

    def start(self) -> AuthorizationRequest:
        verifier = secrets.token_urlsafe(64)
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        parameters = dict(self.config.extra_params)
        parameters.update(
            {
                "response_type": "code",
                "client_id": self.config.client_id,
                "redirect_uri": self.config.redirect_uri,
                "scope": " ".join(self.config.scopes),
                "state": state,
                "nonce": nonce,
                "code_challenge": make_code_challenge(verifier),
                "code_challenge_method": "S256",
            }
        )
        query = urlencode(parameters)
        return AuthorizationRequest(
            url=f"{self.config.authorize_url}?{query}",
            state=state,
            nonce=nonce,
            code_verifier=SecretStr(verifier),
            redirect_uri=self.config.redirect_uri,
            created_at=self._clock(),
        )

    def parse_callback(self, request: AuthorizationRequest, params: Mapping[str, str]) -> str:
        if self._clock() - request.created_at > REQUEST_TTL:
            raise OAuthValidationError("Authorization request expired")
        if not hmac.compare_digest(params.get("state", ""), request.state):
            raise OAuthValidationError("OAuth state mismatch")
        if params.get("error"):
            raise AuthorizationDenied("User or provider denied authorization")
        issuer = params.get("iss")
        if self.config.issuer and issuer is not None and issuer != self.config.issuer:
            raise OAuthValidationError("OAuth issuer mismatch")
        code = params.get("code")
        if not code:
            raise OAuthValidationError("Authorization code missing")
        return code

    async def exchange_code(self, request: AuthorizationRequest, code: str) -> TokenSet:
        data = await self._post(
            self.config.token_url,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": request.redirect_uri,
                "client_id": self.config.client_id,
                "code_verifier": request.code_verifier.get_secret_value(),
                **{
                    key: value
                    for key, value in self.config.extra_params
                    if key
                    not in {
                        "grant_type",
                        "code",
                        "redirect_uri",
                        "client_id",
                        "code_verifier",
                    }
                },
            },
        )
        tokens = self._tokens_from(data, previous=None)
        missing = set(self.config.required_scopes) - set(tokens.scopes)
        if missing:
            raise InsufficientScope("Required permission was not granted")
        return tokens

    async def refresh(self, tokens: TokenSet) -> TokenSet:
        if tokens.refresh_token is None:
            raise AuthenticationRequired("No refresh token; re-authorization required")
        data = await self._post(
            self.config.token_url,
            {
                "grant_type": "refresh_token",
                "refresh_token": tokens.refresh_token.get_secret_value(),
                "client_id": self.config.client_id,
                **{
                    key: value
                    for key, value in self.config.extra_params
                    if key not in {"grant_type", "refresh_token", "client_id"}
                },
            },
        )
        refreshed = self._tokens_from(data, previous=tokens)
        missing = set(self.config.required_scopes) - set(refreshed.scopes)
        if missing:
            raise InsufficientScope("Required permission was not retained during token refresh")
        return refreshed

    async def revoke(self, tokens: TokenSet) -> bool:
        if not self.config.revoke_url:
            return False
        has_refresh_token = tokens.refresh_token is not None
        value = (tokens.refresh_token or tokens.access_token).get_secret_value()
        await self._post(
            self.config.revoke_url,
            {
                "token": value,
                "token_type_hint": "refresh_token" if has_refresh_token else "access_token",
                "client_id": self.config.client_id,
            },
            expect_json=False,
        )
        return True

    def _tokens_from(self, data: Mapping[str, Any], previous: TokenSet | None) -> TokenSet:
        access = data.get("access_token")
        if not isinstance(access, str) or not access:
            raise OAuthValidationError("Token response missing access_token")
        if str(data.get("token_type", "bearer")).lower() != "bearer":
            raise OAuthValidationError("Unsupported token type")
        expires_in = data.get("expires_in")
        expires_at = None
        if expires_in is not None:
            if not isinstance(expires_in, int | float) or expires_in <= 0:
                raise OAuthValidationError("Invalid expires_in")
            expires_at = self._clock() + timedelta(seconds=float(expires_in))
        scope = data.get("scope")
        if scope is not None and not isinstance(scope, str):
            raise OAuthValidationError("Invalid OAuth scope response")
        scopes = (
            tuple(scope.split())
            if isinstance(scope, str)
            else previous.scopes
            if previous is not None
            else ()
        )
        raw_id_token = data.get("id_token")
        if raw_id_token is not None and (not isinstance(raw_id_token, str) or not raw_id_token):
            raise OAuthValidationError("Invalid ID token response")
        id_token = (
            previous.id_token
            if previous is not None
            else SecretStr(raw_id_token)
            if isinstance(raw_id_token, str)
            else None
        )
        refresh = data.get("refresh_token")
        if isinstance(refresh, str) and refresh:
            refresh_token: SecretStr | None = SecretStr(refresh)
        else:
            refresh_token = previous.refresh_token if previous else None
        return TokenSet(SecretStr(access), refresh_token, expires_at, scopes, id_token=id_token)

    async def _post(
        self, url: str, form: dict[str, str], *, expect_json: bool = True
    ) -> Mapping[str, Any]:
        try:
            if self._http is not None:
                response = await self._http.post(url, data=form)
            else:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    response = await client.post(url, data=form)
        except httpx.HTTPError:
            raise ProviderUnavailable("Authorization server unreachable") from None
        if response.status_code == 429:
            raise RateLimited("Authorization server rate limited the request")
        if response.status_code >= 500:
            raise ProviderUnavailable("Authorization server error")
        if response.status_code >= 400:
            try:
                error = response.json().get("error")
            except ValueError:
                error = None
            if isinstance(error, dict):
                error = error.get("code")
            if error in {
                "invalid_grant",
                "invalid_token",
                "unauthorized_client",
                "invalid_refresh_token",
                "token_expired",
                "refresh_token_expired",
                "refresh_token_invalidated",
                "refresh_token_reused",
            }:
                raise AuthenticationRequired("Authorization expired or revoked")
            if error == "access_denied":
                raise AuthorizationDenied("Authorization denied")
            raise OAuthValidationError("Authorization server rejected the request")
        if not expect_json:
            return {}
        try:
            body = response.json()
        except ValueError:
            raise OAuthValidationError("Token response is not valid JSON") from None
        if not isinstance(body, dict):
            raise OAuthValidationError("Token response is malformed")
        return body
