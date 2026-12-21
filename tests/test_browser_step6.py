"""Browser regression tests: consolidated step 6."""

from datetime import UTC
from datetime import datetime
from datetime import timedelta
from urllib.parse import parse_qs
from urllib.parse import urlsplit
import httpx
import pytest
from browser.authentication.auth_manager import AuthManager
from browser.authentication.auth_status import AuthState
from browser.authentication.oauth_client import OAuthConfig
from browser.contracts.errors import AuthenticationRequired
from browser.contracts.errors import ConfigurationError
from browser.contracts.errors import InsufficientScope
from browser.contracts.errors import IntegrationNotAvailable
from browser.contracts.errors import OAuthValidationError
from browser.security.secret_manager import SecretManager
from test_browser_step3 import MemoryBackend
from pydantic import SecretStr
from browser.contracts.errors import SecretStoreError
from browser.security.secret_manager import TokenSet
import asyncio
import json
from pathlib import Path
from browser.security.file_lock import exclusive_file_lock
from browser.authentication.oauth_client import OAuthClient
from browser.authentication.oauth_client import make_code_challenge
from browser.authentication.oauth_client import validate_claims
from browser.contracts.errors import AuthorizationDenied
from browser.contracts.errors import ProviderUnavailable
from browser.contracts.errors import RateLimited
from browser.config.settings import BrowserSettings
from browser.provider_adapters.chatgpt.auth import ChatGPTAuthStrategy
from browser.provider_adapters.gemini.auth import GeminiAuthStrategy
from browser.authentication.interactive_login import InteractiveLogin
from browser.browser_manager.engine import BrowserEngine
from test_browser_step1 import isolated_secret_store, settings



# ---- Auth Manager ----

NOW = [datetime(2026, 1, 1, tzinfo=UTC)]


class Strategy:
    provider_id = "app"

    def __init__(self, ready: bool = True) -> None:
        self.ready = ready

    def availability(self):
        from browser.authentication.auth_status import AuthStatus

        return None if self.ready else AuthStatus("app", AuthState.INTEGRATION_NOT_AVAILABLE, "no")

    def oauth_config(self):
        return OAuthConfig(
            "app",
            "cid",
            "https://a.example/authorize",
            "https://a.example/token",
            "http://localhost:9/cb",
            ("usage",),
            ("usage",),
            "https://a.example/revoke",
        )


def make(handler, ready: bool = True):
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    backend = MemoryBackend()
    manager = AuthManager(
        {"app": Strategy(ready), "other": Strategy()},
        SecretManager(backend),
        http=http,
        clock=lambda: NOW[0],
    )
    return manager, backend


TOKEN_OK = {"access_token": "fake-a", "refresh_token": "fake-r", "expires_in": 60, "scope": "usage"}


async def connect(manager: AuthManager) -> None:
    request = manager.begin("app")
    state = parse_qs(urlsplit(request.url).query)["state"][0]
    await manager.complete("app", request, {"state": state, "code": "c"})


async def test_unavailable_integration_is_truthful() -> None:
    manager, _ = make(lambda r: httpx.Response(200, json=TOKEN_OK), ready=False)
    assert manager.status("app").state is AuthState.INTEGRATION_NOT_AVAILABLE
    with pytest.raises(IntegrationNotAvailable):
        manager.begin("app")
    await manager.disconnect("app")


async def test_connect_flow_and_missing_credentials() -> None:
    manager, backend = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    assert manager.status("app").state is AuthState.NOT_CONNECTED
    with pytest.raises(AuthenticationRequired):
        await manager.get_access_token("app")
    await connect(manager)
    assert manager.status("app").state is AuthState.CONNECTED
    assert (await manager.get_access_token("app")).get_secret_value() == "fake-a"
    assert "fake-a" not in repr(manager.status("app"))
    assert backend.data


async def test_tampered_state_and_denied_scope() -> None:
    manager, _ = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    request = manager.begin("app")
    with pytest.raises(OAuthValidationError):
        await manager.complete("app", request, {"state": "bad", "code": "c"})
    manager, backend = make(lambda r: httpx.Response(200, json={"access_token": "t", "scope": "x"}))
    with pytest.raises(InsufficientScope):
        await connect(manager)
    assert not [key for key in backend.data if key.endswith("oauth_tokens")]


async def test_expired_token_is_refreshed() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.content)
        body = TOKEN_OK if len(calls) == 1 else {"access_token": "fake-b", "expires_in": 60}
        return httpx.Response(200, json=body)

    manager, _ = make(handler)
    await connect(manager)
    NOW[0] += timedelta(hours=1)
    assert (await manager.get_access_token("app")).get_secret_value() == "fake-b"
    NOW[0] = datetime(2026, 1, 1, tzinfo=UTC)


async def test_revoked_authorization_requires_reconnect() -> None:
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] == 1:
            return httpx.Response(200, json=TOKEN_OK)
        return httpx.Response(400, json={"error": "invalid_grant"})

    manager, backend = make(handler)
    await connect(manager)
    NOW[0] += timedelta(hours=1)
    with pytest.raises(AuthenticationRequired):
        await manager.get_access_token("app")
    NOW[0] = datetime(2026, 1, 1, tzinfo=UTC)
    assert manager.status("app").state is AuthState.REVOKED
    assert not [key for key in backend.data if key.endswith("oauth_tokens")]


async def test_disconnect_revokes_and_only_affects_provider() -> None:
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json=TOKEN_OK)

    manager, backend = make(handler)
    await connect(manager)
    backend.set("riftavyr-browser", "other:oauth_tokens", "keep")
    await manager.disconnect("app")
    assert any(u.endswith("/revoke") for u in seen)
    assert manager.status("app").state is AuthState.NOT_CONNECTED
    assert backend.get("riftavyr-browser", "other:oauth_tokens") == "keep"


def test_unknown_provider() -> None:
    manager, _ = make(lambda r: httpx.Response(200))
    with pytest.raises(ConfigurationError):
        manager.status("nope")


# ---- Auth Lifecycle ----

def _state(request) -> str:
    return str(parse_qs(urlsplit(request.url).query)["state"][0])


async def test_callback_replay_is_rejected() -> None:
    manager, _ = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    request = manager.begin("app")
    callback = {"state": _state(request), "code": "c"}
    await manager.complete("app", request, callback)
    with pytest.raises(OAuthValidationError, match="already used"):
        await manager.complete("app", request, callback)


async def test_unknown_or_cross_provider_request_is_rejected() -> None:
    manager, _ = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    foreign, _ = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    request = foreign.begin("app")
    with pytest.raises(OAuthValidationError):
        await manager.complete("app", request, {"state": _state(request), "code": "c"})
    request = manager.begin("app")
    with pytest.raises(OAuthValidationError):
        await manager.complete("other", request, {"state": _state(request), "code": "c"})


async def test_bad_callback_does_not_consume_pending_request() -> None:
    manager, _ = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    request = manager.begin("app")
    with pytest.raises(OAuthValidationError):
        await manager.complete("app", request, {"state": "forged", "code": "c"})
    with pytest.raises(OAuthValidationError):
        await manager.complete("app", request, {"state": _state(request)})
    status = await manager.complete("app", request, {"state": _state(request), "code": "c"})
    assert status.state is AuthState.CONNECTED


async def test_interrupted_login_expires_and_can_restart() -> None:
    manager, backend = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    request = manager.begin("app")
    NOW[0] += timedelta(minutes=11)
    try:
        with pytest.raises(OAuthValidationError, match="expired"):
            await manager.complete("app", request, {"state": _state(request), "code": "c"})
        assert not [key for key in backend.data if key.endswith("oauth_tokens")]
        assert manager.status("app").state is AuthState.NOT_CONNECTED
        retry = manager.begin("app")
        await manager.complete("app", retry, {"state": _state(retry), "code": "c"})
        assert manager.status("app").state is AuthState.CONNECTED
    finally:
        NOW[0] = datetime(2026, 1, 1, tzinfo=UTC)


async def test_refresh_token_rotation_replaces_stored_token() -> None:
    calls: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        form = dict(parse_qs(request.content.decode()))
        calls.append({k: v[0] for k, v in form.items()})
        if len(calls) == 1:
            return httpx.Response(200, json=TOKEN_OK)
        body = {"access_token": "fake-b", "refresh_token": "fake-r2", "expires_in": 60}
        return httpx.Response(200, json=body)

    manager, _ = make(handler)
    await connect(manager)
    NOW[0] += timedelta(hours=1)
    try:
        await manager.get_access_token("app")
        assert calls[1]["refresh_token"] == "fake-r"
        NOW[0] += timedelta(hours=1)
        await manager.get_access_token("app")
        assert calls[2]["refresh_token"] == "fake-r2"
    finally:
        NOW[0] = datetime(2026, 1, 1, tzinfo=UTC)


async def test_expired_without_refresh_token_requires_reauthentication() -> None:
    body = {"access_token": "fake-a", "expires_in": 60, "scope": "usage"}
    manager, backend = make(lambda r: httpx.Response(200, json=body))
    await connect(manager)
    NOW[0] += timedelta(hours=1)
    try:
        assert manager.status("app").state is AuthState.EXPIRED
        with pytest.raises(AuthenticationRequired):
            await manager.get_access_token("app")
        assert not [key for key in backend.data if key.endswith("oauth_tokens")]
        NOW[0] = datetime(2026, 1, 1, tzinfo=UTC)
        await connect(manager)
        assert manager.status("app").state is AuthState.CONNECTED
    finally:
        NOW[0] = datetime(2026, 1, 1, tzinfo=UTC)


async def test_transient_refresh_failure_keeps_credentials() -> None:
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        return httpx.Response(200, json=TOKEN_OK) if state["n"] == 1 else httpx.Response(503)

    manager, backend = make(handler)
    await connect(manager)
    NOW[0] += timedelta(hours=1)
    try:
        with pytest.raises(Exception, match="unreachable|error"):
            await manager.get_access_token("app")
        assert backend.data
    finally:
        NOW[0] = datetime(2026, 1, 1, tzinfo=UTC)


async def test_disconnect_deletes_locally_even_if_revocation_fails() -> None:
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        return httpx.Response(200, json=TOKEN_OK) if state["n"] == 1 else httpx.Response(500)

    manager, backend = make(handler)
    await connect(manager)
    assert await manager.disconnect("app") is False
    assert not [key for key in backend.data if key.endswith("oauth_tokens")]
    assert manager.status("app").state is AuthState.NOT_CONNECTED


async def test_disconnect_reports_confirmed_revocation() -> None:
    manager, backend = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    await connect(manager)
    assert await manager.disconnect("app") is True
    assert not [key for key in backend.data if key.endswith("oauth_tokens")]


def test_token_record_validation() -> None:
    naive = TokenSet.from_json(
        '{"access_token":"a","refresh_token":null,"expires_at":"2026-01-01T00:00:00",'
        '"scopes":["x"],"token_type":"bearer"}'
    )
    assert naive.expires_at is not None and naive.expires_at.tzinfo is not None
    for raw in (
        "not json",
        "[]",
        '{"access_token":"","refresh_token":null,"expires_at":null,"scopes":[],"token_type":"b"}',
        '{"access_token":"a"}',
    ):
        with pytest.raises(SecretStoreError):
            TokenSet.from_json(raw)


def test_malformed_stored_tokens_do_not_leak_content() -> None:
    from test_browser_step3 import MemoryBackend

    backend = MemoryBackend()
    backend.set("riftavyr-browser", "app:oauth_tokens", "garbage-secret-value")
    with pytest.raises(SecretStoreError) as info:
        SecretManager(backend).load_tokens("app")
    assert "garbage-secret-value" not in str(info.value)


def test_secret_values_never_in_repr() -> None:
    tokens = TokenSet(
        SecretStr("fake-access"),
        SecretStr("fake-refresh"),
        scopes=("openid", "chatgpt.tokens.use.direct"),
        id_token=SecretStr("fake-id-token"),
    )
    assert all(
        secret not in repr(tokens) for secret in ("fake-access", "fake-refresh", "fake-id-token")
    )
    restored = TokenSet.from_json(tokens.to_json())
    assert restored.id_token is not None
    assert restored.id_token.get_secret_value() == "fake-id-token"
    assert restored.scopes == tokens.scopes


async def test_external_adapter_authorization_clears_reauthorization_marker() -> None:
    manager, _ = make(lambda r: httpx.Response(200, json=TOKEN_OK))
    manager.require_reauthorization("app", "renew authorization")
    assert manager.status("app").state is AuthState.REAUTHORIZATION_REQUIRED
    manager.authorization_restored("app")
    assert manager.status("app").state is AuthState.NOT_CONNECTED


async def test_provider_error_bodies_and_tokens_never_reach_exceptions_or_logs(caplog) -> None:
    body = {"error": "server_error", "error_description": "fake-leak-token", "access_token": "x"}
    manager, _ = make(lambda r: httpx.Response(400, json=body))
    request = manager.begin("app")
    with caplog.at_level("DEBUG"):
        with pytest.raises(OAuthValidationError) as info:
            await manager.complete("app", request, {"state": _state(request), "code": "fake-code"})
    assert "fake-leak-token" not in str(info.value)
    assert "fake-leak-token" not in caplog.text and "fake-code" not in caplog.text


# ---- Auth Persistence ----

def _manager(handler, backend: MemoryBackend, lock_dir: Path | None = None) -> AuthManager:
    return AuthManager(
        {"app": Strategy()},
        SecretManager(backend),
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        clock=lambda: NOW[0],
        lock_dir=lock_dir,
    )


def _store_expired(backend: MemoryBackend) -> None:
    from datetime import timedelta

    from pydantic import SecretStr

    tokens = TokenSet(
        SecretStr("old-a"), SecretStr("old-r"), NOW[0] - timedelta(hours=1), ("usage",)
    )
    SecretManager(backend).save_tokens("app", tokens)


async def test_reauthorization_marker_survives_restart_and_pauses_once() -> None:
    backend = MemoryBackend()
    _store_expired(backend)
    calls = []

    def reject(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(400, json={"error": "invalid_grant"})

    first = _manager(reject, backend)
    with pytest.raises(AuthenticationRequired):
        await first.get_access_token("app")
    restarted = _manager(reject, backend)
    assert restarted.status("app").state is AuthState.REVOKED
    with pytest.raises(AuthenticationRequired, match="sign-in"):
        await restarted.get_access_token("app")
    assert len(calls) == 1


async def test_require_reauthorization_reports_action_and_clears_on_login() -> None:
    backend = MemoryBackend()
    manager = _manager(lambda r: httpx.Response(200, json=TOKEN_OK), backend)
    manager.require_reauthorization("app", "Complete MFA in the provider sign-in page")
    status = manager.status("app")
    assert status.state is AuthState.REAUTHORIZATION_REQUIRED
    assert status.detail == "Complete MFA in the provider sign-in page"
    with pytest.raises(AuthenticationRequired, match="MFA"):
        await manager.get_access_token("app")
    from urllib.parse import parse_qs, urlsplit

    request = manager.begin("app")
    state = parse_qs(urlsplit(request.url).query)["state"][0]
    await manager.complete("app", request, {"state": state, "code": "c"})
    assert manager.status("app").state is AuthState.CONNECTED


async def test_refreshing_state_visible_during_refresh() -> None:
    backend = MemoryBackend()
    _store_expired(backend)
    seen: list[AuthState] = []
    holder: dict[str, AuthManager] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(holder["m"].status("app").state)
        return httpx.Response(200, json=TOKEN_OK)

    holder["m"] = _manager(handler, backend)
    await holder["m"].get_access_token("app")
    assert seen == [AuthState.REFRESHING]
    assert holder["m"].status("app").state is AuthState.CONNECTED


async def test_concurrent_managers_refresh_once_with_file_lock(tmp_path: Path) -> None:
    backend = MemoryBackend()
    _store_expired(backend)
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, json=TOKEN_OK)

    managers = [_manager(handler, backend, tmp_path / "locks") for _ in range(4)]
    results = await asyncio.gather(*(manager.get_access_token("app") for manager in managers))
    assert {result.get_secret_value() for result in results} == {"fake-a"}
    assert len(calls) == 1


async def test_file_lock_is_exclusive(tmp_path: Path) -> None:
    order: list[str] = []

    async def worker(name: str) -> None:
        async with exclusive_file_lock(tmp_path / "x.lock"):
            order.append(f"{name}-in")
            await asyncio.sleep(0.05)
            order.append(f"{name}-out")

    await asyncio.gather(worker("a"), worker("b"))
    assert order[0][0] == order[1][0] and order[2][0] == order[3][0]


async def test_marker_contains_no_secret() -> None:
    backend = MemoryBackend()
    _store_expired(backend)
    manager = _manager(lambda r: httpx.Response(400, json={"error": "invalid_grant"}), backend)
    with pytest.raises(AuthenticationRequired):
        await manager.get_access_token("app")
    dumped = json.dumps(backend.data)
    assert "old-r" not in dumped and "old-a" not in dumped


# ---- Oauth Client ----

OAUTH_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def config(**kw) -> OAuthConfig:
    base = dict(
        provider_id="p",
        client_id="cid",
        authorize_url="https://auth.example/authorize",
        token_url="https://auth.example/token",
        redirect_uri="http://127.0.0.1:8765/cb",
        scopes=("openid", "usage"),
        required_scopes=("usage",),
        revoke_url="https://auth.example/revoke",
    )
    base.update(kw)
    return OAuthConfig(**base)


def client(handler, **kw) -> OAuthClient:
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return OAuthClient(config(**kw), http=http, clock=lambda: OAUTH_NOW)


def ok(body):
    return lambda request: httpx.Response(200, json=body)


def test_authorization_url_uses_pkce_state_nonce_and_extra_parameters() -> None:
    request = client(
        ok({}),
        extra_params=(
            ("resource", "https://api.example/v1"),
            ("client_id", "override"),
            ("state", "override"),
            ("code_challenge", "override"),
        ),
    ).start()
    q = parse_qs(urlsplit(request.url).query)
    assert q["code_challenge_method"] == ["S256"]
    assert q["code_challenge"] == [make_code_challenge(request.code_verifier.get_secret_value())]
    assert q["state"] == [request.state] and q["nonce"] == [request.nonce]
    assert q["resource"] == ["https://api.example/v1"]
    assert q["client_id"] == ["cid"]
    assert q["code_challenge"] == [make_code_challenge(request.code_verifier.get_secret_value())]
    assert request.code_verifier.get_secret_value() not in request.url


def test_pkce_known_vector() -> None:
    assert (
        make_code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )


def test_redirect_and_urls_validated() -> None:
    with pytest.raises(OAuthValidationError):
        config(redirect_uri="http://evil.example/cb")
    with pytest.raises(OAuthValidationError):
        config(token_url="http://auth.example/token")


def test_callback_validation() -> None:
    c = client(ok({}))
    request = c.start()
    assert c.parse_callback(request, {"state": request.state, "code": "abc"}) == "abc"
    with pytest.raises(OAuthValidationError):
        c.parse_callback(request, {"state": "tampered", "code": "abc"})
    with pytest.raises(AuthorizationDenied):
        c.parse_callback(request, {"state": request.state, "error": "access_denied"})
    with pytest.raises(OAuthValidationError):
        c.parse_callback(request, {"state": request.state})


def test_expired_request_and_issuer() -> None:
    request = client(ok({})).start()
    late = OAuthClient(config(issuer="https://iss"), clock=lambda: OAUTH_NOW + timedelta(hours=1))
    with pytest.raises(OAuthValidationError):
        late.parse_callback(request, {"state": request.state, "code": "c"})
    c = OAuthClient(config(issuer="https://iss"), clock=lambda: OAUTH_NOW)
    with pytest.raises(OAuthValidationError):
        c.parse_callback(request, {"state": request.state, "code": "c", "iss": "https://other"})


async def test_exchange_success_and_scopes() -> None:
    c = client(
        ok(
            {
                "access_token": "fake-a",
                "refresh_token": "fake-r",
                "expires_in": 60,
                "token_type": "Bearer",
                "scope": "openid usage",
            }
        )
    )
    tokens = await c.exchange_code(c.start(), "code")
    assert tokens.scopes == ("openid", "usage")
    assert tokens.expires_at == OAUTH_NOW + timedelta(seconds=60)
    assert "fake-a" not in repr(tokens)


async def test_insufficient_scope_when_usage_denied() -> None:
    c = client(ok({"access_token": "fake-a", "scope": "openid"}))
    with pytest.raises(InsufficientScope):
        await c.exchange_code(c.start(), "code")


async def test_refresh_keeps_refresh_token_and_invalid_grant() -> None:
    old = TokenSet(SecretStr("old"), SecretStr("rt"), OAUTH_NOW, ("usage",), id_token=SecretStr("old-id"))
    c = client(ok({"access_token": "new", "expires_in": 10, "id_token": "unverified-new-id"}))
    new = await c.refresh(old)
    assert new.access_token.get_secret_value() == "new"
    assert new.refresh_token is not None and new.refresh_token.get_secret_value() == "rt"
    assert new.id_token is not None and new.id_token.get_secret_value() == "old-id"
    bad = client(lambda r: httpx.Response(400, json={"error": "invalid_grant"}))
    with pytest.raises(AuthenticationRequired):
        await bad.refresh(old)
    lost_scope = client(ok({"access_token": "new", "scope": "openid"}))
    with pytest.raises(InsufficientScope):
        await lost_scope.refresh(old)


@pytest.mark.parametrize(
    ("status", "exc"), [(429, RateLimited), (503, ProviderUnavailable), (400, OAuthValidationError)]
)
async def test_http_error_mapping(status: int, exc: type[Exception]) -> None:
    c = client(lambda r: httpx.Response(status, json={"error": "x"}))
    with pytest.raises(exc):
        await c.exchange_code(c.start(), "code")


async def test_revoke_supported_and_unsupported() -> None:
    seen: list[dict[str, list[str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(parse_qs(request.content.decode()))
        return httpx.Response(200)

    tokens = TokenSet(SecretStr("a"), SecretStr("r"))
    assert await client(handler).revoke(tokens) is True
    assert seen[0]["token_type_hint"] == ["refresh_token"]
    assert seen[0]["client_id"] == ["cid"]
    assert await client(ok({}), revoke_url=None).revoke(tokens) is False


async def test_required_scope_is_not_assumed_when_token_response_omits_scope() -> None:
    c = client(ok({"access_token": "fake-a", "expires_in": 3600}))
    with pytest.raises(InsufficientScope):
        await c.exchange_code(c.start(), "code")


async def test_extra_token_parameters_cannot_override_oauth_security_fields() -> None:
    seen: list[dict[str, list[str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(parse_qs(request.content.decode()))
        return httpx.Response(
            200,
            json={
                "access_token": "access",
                "refresh_token": "refresh",
                "scope": "usage",
            },
        )

    c = client(
        handler,
        extra_params=(
            ("grant_type", "attacker"),
            ("code", "attacker"),
            ("redirect_uri", "https://attacker.example/callback"),
            ("client_id", "attacker"),
            ("code_verifier", "attacker"),
            ("resource", "https://api.example/v1"),
        ),
    )
    request = c.start()
    await c.exchange_code(request, "authorization-code")
    assert seen[0]["grant_type"] == ["authorization_code"]
    assert seen[0]["code"] == ["authorization-code"]
    assert seen[0]["redirect_uri"] == [request.redirect_uri]
    assert seen[0]["client_id"] == ["cid"]
    assert seen[0]["code_verifier"] == [request.code_verifier.get_secret_value()]
    assert seen[0]["resource"] == ["https://api.example/v1"]


def test_validate_claims() -> None:
    good = {"iss": "i", "aud": ["a"], "exp": (OAUTH_NOW + timedelta(hours=1)).timestamp(), "nonce": "n"}
    validate_claims(good, issuer="i", audience="a", nonce="n", now=OAUTH_NOW)
    for patch in ({"iss": "x"}, {"aud": ["z"]}, {"exp": 1}, {"nonce": "bad"}):
        with pytest.raises(OAuthValidationError):
            validate_claims({**good, **patch}, issuer="i", audience="a", nonce="n", now=OAUTH_NOW)


# ---- Provider Auth ----

def make_provider_auth() -> ChatGPTAuthStrategy:
    return ChatGPTAuthStrategy(BrowserSettings(_env_file=None), SecretManager(MemoryBackend()))


def test_chatgpt_plan_usage_does_not_require_a_local_feature_switch() -> None:
    strategy = make_provider_auth()
    assert strategy.availability() is None
    config = strategy.oauth_config()
    assert config.required_scopes == ("chatgpt.tokens.use.direct",)
    assert config.client_id == "dynamic_agent_client"
    assert ("resource", "https://api.openai.com/v1") in config.extra_params


def test_gemini_never_available() -> None:
    strategy = GeminiAuthStrategy()
    assert strategy.availability() is not None
    assert strategy.oauth_config() is None


# ---- Interactive Login ----

async def test_rejects_unlisted_origin_and_headless(tmp_path: Path) -> None:
    engine = BrowserEngine(tmp_path, headless=True, application_id="app")
    login = InteractiveLogin(engine, allowed_origins={"https://login.example"})
    with pytest.raises(ConfigurationError, match="origin"):
        await login.run("https://evil.example/")
    with pytest.raises(ConfigurationError, match="origin"):
        await login.run("http://login.example/")
    with pytest.raises(ConfigurationError, match="headed"):
        await login.run("https://login.example/")


def test_requires_allowed_origins(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        InteractiveLogin(BrowserEngine(tmp_path), allowed_origins=set())
