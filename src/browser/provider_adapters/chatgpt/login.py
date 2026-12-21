import asyncio
import uuid
import webbrowser
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import httpx

from browser.authentication.oauth_client import OAuthClient
from browser.contracts.errors import (
    AuthorizationDenied,
    ExecutionTimeout,
    OAuthValidationError,
    ProviderUnavailable,
    SecretStoreError,
)
from browser.provider_adapters.chatgpt import auth as cfg
from browser.provider_adapters.chatgpt.id_token import verify_id_token
from browser.security.secret_manager import SecretManager

CALLBACK_PATH = "/auth/callback"


class ChatGPTLogin:
    """Loopback + PKCE sign-in in the user's own system browser."""

    def __init__(
        self,
        strategy: cfg.ChatGPTAuthStrategy,
        secrets: SecretManager,
        *,
        agent_name: str,
        http: httpx.AsyncClient,
        open_url: Callable[[str], object] = webbrowser.open,
    ) -> None:
        self._strategy = strategy
        self._secrets = secrets
        self._agent_name = agent_name
        self._http = http
        self._open_url = open_url

    async def run(self, timeout_seconds: float = 300.0) -> None:
        record = self._secrets.load_record(cfg.REGISTRATION)
        record.setdefault("host_id", f"urn:uuid:{uuid.uuid4()}")
        self._secrets.save_record(cfg.REGISTRATION, record)

        result: asyncio.Future[dict[str, str]] = asyncio.get_running_loop().create_future()
        expected_state = ""

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            status = b"400 Bad Request"
            message = b"Invalid callback. You can close this window."
            try:
                parts = (await reader.readline()).decode("latin-1").strip().split()
                if len(parts) >= 2 and parts[0] == "GET":
                    url = urlsplit(parts[1])
                    pairs = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True)
                    params: dict[str, str] = {}
                    duplicate = False
                    for key, value in pairs:
                        if key in params:
                            duplicate = True
                            break
                        params[key] = value
                    if not duplicate and url.path == CALLBACK_PATH:
                        if params.get("state") == expected_state and expected_state:
                            if not result.done():
                                result.set_result(params)
                            status = b"200 OK"
                            message = b"You can close this window."
                        else:
                            status = b"404 Not Found"
                            message = b"Callback not found. You can close this window."
            except (UnicodeError, ValueError, IndexError):
                pass
            try:
                writer.write(
                    b"HTTP/1.1 "
                    + status
                    + b"\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    + b"Cache-Control: no-store\r\nConnection: close\r\n\r\n"
                    + message
                )
                await writer.drain()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except (ConnectionError, OSError):
                    pass

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        try:
            port = server.sockets[0].getsockname()[1]
            config = self._strategy.oauth_config(f"http://127.0.0.1:{port}{CALLBACK_PATH}")
            oauth = OAuthClient(config)
            request = oauth.start()
            expected_state = request.state
            query = dict(parse_qsl(urlsplit(request.url).query))
            query["ext_agent_host_id"] = record["host_id"]
            first = config.client_id == cfg.FIRST_CLIENT_ID
            if first:
                query["agent_name_hint"] = self._agent_name
            else:
                try:
                    previous = self._secrets.load_tokens("chatgpt")
                except SecretStoreError:
                    previous = None
                if previous is not None and previous.id_token is not None:
                    query["id_token_hint"] = previous.id_token.get_secret_value()
            self._open_url(f"{cfg.AUTHORIZE_URL}?{urlencode(query)}")
            try:
                params = await asyncio.wait_for(asyncio.shield(result), timeout_seconds)
            except TimeoutError:
                raise ExecutionTimeout("Sign-in was not completed in time") from None
        finally:
            server.close()
            await server.wait_closed()

        if params.get("error"):
            raise AuthorizationDenied("ChatGPT authorization was denied")
        issued = params.get("client_id", "" if first else config.client_id)
        mismatch = not first and issued != config.client_id
        if not issued or issued == cfg.FIRST_CLIENT_ID or mismatch:
            raise OAuthValidationError("Client registration is incomplete or mismatched")
        record["client_id"] = issued
        self._secrets.save_record(cfg.REGISTRATION, record)

        client = OAuthClient(replace(config, client_id=issued), http=self._http)
        code = client.parse_callback(request, params)
        tokens = await client.exchange_code(request, code)
        if tokens.id_token is None:
            raise OAuthValidationError("ChatGPT authorization response has no ID token")

        discovery = await self._get_json(cfg.DISCOVERY_URL)
        claims = verify_id_token(
            tokens.id_token.get_secret_value(),
            await self._get_json(cfg.JWKS_URL),
            issuer=cfg.ISSUER,
            audience=issued,
            nonce=request.nonce,
            now=datetime.now(UTC),
        )
        if record.get("subject", claims["sub"]) != claims["sub"]:
            raise OAuthValidationError("Signed in with a different ChatGPT account")
        record["subject"] = str(claims["sub"])
        revoke = str(discovery.get("revocation_endpoint", ""))
        if revoke.startswith(f"{cfg.ISSUER}/"):
            record["revoke_url"] = revoke
        self._secrets.save_record(cfg.REGISTRATION, record)
        self._secrets.save_tokens("chatgpt", tokens)

    async def _get_json(self, url: str) -> dict[str, Any]:
        try:
            response = await self._http.get(url)
            response.raise_for_status()
            return dict(response.json())
        except (httpx.HTTPError, ValueError, TypeError):
            raise ProviderUnavailable("Authorization metadata unavailable") from None
