"""Browser regression tests: consolidated step 3."""

import base64
import json
import time
from typing import Any
from urllib.parse import parse_qs
from urllib.parse import urlsplit
import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa
import asyncio
import pytest
from browser.authentication.auth_manager import AuthManager
from browser.config.settings import BrowserSettings
from browser.contracts.errors import AuthorizationDenied
from browser.contracts.errors import InsufficientScope
from browser.contracts.errors import PolicyBlocked
from browser.contracts.errors import RateLimited
from browser.contracts.errors import ResponseIncomplete
from browser.contracts.requests import BrowserMessage
from browser.contracts.requests import BrowserRequest
from browser.contracts.states import ConnectionStatus
from browser.provider_adapters.chatgpt.adapter import ChatGPTAdapter
from browser.provider_adapters.chatgpt.auth import ChatGPTAuthStrategy
from browser.security.secret_manager import SecretManager
from pathlib import Path
from pydantic import SecretStr
import browser.provider_adapters.gemini as gemini_package
from browser.browser_gateway import BrowserGateway
from browser.contracts.errors import IntegrationNotAvailable
from browser.contracts.states import IntegrationStatus
from browser.provider_adapters.gemini import DESCRIPTOR
from browser.provider_adapters.gemini import GeminiAdapter
from browser.security.secret_manager import TokenSet
from test_browser_step1 import isolated_secret_store, settings



# ---- Chatgpt Fakes ----

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FakeOpenAI:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.query: dict[str, str] = {}
        self.scope = "openid offline_access resource.invoke chatgpt.tokens.use.direct"
        self.events: list[dict[str, Any]] = [
            {"type": "response.output_text.delta", "delta": "hi"},
            {"type": "response.completed", "response": {}},
        ]
        self.status = 200
        self.sent: dict[str, Any] = {}

    def id_token(self) -> str:
        claims = {
            "iss": "https://auth.openai.com",
            "aud": "oaiapp_test",
            "sub": "user-1",
            "nonce": self.query["nonce"],
            "exp": int(time.time()) + 600,
        }
        head = b64(json.dumps({"alg": "RS256", "kid": "k"}).encode())
        signed = f"{head}.{b64(json.dumps(claims).encode())}"
        signature = self.key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signed}.{b64(signature)}"

    def authorize(self, url: str) -> None:
        self.query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/oauth/token"):
            return httpx.Response(
                200,
                json={
                    "access_token": "fake-a",
                    "refresh_token": "fake-r",
                    "id_token": self.id_token(),
                    "expires_in": 3600,
                    "scope": self.scope,
                },
            )
        if path.endswith("jwks.json"):
            n = self.key.public_key().public_numbers().n
            jwk = {"kid": "k", "kty": "RSA", "e": "AQAB", "n": b64(n.to_bytes(256, "big"))}
            return httpx.Response(200, json={"keys": [jwk]})
        if path.endswith("openid-configuration"):
            return httpx.Response(200, json={})
        if path.endswith("/models"):
            models = [{"slug": "m1", "visibility": "list"}, {"slug": "x", "visibility": "hide"}]
            return httpx.Response(200, json={"models": models})
        if path.endswith("/responses"):
            self.sent = json.loads(request.content)
            if self.status != 200:
                return httpx.Response(self.status, json={"error": {"code": "nope"}})
            body = "".join(f"data: {json.dumps(e)}\n\n" for e in self.events)
            return httpx.Response(200, text=body)
        return httpx.Response(200, json={})


# ---- Memory Backend ----

class MemoryBackend:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def get(self, service: str, name: str) -> str | None:
        return self.data.get(f"{service}/{name}")

    def set(self, service: str, name: str, value: str) -> None:
        self.data[f"{service}/{name}"] = value

    def delete(self, service: str, name: str) -> None:
        self.data.pop(f"{service}/{name}", None)


# ---- Adapter ----

REQUEST = BrowserRequest(
    provider="chatgpt",
    model="m1",
    messages=(
        BrowserMessage(role="system", content="be brief"),
        BrowserMessage(role="user", content="hello"),
    ),
)


def make(fake: FakeOpenAI, *, deny: bool = False):
    settings = BrowserSettings(_env_file=None)
    secrets = SecretManager(MemoryBackend())
    http = httpx.AsyncClient(transport=httpx.MockTransport(fake))
    auth = AuthManager({"chatgpt": ChatGPTAuthStrategy(settings, secrets)}, secrets, http=http)
    tasks = []

    async def callback() -> None:
        query = fake.query
        outcome = "error=access_denied" if deny else "code=c&client_id=oaiapp_test"
        async with httpx.AsyncClient(trust_env=False) as client:
            await client.get(f"{query['redirect_uri']}?state={query['state']}&{outcome}")

    def open_url(url: str) -> None:
        fake.authorize(url)
        tasks.append(asyncio.get_running_loop().create_task(callback()))

    return ChatGPTAdapter(settings, auth, secrets, http=http, open_url=open_url), auth


async def test_connect_generate_and_disconnect() -> None:
    fake = FakeOpenAI()
    adapter, auth = make(fake)
    assert await adapter.connect() is ConnectionStatus.CONNECTED
    assert fake.query["agent_name_hint"] == "RIFTAVYR"
    assert fake.query["resource"] == "https://api.openai.com/v1"
    assert fake.query["ext_agent_host_id"].startswith("urn:uuid:")
    assert adapter.integration_status()["registered"] is True
    assert adapter.integration_status()["plan_authorized"] is True
    assert adapter.integration_status()["application_eligible"] == "unverified"
    assert await adapter.list_models() == ("m1",)
    response = await adapter.generate(REQUEST)
    assert response.text == "hi" and response.input_tokens is None
    assert fake.sent["store"] is False and fake.sent["stream"] is True
    assert fake.sent["instructions"] == "be brief"
    assert adapter.integration_status()["plan_eligible"] == "eligible"
    assert adapter.integration_status()["application_eligible"] == "eligible"
    assert adapter.integration_status()["operational"] is True
    await auth.disconnect("chatgpt")
    assert (await adapter.health_check()).status is ConnectionStatus.AUTHENTICATION_REQUIRED
    await adapter.connect()
    assert fake.query["client_id"] == "oaiapp_test"
    assert "agent_name_hint" not in fake.query


async def test_denied_and_missing_permission() -> None:
    adapter, _ = make(FakeOpenAI(), deny=True)
    with pytest.raises(AuthorizationDenied):
        await adapter.connect()
    assert adapter.integration_status()["blocked"] is True
    fake = FakeOpenAI()
    fake.scope = "openid"
    adapter, _ = make(fake)
    with pytest.raises(InsufficientScope):
        await adapter.connect()


async def test_error_mapping_and_incomplete() -> None:
    fake = FakeOpenAI()
    adapter, _ = make(fake)
    await adapter.connect()
    for status, error in ((429, RateLimited), (403, PolicyBlocked)):
        fake.status = status
        with pytest.raises(error):
            await adapter.generate(REQUEST)
    fake.status = 200
    fake.events = [{"type": "response.output_text.delta", "delta": "partial"}]
    with pytest.raises(ResponseIncomplete):
        await adapter.generate(REQUEST)
    assert adapter.integration_status()["application_eligible"] == "unverified"
    assert adapter.integration_status()["blocked"] is True


async def test_reauthorization_reuses_issued_client_and_id_token_hint() -> None:
    fake = FakeOpenAI()
    adapter, auth = make(fake)
    await adapter.connect()
    auth.require_reauthorization("chatgpt", "provider requires renewed authorization")
    assert await adapter.connect() is ConnectionStatus.CONNECTED
    assert fake.query["client_id"] == "oaiapp_test"
    assert fake.query["id_token_hint"].count(".") == 2
    assert "agent_name_hint" not in fake.query


async def test_plan_usage_consent_is_not_gated_by_a_local_setting() -> None:
    adapter, _ = make(FakeOpenAI())
    assert await adapter.connect() is ConnectionStatus.CONNECTED


async def test_persisted_authorization_restarts_without_opening_sign_in() -> None:
    fake = FakeOpenAI()
    adapter, auth = make(fake)
    await adapter.connect()

    def unexpected_sign_in(_url: str) -> None:
        raise AssertionError("valid persisted authorization must not open sign-in")

    restored = ChatGPTAdapter(
        adapter._settings,
        auth,
        adapter._secrets,
        http=adapter._client,
        open_url=unexpected_sign_in,
    )
    await restored.initialize()
    assert (await restored.health_check()).status is ConnectionStatus.CONNECTED
    response = await restored.generate(REQUEST)
    assert response.text == "hi"
    assert restored.integration_status()["operational"] is True


# ---- Adapter ----

MESSAGES = (BrowserMessage(role="user", content="hi"),)


def make_gateway(tmp_path: Path) -> BrowserGateway:
    settings = BrowserSettings(
        _env_file=None,
        browser_application="gemini",
        browser_data_dir=tmp_path,
    )
    return BrowserGateway(settings)


async def test_integration_is_reported_unavailable() -> None:
    adapter = GeminiAdapter()
    report = adapter.integration_report()
    assert (report.application, report.connection_mode) == ("gemini", "subscription")
    assert report.status is DESCRIPTOR.integration_status is IntegrationStatus.UNAVAILABLE
    assert await adapter.connect() is ConnectionStatus.UNAVAILABLE
    assert (await adapter.health_check()).detail == report.reason


async def test_generate_is_unavailable(tmp_path: Path) -> None:
    gateway = make_gateway(tmp_path)
    await gateway.initialize()
    with pytest.raises(IntegrationNotAvailable):
        await gateway.generate(BrowserRequest(provider="gemini", messages=MESSAGES))
    await gateway.shutdown()


async def test_disconnect_leaves_other_sessions_alone(tmp_path: Path) -> None:
    secrets = SecretManager(MemoryBackend())
    secrets.save_tokens("chatgpt", TokenSet(SecretStr("fake-a")))
    gateway = make_gateway(tmp_path)
    await gateway.disconnect("gemini")
    assert secrets.load_tokens("chatgpt") is not None


def test_no_cli_reuse_cookie_access_or_network_code() -> None:
    markers = ("oauth_creds", ".gemini/", "cookies", "storage_state", "import httpx")
    for path in Path(gemini_package.__file__).parent.glob("*.py"):
        text = path.read_text()
        assert not any(marker in text for marker in markers), path.name
