"""Browser regression tests: consolidated step 1."""
from __future__ import annotations

import pytest
from browser.authentication.auth_manager import AuthManager
from browser.config.settings import BrowserSettings
from browser.contracts.providers import ProviderAdapter
from browser.contracts.providers import ProviderHealth
from browser.contracts.providers import assert_adapter_contract
from browser.contracts.states import ConnectionStatus
from browser.provider_adapters.chatgpt.adapter import ChatGPTAdapter
from browser.provider_adapters.chatgpt.auth import ChatGPTAuthStrategy
from browser.provider_adapters.gemini import GeminiAdapter
from browser.security.secret_manager import SecretManager
import json
from datetime import UTC
from datetime import datetime
from pathlib import Path
from browser.browser_gateway import BrowserGateway
from browser.contracts.requests import BrowserMessage
from browser.contracts.requests import BrowserRequest
import hashlib
from typing import Any
from cryptography.fernet import Fernet
from pydantic import SecretStr
from browser.contracts.providers import ApplicationDescriptor
from browser.provider_adapters.chatgpt.browser_adapter import BrowserChatGPTAdapter
from browser.provider_adapters.chatgpt.browser_adapter import BrowserInteractionResult
from browser.provider_adapters.chatgpt.capabilities import BROWSER_CAPABILITIES
from browser.registry.application_registry import ApplicationRegistry
from browser.registry import CapabilityRegistry
import ast
import subprocess
import sys
import tomllib
import browser
from browser.contracts.errors import ConfigurationError
from browser.diagnostics import collect
from pydantic import ValidationError
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
import browser.browser_manager as pkg
import os

# Shared fixtures for the flattened browser suite. Imported by steps 2–10.
LIVE = os.environ.get("RUN_AUTHORIZED_PROVIDER_TESTS") == "1"


@pytest.fixture(autouse=True)
def isolated_secret_store(monkeypatch: pytest.MonkeyPatch) -> None:
    if not LIVE:
        monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.fail.Keyring")
        monkeypatch.setenv("BROWSER_SECRET_STORE_KEY", Fernet.generate_key().decode())
        monkeypatch.setitem(BrowserSettings.model_config, "env_file", None)


@pytest.fixture
def settings(tmp_path: os.PathLike[str]) -> BrowserSettings:
    return BrowserSettings(_env_file=None, browser_data_dir=tmp_path)


# ---- Adapter Contract ----

def _adapters():
    settings = BrowserSettings(_env_file=None)
    secrets = SecretManager()
    auth = AuthManager({"chatgpt": ChatGPTAuthStrategy(settings, secrets)}, secrets)
    return [
        ChatGPTAdapter(settings, auth, secrets),
        GeminiAdapter(),
    ]


@pytest.mark.parametrize("adapter", _adapters(), ids=lambda a: type(a).__name__)
async def test_adapter_satisfies_contract(adapter: ProviderAdapter) -> None:
    assert_adapter_contract(adapter)
    assert isinstance(adapter, ProviderAdapter)
    await adapter.initialize()
    health = await adapter.health_check()
    assert isinstance(health, ProviderHealth)
    assert isinstance(await adapter.connect(), ConnectionStatus)
    await adapter.close()


# ---- Authorized Providers ----

@pytest.mark.skipif(not LIVE, reason="authorized live tests are opt-in")
async def test_selected_provider_live(tmp_path: Path) -> None:
    settings = BrowserSettings(browser_data_dir=tmp_path)
    gateway = BrowserGateway(settings)
    await gateway.initialize()
    try:
        provider = gateway.selected_provider
        if provider == "gemini":
            pytest.skip("no approved Gemini subscription integration")
        response = await gateway.generate(
            BrowserRequest(
                provider=provider,
                messages=(BrowserMessage(role="user", content="Reply with: OK"),),
            )
        )
        assert response.text.strip()
    finally:
        await gateway.shutdown()
    reports = Path("reports")
    reports.mkdir(exist_ok=True)
    evidence = {"provider": provider, "at": datetime.now(UTC).isoformat()}
    (reports / f"verified-{provider}.json").write_text(json.dumps(evidence))


# ---- Browser Mode Release ----

class CapturingBrowserClient:
    def __init__(self) -> None:
        self.initialized = False
        self.closed = False
        self.submit_calls: list[BrowserRequest] = []
        self.lookup_calls: list[BrowserRequest] = []
        self.response_text = ""

    async def initialize(self) -> None:
        self.initialized = True

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(
            available=self.initialized,
            detail=None if self.initialized else "not initialized",
            status=ConnectionStatus.CONNECTED
            if self.initialized
            else ConnectionStatus.DISCONNECTED,
        )

    def integration_status(self) -> dict[str, Any]:
        return {"configured": True, "authenticated": self.initialized}

    async def connect(self) -> ConnectionStatus:
        self.initialized = True
        return ConnectionStatus.CONNECTED

    async def submit_and_capture(self, request: BrowserRequest) -> BrowserInteractionResult:
        self.submit_calls.append(request)
        answer = self.response_text or (f"Completed answer for: {request.messages[-1].content}")
        return BrowserInteractionResult(
            text=answer,
            provider_conversation_id="chatgpt-thread-release-test",
            model="ChatGPT website model",
            finish_reason="stop",
            metadata={
                "capture_source": "chatgpt_ui",
                "response_completed": True,
                "response_sha256": hashlib.sha256(answer.encode("utf-8")).hexdigest(),
                "response_character_count": len(answer),
            },
        )

    async def lookup_response(self, request: BrowserRequest) -> BrowserInteractionResult | None:
        self.lookup_calls.append(request)
        return None

    async def close(self) -> None:
        self.closed = True


def make_gateway(
    tmp_path: Path,
) -> tuple[BrowserGateway, CapturingBrowserClient]:
    client = CapturingBrowserClient()
    adapter = BrowserChatGPTAdapter(client)
    applications = ApplicationRegistry()
    applications.register(ApplicationDescriptor("chatgpt", "ChatGPT"), adapter)
    capabilities = CapabilityRegistry()
    capabilities.register_many("chatgpt", BROWSER_CAPABILITIES)
    settings = BrowserSettings(
        _env_file=None,
        browser_application="chatgpt",
        browser_chatgpt_mode="browser",
        browser_data_dir=tmp_path,
        browser_secret_store_key=SecretStr(Fernet.generate_key().decode("ascii")),
    )
    gateway = BrowserGateway(
        settings,
        application_registry=applications,
        capability_registry=capabilities,
    )
    return gateway, client


def make_request(prompt: str, request_id: str) -> BrowserRequest:
    return BrowserRequest(
        request_id=request_id,
        provider="chatgpt",
        account_id="release-test-account",
        conversation_id="release-test-conversation",
        messages=(BrowserMessage(role="user", content=prompt),),
    )


async def test_browser_mode_gateway_capture_persistence_and_idempotent_replay(
    tmp_path: Path,
) -> None:
    gateway, client = make_gateway(tmp_path)
    await gateway.initialize()
    try:
        first = make_request(
            "Explain the browser execution path",
            "release-request-1",
        )
        first_response = await gateway.generate(first)

        assert first_response.text == ("Completed answer for: Explain the browser execution path")
        assert first_response.metadata["execution_mode"] == "browser"
        assert first_response.metadata["provider_conversation_id"] == (
            "chatgpt-thread-release-test"
        )
        assert len(client.submit_calls) == 1

        replay = await gateway.generate(first)
        assert replay.text == first_response.text
        assert len(client.submit_calls) == 1

        second = make_request(
            "Continue with response persistence",
            "release-request-2",
        )
        second_response = await gateway.generate(second)
        assert second_response.text == ("Completed answer for: Continue with response persistence")
        assert len(client.submit_calls) == 2

        continuation = client.submit_calls[-1]
        assert continuation.metadata["provider_conversation_id"] == ("chatgpt-thread-release-test")
        assert [message.content for message in continuation.messages] == [
            "Explain the browser execution path",
            first_response.text,
            "Continue with response persistence",
        ]

        stored = await gateway.get_conversation(
            "release-test-conversation",
            provider="chatgpt",
            account_id="release-test-account",
        )
        assert stored is not None
        assert [item.message.content for item in stored.messages] == [
            "Explain the browser execution path",
            first_response.text,
            "Continue with response persistence",
            second_response.text,
        ]
        assert stored.provider_conversation_ids["chatgpt"] == ("chatgpt-thread-release-test")
    finally:
        await gateway.shutdown()


async def test_browser_mode_stream_emits_completed_capture(
    tmp_path: Path,
) -> None:
    gateway, client = make_gateway(tmp_path)
    await gateway.initialize()
    try:
        events = [
            event
            async for event in gateway.stream(
                make_request(
                    "Return a complete browser-captured answer",
                    "release-stream-1",
                )
            )
        ]
        assert [event.type for event in events] == [
            "text.delta",
            "response.completed",
        ]
        assert events[0].delta == (
            "Completed answer for: Return a complete browser-captured answer"
        )
        assert events[1].response is not None
        assert events[1].response.status.value == "completed"
        assert len(client.submit_calls) == 1
    finally:
        await gateway.shutdown()


async def test_browser_mode_preserves_long_response_without_truncation(
    tmp_path: Path,
) -> None:
    gateway, client = make_gateway(tmp_path)
    expected = "Complete response segment. " * 12000
    client.response_text = expected
    await gateway.initialize()
    try:
        response = await gateway.generate(
            make_request("Return a long response", "release-long-response")
        )
        assert response.text == expected
        assert len(response.text) == len(expected)
    finally:
        await gateway.shutdown()


# ---- Standalone ----

ROOT = Path(browser.__file__).parent
PROJECT_ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = {"ai_agent", "qito", "security_analyzer", "riftavyr_evolution"}


def _settings(tmp_path: Path, **values: object) -> BrowserSettings:
    return BrowserSettings(_env_file=None, browser_data_dir=tmp_path, **values)


def test_no_riftavyr_imports() -> None:
    for path in ROOT.rglob("*.py"):
        if ".venv" in path.parts:
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            assert not {n.split(".")[0].lower() for n in names} & FORBIDDEN, path


def test_public_import_from_clean_process(tmp_path: Path) -> None:
    code = "from browser import BrowserGateway, BrowserRequest, BrowserError"
    subprocess.run(
        [sys.executable, "-c", code],
        check=True,
        cwd=tmp_path,
        env={"PYTHONPATH": str(ROOT.parent)},
    )


def test_every_package_is_listed_for_install() -> None:
    project = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text())
    package_find = project["tool"]["setuptools"]["packages"]["find"]
    assert "browser*" in package_find["include"]
    assert project["tool"]["setuptools"]["package-dir"][""] == "src"
    assert project["project"]["scripts"]["riftavyr-browser-worker"] == "browser.worker:main"


async def test_startup_and_shutdown(tmp_path: Path) -> None:
    gateway = BrowserGateway(_settings(tmp_path, browser_headless=True))
    await gateway.initialize()
    try:
        assert (await gateway.health_check())["selected_provider"] == "chatgpt"
    finally:
        await gateway.shutdown()


async def test_initialize_fails_closed_without_encryption_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BROWSER_SECRET_STORE_KEY")
    gateway = BrowserGateway(_settings(tmp_path))
    with pytest.raises(ConfigurationError, match="encryption key"):
        await gateway.initialize()


def test_diagnostics_hide_secrets_and_report_verdicts(tmp_path: Path) -> None:
    secret = Fernet.generate_key().decode()
    settings = _settings(tmp_path, browser_secret_store_key=secret)
    report = collect(settings, tmp_path)
    assert secret not in str(report)
    assert set(report["providers"]) == {"chatgpt", "gemini"}
    assert report["providers"]["gemini"]["verdict"] == "UNAVAILABLE"
    assert report["providers"]["chatgpt"]["verdict"] == "BLOCKED"


# ---- Contracts ----

def test_request_generates_identifiers() -> None:
    request = BrowserRequest(
        provider="chatgpt",
        messages=(BrowserMessage(role="user", content="hello"),),
    )
    assert request.request_id
    assert request.correlation_id
    assert request.timeout_seconds == 120.0


def test_request_rejects_empty_messages() -> None:
    with pytest.raises(ValidationError):
        BrowserRequest(provider="chatgpt", messages=())


def test_response_does_not_invent_usage() -> None:
    response = BrowserResponse(
        request_id="r1",
        correlation_id="c1",
        provider="chatgpt",
        text="ok",
        status=ExecutionStatus.COMPLETED,
    )
    assert response.input_tokens is None
    assert response.output_tokens is None
    assert response.cost_usd is None


# ---- Engine Neutral ----

def test_browser_engine_has_no_provider_specific_code() -> None:
    for path in Path(pkg.__file__).parent.glob("*.py"):
        text = path.read_text().lower()
        assert "chatgpt" not in text and "gemini" not in text, path.name
