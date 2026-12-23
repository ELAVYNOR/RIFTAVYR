from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from qito import QITO, load_ai_execution_settings  # noqa: E402


def _write_settings(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


def test_loads_api_transport_from_settings_yaml(tmp_path: Path) -> None:
    path = _write_settings(
        tmp_path / "config" / "settings.yaml",
        """ai:
  enabled: true
  transport: api
  api:
    provider: openai
    model: gpt-4o
    base_url: https://api.openai.com/v1
    api_key_env: RIFTAVYR_LLM_API_KEY
  browser:
    provider: chatgpt
    profile: default
""",
    )
    settings = load_ai_execution_settings(path)
    assert settings.enabled is True
    assert settings.transport == "api"
    assert settings.api.provider == "openai"
    assert settings.api.model == "gpt-4o"
    assert settings.api.api_key_env == "RIFTAVYR_LLM_API_KEY"


def test_loads_browser_transport_without_api_credentials(tmp_path: Path) -> None:
    path = _write_settings(
        tmp_path / "settings.yaml",
        """ai:
  enabled: true
  transport: browser
  browser:
    provider: chatgpt
    profile: work
""",
    )
    settings = load_ai_execution_settings(path)
    assert settings.transport == "browser"
    assert settings.browser.provider == "chatgpt"
    assert settings.browser.profile == "work"
    assert settings.api.api_key_env == "RIFTAVYR_LLM_API_KEY"


def test_qito_owns_runtime_config_and_scoped_controller_inherits_it(tmp_path: Path) -> None:
    path = _write_settings(
        tmp_path / "settings.yaml",
        """ai:
  enabled: true
  transport: browser
  browser:
    provider: chatgpt
    profile: default
""",
    )
    qito = QITO(settings_path=path)
    assert qito.ai_settings.transport == "browser"
    assert qito.scoped().ai_settings == qito.ai_settings


def test_qito_can_reload_the_authoritative_settings_file(tmp_path: Path) -> None:
    path = _write_settings(
        tmp_path / "settings.yaml",
        """ai:
  enabled: true
  transport: browser
  browser: {provider: chatgpt, profile: default}
""",
    )
    qito = QITO(settings_path=path)
    path.write_text(
        """ai:
  enabled: true
  transport: api
  api: {provider: openai, model: gpt-4o, base_url: https://api.openai.com/v1}
""",
        encoding="utf-8",
    )
    assert qito.reload_ai_settings(path).transport == "api"


@pytest.mark.parametrize(
    "body, message",
    [
        ("ai: {enabled: true, transport: automatic}\n", "ai.transport"),
        ("ai: {enabled: true, transport: api, api: {provider: openai}}\n", "ai.api.model"),
        ("ai: {enabled: true, transport: api, api: {provider: openai, model: gpt-4o, base_url: http://bad.test}}\n", "HTTPS"),
        ("ai: {enabled: true, transport: browser, browser: {provider: gemini}}\n", "chatgpt"),
        ("ai: {enabled: true, transport: api, api: {provider: openai, model: gpt-4o, base_url: https://api.openai.com/v1, api_key: secret}}\n", "unknown ai.api"),
    ],
)
def test_rejects_invalid_or_secret_bearing_configuration(tmp_path: Path, body: str, message: str) -> None:
    path = _write_settings(tmp_path / "settings.yaml", body)
    with pytest.raises(ValueError, match=message):
        load_ai_execution_settings(path)


def test_missing_discovered_settings_file_uses_disabled_default(tmp_path: Path) -> None:
    settings = load_ai_execution_settings(environ={"RIFTAVYR_PROJECT_ROOT": str(tmp_path)})
    assert settings.enabled is False


def test_scanner_compatibility_view_uses_settings_yaml_not_riftavyr_yaml(tmp_path: Path) -> None:
    from security_analyzer.core.easy_config import load as load_riftavyr_config

    (tmp_path / "riftavyr.yaml").write_text(
        """scan: {mode: deep}
ai: {provider: legacy-provider, model: legacy-model, api_key: must-not-be-used}
""",
        encoding="utf-8",
    )
    _write_settings(
        tmp_path / "config" / "settings.yaml",
        """ai:
  enabled: true
  transport: api
  api: {provider: openai, model: gpt-4o, base_url: https://api.openai.com/v1}
""",
    )
    config = load_riftavyr_config(tmp_path)
    assert config["ai"]["provider"] == "openai"
    assert config["ai"]["model"] == "gpt-4o"
    assert "api_key" not in config["ai"]


def test_browser_selection_is_not_silently_converted_to_api(tmp_path: Path) -> None:
    from security_analyzer.core.easy_config import load as load_riftavyr_config
    from security_analyzer.core.easy_config import resolve_ai

    (tmp_path / "riftavyr.yaml").write_text("scan: {mode: deep}\n", encoding="utf-8")
    _write_settings(
        tmp_path / "config" / "settings.yaml",
        """ai:
  enabled: true
  transport: browser
  browser: {provider: chatgpt, profile: default}
""",
    )
    config = load_riftavyr_config(tmp_path)
    connection, reason = resolve_ai(config)
    assert connection is None
    assert "browser transport selected" in reason
