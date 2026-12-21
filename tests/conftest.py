from __future__ import annotations

import shutil
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_FALLBACK = "ai:\n  enabled: true\n  transport: api\n  api:\n    provider: meta\n    model: muse-spark-1.3\n    base_url: https://api.meta.ai/v1\n    api_key_env: RIFTAVYR_LLM_API_KEY\n  browser:\n    provider: chatgpt\n    profile: default\n"


@pytest.fixture
def qito_project_root(tmp_path, monkeypatch):
    config = tmp_path / "config"
    config.mkdir()
    for name in ("settings.yaml", "settings.example.yaml"):
        source = _REPO / "config" / name
        if source.is_file():
            shutil.copy(source, config / "settings.yaml")
            break
    else:
        (config / "settings.yaml").write_text(_FALLBACK, encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
    return tmp_path


@pytest.fixture
def offline_qito(monkeypatch):
    """Use the configured API path with an in-memory transport for this test."""
    from qito import QITO, configured_transport
    from qito.runtime_config import AIExecutionSettings, APITransportSettings

    def create(transport, provider="p", model="m", *, input_rate=None, output_rate=None):
        settings = AIExecutionSettings(
            enabled=True,
            transport="api",
            api=APITransportSettings(
                provider=provider,
                model=model,
                base_url="https://offline.invalid/v1",
                api_key_env="RIFTAVYR_UNIT_TEST_KEY",
                input_cost_per_1k=input_rate,
                output_cost_per_1k=output_rate,
            ),
        )
        monkeypatch.setattr(
            configured_transport,
            "OpenAICompatibleTransport",
            lambda config, credentials: transport,
        )
        return QITO(ai_settings=settings)

    return create
