"""Security Analyzer step 2: configuration, scope files and the scope engine.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_05_config_easy_config_and_scope_cli.py
- tests/test_06_scope_and_example_config_files.py
- tests/test_07_scope_engine_dns_rebinding_registry.py
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
for _entry in (str(_SRC), str(_SRC / "riftavyr_evolution" / "python")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from security_analyzer.core import env_loader  # noqa: E402

_SCRUB_PREFIXES = ("RIFTAVYR_", "ACTION_APPROVAL_", "DEDUPE_LLM_", "SECURITY_ANALYZER_")
_SCRUB_SUFFIXES = ("_API_KEY", "_API_BASE")


@pytest.fixture(autouse=True)
def _hermetic_environment() -> Iterator[None]:
    """Scrub RIFTAVYR/provider variables and block fallback .env discovery for every test."""
    saved = dict(os.environ)
    original_fallback_env_files = env_loader._fallback_env_files
    env_loader._fallback_env_files = lambda: []
    for key in list(os.environ):
        if key.startswith(_SCRUB_PREFIXES) or key.endswith(_SCRUB_SUFFIXES):
            del os.environ[key]
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)
        env_loader._fallback_env_files = original_fallback_env_files


# ==========================================================================
# Source section 1/3: test_config_integrity__easy_config.py
# ==========================================================================
from pathlib import Path as Path__06_scope_and_example_confi  # noqa: E402

import pytest as _merge_pytest  # noqa: E402
import pytest as pytest__06_scope_and_example_confi  # noqa: E402
import yaml  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_05_config_easy_config_and_scope_cli.py
# ============================================================================
# ============================================================================
# merged from test_config_integrity.py
# ============================================================================
"""Config source-of-truth, parseability, secret patterns, and safe defaults."""

import json  # noqa: E402
import re  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402

from security_analyzer.core.env_loader import resolve_flag  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / "config"
SKIP_DIRS = {".venv", "build", "dist", "output", "node_modules", ".git", "__pycache__", "nuclei-templates"}
SKIP_FILES = {"riftavyr.yaml", "scope.yaml", "cloud_scope.yaml", "auth_profiles.yaml", "mcp_servers.json"}
SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", "auto", " TRUE "])
def test_resolve_flag_accepts_true_spellings_from_environment(value: str, monkeypatch) -> None:
    monkeypatch.setenv("RIFTAVYR_TEST_FLAG", value)
    assert resolve_flag(False, "RIFTAVYR_TEST_FLAG") is True


@pytest.mark.parametrize("value", ["0", "false", "no", "off", " FALSE "])
def test_resolve_flag_accepts_false_spellings_from_environment(value: str, monkeypatch) -> None:
    monkeypatch.setenv("RIFTAVYR_TEST_FLAG", value)
    assert resolve_flag(True, "RIFTAVYR_TEST_FLAG") is False


def test_resolve_flag_uses_yaml_when_environment_is_unset(monkeypatch) -> None:
    monkeypatch.delenv("RIFTAVYR_TEST_FLAG", raising=False)
    assert resolve_flag("auto", "RIFTAVYR_TEST_FLAG") is True
    assert resolve_flag("off", "RIFTAVYR_TEST_FLAG") is False


class _ConfigLoader(yaml.SafeLoader):
    pass


_ConfigLoader.add_constructor(
    "tag:yaml.org,2002:python/name:pymdownx.superfences.fence_code_format",
    lambda loader, node: node.value,
)


def _config_files():
    for path in ROOT.rglob("*"):
        if path.is_file() and path.suffix in {".yaml", ".yml", ".json"}:
            rel = path.relative_to(ROOT)
            if not (set(rel.parts) & SKIP_DIRS) and path.name not in SKIP_FILES:
                yield path


def test_single_config_folder_has_no_packaged_copy() -> None:
    assert not (ROOT / "src" / "security_analyzer" / "data" / "config").exists()
    assert (LOCAL / "settings.yaml").is_file()


def test_direct_network_setting_is_auto_in_settings() -> None:
    local = yaml.safe_load((LOCAL / "settings.yaml").read_text(encoding="utf-8"))
    assert local["scanner_tools"]["allow_direct_network_tools"] == "auto"


@pytest.mark.parametrize("path", list(_config_files()), ids=lambda p: str(p.relative_to(ROOT)))
def test_file_parses(path: Path) -> None:
    content = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        json.loads(content)
    else:
        list(yaml.load_all(content, Loader=_ConfigLoader))


@pytest.mark.parametrize("path", list(_config_files()), ids=lambda p: str(p.relative_to(ROOT)))
def test_no_literal_secrets(path: Path) -> None:
    assert not SECRET_RE.search(path.read_text(encoding="utf-8")), f"secret-like value in {path}"


def test_example_has_no_scope_yaml_dependency() -> None:
    example = yaml.safe_load((LOCAL / "example.yaml").read_text(encoding="utf-8"))
    assert set(example) == {"riftavyr", "auth_profiles"}
    assert not (LOCAL / "scope.yaml").exists()
    assert "${USER_A_PASSWORD}" in str(example["auth_profiles"])


def test_settings_validate() -> None:
    from security_analyzer.core.config_validation import validate_settings

    validate_settings(yaml.safe_load((LOCAL / "settings.yaml").read_text(encoding="utf-8")) or {})


def test_settings_reject_spend_pause_policy() -> None:
    from security_analyzer.core.config_validation import validate_settings
    from security_analyzer.core.exceptions import ConfigurationError

    with pytest.raises(ConfigurationError, match="QITO measures usage only"):
        validate_settings({"agent_engine": {"budget_policy": "pause"}})


# ============================================================================
# merged from test_easy_config.py
# ============================================================================


from security_analyzer.core import easy_config as ec  # noqa: E402

AI_ENV = [
    "RIFTAVYR_LLM_API_KEY", "LLM_API_KEY", "LLM_API_BASE", "RIFTAVYR_AGENT_LLM",
    "RIFTAVYR_CONFIG_MANAGED", "RIFTAVYR_AGENT_DEDUPE_MODEL", "DEDUPE_LLM_API_KEY",
    "DEDUPE_LLM_API_BASE", "RIFTAVYR_AGENT_ACTION_APPROVAL_MODEL",
    "ACTION_APPROVAL_API_KEY", "ACTION_APPROVAL_API_BASE", "OPENAI_API_KEY",
    "RIFTAVYR_AGENT_ACTION_APPROVALS", "RIFTAVYR_AGENT_ACTION_APPROVAL_MODE",
    "OPENROUTER_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY", "META_API_KEY",
    "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY", "MISTRAL_API_KEY",
    "TOGETHERAI_API_KEY", "TOGETHER_API_KEY", "XAI_API_KEY",
    "RIFTAVYR_BURP_TOKEN", "RIFTAVYR_PROXY_PROVIDER",
    "RIFTAVYR_BURP_ENABLED", "RIFTAVYR_BURP_REQUIRED",
]


@pytest.fixture(autouse=False)
def clean_env(monkeypatch):
    for key in AI_ENV:
        monkeypatch.delenv(key, raising=False)


def cfg(**ai):
    base = {
        "enabled": "auto", "provider": "openai", "model": "gpt-4.1",
        "api_key": "sk-test",
    }
    base.update(ai)
    return {"ai": base}


@_merge_pytest.mark.usefixtures('clean_env')
def test_off_without_key():
    assert ec.ai_enabled(cfg(api_key="")) == (False, "no api_key")


@_merge_pytest.mark.usefixtures('clean_env')
def test_off_without_model():
    assert ec.ai_enabled(cfg(model=""))[1] == "no model"


@_merge_pytest.mark.usefixtures('clean_env')
def test_disabled_flag():
    assert ec.ai_enabled(cfg(enabled=False)) == (False, "disabled in riftavyr.yaml")


@_merge_pytest.mark.usefixtures('clean_env')
def test_http_base_url_rejected():
    assert ec.ai_enabled(cfg(provider="custom", base_url="http://x.example/v1"))[0] is False


@_merge_pytest.mark.usefixtures('clean_env')
def test_unknown_provider():
    assert "unknown" in ec.ai_enabled(cfg(provider="nope"))[1]


@_merge_pytest.mark.usefixtures('clean_env')
def test_env_var_key_fallback(monkeypatch):
    monkeypatch.setenv("RIFTAVYR_LLM_API_KEY", "from-env")
    assert ec.ai_enabled(cfg(api_key=""))[0] is True


@_merge_pytest.mark.usefixtures('clean_env')
def test_provider_inferred_from_legacy_base_url():
    conn, _ = ec.resolve_ai({"ai": {
        "base_url": "https://openrouter.ai/api/v1", "model": "openai/gpt-4.1",
        "api_key": "k",
    }})
    assert conn["provider"] == "openrouter"
    assert conn["litellm_id"] == "openai/gpt-4.1"


@_merge_pytest.mark.usefixtures('clean_env')
@pytest.mark.parametrize(("provider", "model", "expected"), [
    ("openai", "gpt-4.1", "gpt-4.1"),
    ("anthropic", "claude-sonnet-4", "anthropic/claude-sonnet-4"),
    ("gemini", "gemini-2.5-pro", "gemini/gemini-2.5-pro"),
    ("openrouter", "x/y", "x/y"),
    ("groq", "llama-3.3-70b", "groq/llama-3.3-70b"),
])
def test_litellm_id(provider, model, expected):
    conn, _ = ec.resolve_ai(cfg(provider=provider, model=model))
    assert conn["litellm_id"] == expected


@_merge_pytest.mark.usefixtures('clean_env')
def test_custom_requires_base_url_and_prefixes_openai():
    assert ec.ai_enabled(cfg(provider="custom", model="m"))[0] is False
    conn, _ = ec.resolve_ai(cfg(
        provider="custom", model="m", base_url="https://llm.example/v1/",
    ))
    assert conn["litellm_id"] == "openai/m"
    assert conn["base_url"] == "https://llm.example/v1"


@_merge_pytest.mark.usefixtures('clean_env')
def test_apply_env_fans_out_one_key():
    ec.apply_env(cfg())
    assert os.environ["LLM_API_KEY"] == os.environ["RIFTAVYR_LLM_API_KEY"] == "sk-test"
    assert os.environ["OPENAI_API_KEY"] == "sk-test"
    assert os.environ["RIFTAVYR_CONFIG_MANAGED"] == "1"
    assert os.environ["RIFTAVYR_AGENT_ACTION_APPROVALS"] == "1"
    assert os.environ["RIFTAVYR_AGENT_ACTION_APPROVAL_MODE"] == "auto"


@_merge_pytest.mark.usefixtures('clean_env')
def test_apply_env_preserves_explicit_action_approval_settings(monkeypatch):
    monkeypatch.setenv("RIFTAVYR_AGENT_ACTION_APPROVALS", "0")
    monkeypatch.setenv("RIFTAVYR_AGENT_ACTION_APPROVAL_MODE", "ask")
    ec.apply_env(cfg())
    assert os.environ["RIFTAVYR_AGENT_ACTION_APPROVALS"] == "0"
    assert os.environ["RIFTAVYR_AGENT_ACTION_APPROVAL_MODE"] == "ask"


@_merge_pytest.mark.usefixtures('clean_env')
def test_apply_env_does_not_set_openai_key_for_other_providers():
    ec.apply_env(cfg(provider="anthropic", model="claude-x"))
    assert "OPENAI_API_KEY" not in os.environ
    assert os.environ["RIFTAVYR_AGENT_LLM"] == "anthropic/claude-x"


@_merge_pytest.mark.usefixtures('clean_env')
def test_apply_env_off_sets_nothing():
    ec.apply_env(cfg(api_key=""))
    assert "LLM_API_KEY" not in os.environ
    assert os.environ["RIFTAVYR_PROXY_PROVIDER"] == "native"


@_merge_pytest.mark.usefixtures('clean_env')
def test_side_models_reuse_main_connection_by_default():
    ec.apply_env(cfg())
    assert "RIFTAVYR_AGENT_DEDUPE_MODEL" not in os.environ
    assert "ACTION_APPROVAL_API_KEY" not in os.environ


@_merge_pytest.mark.usefixtures('clean_env')
def test_side_models_set_connection_when_configured():
    ec.apply_env(cfg(dedupe_model="gpt-4.1-mini", approval_model="gpt-4.1-mini"))
    assert os.environ["RIFTAVYR_AGENT_DEDUPE_MODEL"] == "gpt-4.1-mini"
    assert os.environ["DEDUPE_LLM_API_KEY"] == "sk-test"
    assert os.environ["ACTION_APPROVAL_API_KEY"] == "sk-test"


@_merge_pytest.mark.usefixtures('clean_env')
def test_settings_triage_on_and_model_override():
    settings = ec.apply_settings({}, cfg(triage_model="gpt-4.1-mini"))
    assert settings["ai_triage"]["enabled"] is True
    assert settings["ai_triage"]["model"] == "gpt-4.1-mini"
    assert settings["ai_triage"]["endpoint_url"] == "https://api.openai.com/v1/chat/completions"


@_merge_pytest.mark.usefixtures('clean_env')
@pytest.mark.parametrize("provider,endpoint", [
    ("anthropic", "https://api.anthropic.com/v1/messages"),
    ("deepseek", "https://api.deepseek.com/chat/completions"),
    ("mistral", "https://api.mistral.ai/v1/chat/completions"),
    ("together", "https://api.together.ai/v1/chat/completions"),
    ("xai", "https://api.x.ai/v1/chat/completions"),
])
def test_supported_cloud_triage_providers(provider, endpoint):
    from security_analyzer.ai.triage import OptionalAiTriage

    settings = ec.apply_settings({}, cfg(provider=provider, model="provider-model"))
    assert settings["ai_triage"]["enabled"] is True
    assert settings["ai_triage"]["provider"] == provider
    triage = OptionalAiTriage(settings)
    assert triage._endpoint() == endpoint


@_merge_pytest.mark.usefixtures('clean_env')
def test_anthropic_triage_uses_central_qito_completion(monkeypatch):
    from security_analyzer.ai import triage as triage_module

    settings = ec.apply_settings(
        {}, cfg(provider="anthropic", model="claude-sonnet-test")
    )
    triage = triage_module.OptionalAiTriage(settings)
    observed = {}

    def complete(conn, **kwargs):
        observed.update(conn=conn, **kwargs)
        return SimpleNamespace(text='{"ok":true}', input_tokens=1, output_tokens=1, cost_usd=None,
                               request_id="request", context_status="optimized")

    monkeypatch.setattr(triage_module, "complete_text_sync", complete)
    assert triage._complete("anthropic-key", "prompt", 300) == '{"ok":true}'
    assert observed["conn"].provider == "anthropic"
    assert observed["conn"].base_url == "https://api.anthropic.com/v1"
    assert observed["conn"].api_key == "anthropic-key"
    assert observed["qito_task_type"] == "triage"


@_merge_pytest.mark.usefixtures('clean_env')
def test_custom_triage_provider_remains_fail_closed():
    with pytest.raises(ValueError, match="ai.triage is not supported"):
        ec.apply_settings(
            {}, cfg(provider="custom", base_url="https://custom.example", model="m")
        )
    assert ec.apply_settings({}, cfg(api_key=""))["ai_triage"]["enabled"] is False


@_merge_pytest.mark.usefixtures('clean_env')
def test_gemini_triage_endpoint():
    settings = ec.apply_settings({}, cfg(provider="gemini", model="gemini-2.5-flash"))
    assert settings["ai_triage"]["endpoint_url"].endswith(
        "/models/gemini-2.5-flash:generateContent"
    )


@_merge_pytest.mark.usefixtures('clean_env')
def test_engine_budget_and_turns():
    settings = ec.apply_settings({}, cfg(max_budget_usd=5, max_turns=40))
    assert settings["agent_engine"] == {
        "enabled": True,
        "max_turns": 40,
        "pause_timeout_sec": 3600.0,
    }


@_merge_pytest.mark.usefixtures('clean_env')
@pytest.mark.parametrize("bad", [0, -1, True, "ten"])
def test_legacy_budget_ignored(bad):
    settings = ec.apply_settings({}, cfg(max_budget_usd=bad))
    assert "max_budget_usd" not in settings["agent_engine"]


@_merge_pytest.mark.usefixtures('clean_env')
def test_scrub_secret_env():
    env = {"PATH": "/bin", "LLM_API_KEY": "x", "RIFTAVYR_BURP_TOKEN": "t", "HOME": "/h"}
    assert ec.scrub_secret_env(env) == {"PATH": "/bin", "HOME": "/h"}


@_merge_pytest.mark.usefixtures('clean_env')
def test_resource_governor_child_does_not_receive_ai_keys(monkeypatch):
    import json
    import sys

    from security_analyzer.core.resource_governor import ResourceGovernor

    monkeypatch.setenv("LLM_API_KEY", "private-llm-key")
    monkeypatch.setenv("RIFTAVYR_BURP_TOKEN", "private-burp-token")
    result = ResourceGovernor({}).run_process(
        [sys.executable, "-c", "import json,os; print(json.dumps({k: os.getenv(k) for k in ('LLM_API_KEY','RIFTAVYR_BURP_TOKEN')}))"],
        timeout_sec=5,
    )
    assert json.loads(result.stdout) == {"LLM_API_KEY": None, "RIFTAVYR_BURP_TOKEN": None}


@_merge_pytest.mark.usefixtures('clean_env')
def test_key_file_permission_warning(tmp_path):
    path = tmp_path / "riftavyr.yaml"
    path.write_text("ai:\n  api_key: sk-live-123\n", encoding="utf-8")
    os.chmod(path, 0o644)
    assert "chmod 600" in ec.warn_if_key_file_open(path)
    os.chmod(path, 0o600)
    assert ec.warn_if_key_file_open(path) is None
    path.write_text("ai:\n  api_key: ${RIFTAVYR_LLM_API_KEY}\n", encoding="utf-8")
    os.chmod(path, 0o644)
    assert ec.warn_if_key_file_open(path) is None


# ==========================================================================
# Source section 2/3: test_scope_cli_yaml_union.py
# ==========================================================================
from pathlib import Path  # noqa: E402


def test_cli_target_context_is_created_without_scope_yaml():
    from security_analyzer.core.target_context import TargetContext

    engine = TargetContext("https://cli.example/")
    assert engine.policy.root_host == "cli.example"
    assert engine.evaluate_url("https://cli.example/", check_dns=False).allowed
    assert engine.evaluate_url("https://api.cli.example/", check_dns=False).allowed
    assert not engine.evaluate_url("https://unrelated.example/", check_dns=False).allowed


def test_scope_yaml_loader_is_not_used_by_cli_target_context():
    from security_analyzer.core.target_context import TargetContext

    engine = TargetContext("https://cli.example/")
    assert engine.policy.allowed_domains == ("cli.example",)
    assert engine.policy.include_subdomains is True


# ==========================================================================
# Source section 3/3: test_step1_step2_automation__step2_ease_of_use.py
# ==========================================================================
# ============================================================================
# merged from test_step1_step2_automation.py
# ============================================================================
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402


def _load_script(name: str):
    from scripts import checks

    return getattr(checks, name)


def test_step2_wiring_check_passes_current_pipeline():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/checks.py"), "check-wiring"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "All Step 2 wiring checks passed." in result.stdout


def test_folder2_parity_check_accepts_direct_reference_and_writes_report(tmp_path, monkeypatch):
    script = _load_script("check_folder2_parity")
    project = tmp_path / "project"
    skills = project / "local-skills"
    tools = project / "local-tools"
    prompt = project / "local-prompt.jinja"
    skills.mkdir(parents=True)
    tools.mkdir()
    prompt.write_text("local prompt\n", encoding="utf-8")
    monkeypatch.setattr(script, "PROJECT_ROOT", project)
    monkeypatch.setattr(script, "F1_SKILLS", skills)
    monkeypatch.setattr(script, "F1_TOOLS", tools)
    monkeypatch.setattr(script, "F1_PROMPT", prompt)

    reference = tmp_path / "reference"
    (reference / "skills").mkdir(parents=True)
    (reference / "tools").mkdir()
    (reference / "agents/prompts").mkdir(parents=True)
    (reference / "agents/prompts/system_prompt.jinja").write_text(
        "reference prompt\n", encoding="utf-8",
    )

    assert script.main([str(reference)]) == 0
    summary = (project / "docs/FOLDER2_GAP_SUMMARY.md").read_text(encoding="utf-8")
    assert "## Verdict: NO ACTION NEEDED" in summary
    assert "folder1=1 lines, Reference=1 lines" in summary


def test_folder2_parity_check_fails_on_missing_skill_or_tool(tmp_path, monkeypatch):
    script = _load_script("check_folder2_parity")
    project = tmp_path / "project"
    local_skills = project / "local-skills"
    local_tools = project / "local-tools"
    local_skills.mkdir(parents=True)
    local_tools.mkdir()
    monkeypatch.setattr(script, "PROJECT_ROOT", project)
    monkeypatch.setattr(script, "F1_SKILLS", local_skills)
    monkeypatch.setattr(script, "F1_TOOLS", local_tools)
    monkeypatch.setattr(script, "F1_PROMPT", project / "missing-prompt.jinja")

    reference = tmp_path / "reference/reference"
    (reference / "skills/new-skill").mkdir(parents=True)
    (reference / "skills/new-skill/README.md").write_text("skill\n", encoding="utf-8")
    (reference / "tools/new_tool").mkdir(parents=True)

    assert script.main([str(reference.parent)]) == 1
    summary = (project / "docs/FOLDER2_GAP_SUMMARY.md").read_text(encoding="utf-8")
    assert "new-skill/README.md" in summary
    assert "new_tool" in summary
    assert "## Verdict: ACTION NEEDED" in summary


# ============================================================================
# merged from test_step2_ease_of_use.py
# ============================================================================

import pytest  # noqa: E402


def _load_init_module():
    from scripts.ops import riftavyr_init

    return riftavyr_init


def test_init_backup_preserves_existing_file(tmp_path):
    module = _load_init_module()
    target = tmp_path / "config" / "scope.yaml"
    target.parent.mkdir()
    target.write_text("allowed_domains:\\n  - old.example\\n", encoding="utf-8")

    backup = module._backup_existing(target)

    assert backup is not None
    assert backup.is_file()
    assert backup.read_text(encoding="utf-8") == "allowed_domains:\\n  - old.example\\n"
    assert target.read_text(encoding="utf-8") == "allowed_domains:\\n  - old.example\\n"


def test_atomic_write_sets_private_permissions(tmp_path):
    module = _load_init_module()
    target = tmp_path / "config" / "riftavyr.yaml"

    module._atomic_write(target, "scan:\\n  mode: standard\\n")

    assert target.read_text(encoding="utf-8") == "scan:\\n  mode: standard\\n"
    assert target.stat().st_mode & 0o777 == 0o600


def test_login_profile_rejects_out_of_scope_host(tmp_path, monkeypatch):
    module = _load_init_module()
    answers = iter(["y", "https://evil.example/login", "operator"])
    monkeypatch.setattr(module, "_ask", lambda *_args, **_kwargs: next(answers))
    monkeypatch.setattr(module.getpass, "getpass", lambda *_args: "not-a-real-secret")

    assert module._configure_api_login(tmp_path, "example.com", False) is False
    assert not (tmp_path / "config" / "auth_profiles.yaml").exists()


def test_cli_has_view_command():
    from security_analyzer.cli import build_parser

    args = build_parser().parse_args(["view", "scan-123"])
    assert args.command == "view"
    assert args.scan_id == "scan-123"


def test_release_tag_injection(tmp_path):

    from scripts.ops import inject_release_tag as module
    installer = tmp_path / "install.sh"
    installer.write_text("RIFTAVYR_VERSION=${RIFTAVYR_VERSION:-DEFAULT_RELEASE_TAG}\\n", encoding="utf-8")

    module.inject_release_tag(installer, "0.2.1")

    assert "RIFTAVYR_VERSION=${RIFTAVYR_VERSION:-v0.2.1}" in installer.read_text(encoding="utf-8")


def test_cli_target_does_not_read_or_create_scope_file(tmp_path):
    from security_analyzer.core.target_context import TargetContext

    config_dir = tmp_path / "config"
    config_dir.mkdir()
    engine = TargetContext("https://security.myonne.com/session")
    assert engine.policy.root_host == "security.myonne.com"
    assert engine.evaluate_url("https://api.security.myonne.com/", check_dns=False).allowed
    assert not engine.evaluate_url("https://api.partner.example/", check_dns=False).allowed
    assert not (config_dir / "scope.yaml").exists()


# ============================================================================
# Merged from legacy tests/test_06_scope_and_example_config_files.py
# ============================================================================
CLOUD_SCOPE = """\
schema_version: 1
providers:
  aws: {enabled: false, account_ids: [], regions: [], profile: "", principal_arns: []}
  azure: {enabled: false, subscription_ids: [], tenant_ids: []}
  gcp: {enabled: false, project_ids: [], principals: []}
  kubernetes: {enabled: false, contexts: [], namespaces: [], include_cluster_scoped: false, api_server_hosts: [], api_server_cidrs: []}
  docker: {enabled: false, contexts: [], inspect_containers: false}
"""

def test_target_policy_fingerprint_is_stable_and_target_sensitive() -> None:
    from security_analyzer.core.target_context import TargetContext

    first = TargetContext("https://example.com")
    same = TargetContext("https://example.com/")
    other = TargetContext("https://other.example")
    assert first.policy.fingerprint() == same.policy.fingerprint()
    assert first.policy.fingerprint() != other.policy.fingerprint()


def test_target_policy_roundtrips_through_to_dict() -> None:
    from security_analyzer.core.target_context import TargetContext

    policy = TargetContext("https://example.com").policy
    assert policy.to_dict()["root_host"] == "example.com"
    assert policy.to_dict()["source"] == "cli_target"


def test_private_lab_target_is_not_implicitly_authorized() -> None:
    from security_analyzer.core.target_context import TargetContext

    engine = TargetContext("http://127.0.0.1:3000")
    assert not engine.evaluate_url("http://127.0.0.1:3000/", check_dns=False).allowed


def test_target_context_accepts_subdomains_of_cli_target() -> None:
    from security_analyzer.core.target_context import TargetContext

    engine = TargetContext("https://example.com")
    assert engine.evaluate_url("https://api.example.com/", check_dns=False).allowed
    assert not engine.evaluate_url("https://example.com.attacker.invalid/", check_dns=False).allowed


def test_public_target_context_does_not_enable_private_ips() -> None:
    from security_analyzer.core.target_context import TargetContext

    assert TargetContext("https://example.com").policy.allow_private_ips is False


def test_cloud_scope_providers_are_disabled_by_default() -> None:
    data = yaml.safe_load(CLOUD_SCOPE)
    assert data["schema_version"] == 1
    assert set(data["providers"]) == {"aws", "azure", "gcp", "kubernetes", "docker"}
    assert all(provider["enabled"] is False for provider in data["providers"].values())


def test_auth_profiles_example_uses_env_placeholders_only() -> None:
    example = yaml.safe_load((Path__06_scope_and_example_confi(__file__).resolve().parents[1] / "config/example.yaml").read_text())
    data = example["auth_profiles"]
    assert set(data["identities"]) == {"user_a", "user_b"}
    assert data["identities"]["user_a"]["credentials"]["password"].startswith("${")
    assert data["identities"]["user_b"]["token"].startswith("${")


# ============================================================================
# Merged from legacy tests/test_07_scope_engine_dns_rebinding_registry.py
# ============================================================================
# ==========================================================================
# Source section 1/2: test_scope_dns_rebinding__engine_property.py
# ==========================================================================
# ============================================================================
# merged from test_scope_dns_rebinding.py
# ============================================================================
"""Repeated DNS checks must reject private answers and expose public IP pins."""

import socket  # noqa: E402

from security_analyzer.core.scope_engine import ScopeEngine as ScopeEngine__07_scope_engine_dns_rebind  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as ScopePolicy__07_scope_engine_dns_rebind  # noqa: E402


def _engine() -> ScopeEngine__07_scope_engine_dns_rebind:
    return ScopeEngine__07_scope_engine_dns_rebind(ScopePolicy__07_scope_engine_dns_rebind(allowed_domains=["example.com"], allowed_ports=[443], allowed_schemes=["https"]))


def _answer(*ips: str):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]


def test_mixed_public_and_private_answers_are_rejected(monkeypatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answer("93.184.216.34", "127.0.0.1"))
    assert not _engine().evaluate_url("https://example.com/", check_dns=True).allowed


def test_second_lookup_returning_private_ip_is_rejected(monkeypatch) -> None:
    answers = iter([_answer("93.184.216.34"), _answer("10.0.0.5")])
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: next(answers))
    engine = _engine()
    assert engine.evaluate_url("https://example.com/", check_dns=True).allowed
    assert not engine.evaluate_url("https://example.com/", check_dns=True).allowed


def test_allowed_decision_exposes_resolved_ips_for_pinning(monkeypatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answer("93.184.216.34"))
    decision = _engine().evaluate_url("https://example.com/", check_dns=True)
    assert decision.allowed
    assert decision.resolved_ips == ("93.184.216.34",)


# ============================================================================
# merged from test_scope_engine_property.py
# ============================================================================
"""Property and attack-shape checks for scope decisions."""

import pytest  # noqa: E402

try:
    from hypothesis import given
    from hypothesis import strategies as st
except ImportError:  # optional in lightweight runtime images; installed by the dev extra
    given = None
    st = None


def _engine__m2() -> ScopeEngine__07_scope_engine_dns_rebind:
    return ScopeEngine__07_scope_engine_dns_rebind(ScopePolicy__07_scope_engine_dns_rebind(allowed_domains=["example.com"], include_subdomains=False,
                                   allowed_schemes=["https"], allowed_ports=[443],
                                   excluded_paths=["/logout"], allow_private_ips=False))


ENGINE = _engine__m2()
if given is not None and st is not None:
    FOREIGN_HOST = st.from_regex(r"[a-z0-9]{1,12}(\\.[a-z0-9]{1,12}){1,3}", fullmatch=True).filter(
        lambda host: host != "example.com"
    )

    @given(host=FOREIGN_HOST)
    def test_foreign_host_is_never_allowed(host: str) -> None:
        assert not ENGINE.evaluate_url(f"https://{host}/", check_dns=False).allowed

    @given(port=st.integers(min_value=1, max_value=65535).filter(lambda value: value != 443))
    def test_other_ports_are_never_allowed(port: int) -> None:
        assert not ENGINE.evaluate_url(f"https://example.com:{port}/", check_dns=False).allowed
else:
    def test_foreign_host_is_never_allowed() -> None:
        pytest__06_scope_and_example_confi.skip("install the project dev extra to run Hypothesis property tests")

    def test_other_ports_are_never_allowed() -> None:
        pytest__06_scope_and_example_confi.skip("install the project dev extra to run Hypothesis property tests")


@pytest__06_scope_and_example_confi.mark.parametrize("url", [
    "https://example.com.evil.com/", "https://example.com@evil.com/",
    "https://evil.com#@example.com/", "https://evil.com/?u=https://example.com/",
    "http://example.com/", "https://example.com:8443/", "https://sub.example.com/",
    "https://2130706433/", "https://[::1]/", "https://example.com/logout",
    "https://example.com/LOGOUT/", "https://example.com//logout",
    "https://example.com/%2e%2e/logout", "https://example.com/%252e%252e/logout",
    "https://example.com/logout;jsessionid=1", "https://example.com/a/../logout",
])
def test_bypass_shapes_are_denied(url: str) -> None:
    assert not ENGINE.evaluate_url(url, check_dns=False).allowed, url


def test_in_scope_url_is_allowed_without_dns() -> None:
    assert ENGINE.evaluate_url("https://example.com/api/items", check_dns=False).allowed


def test_host_header_mismatch_is_denied() -> None:
    decision = ENGINE.evaluate_url("https://example.com/", headers={"Host": "evil.com"}, check_dns=False)
    assert not decision.allowed


# ==========================================================================
# Source section 2/2: test_active_scope_registry.py
# ==========================================================================
