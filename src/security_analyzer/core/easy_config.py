"""Load the optional single-file RIFTAVYR configuration."""
from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

import yaml

from ai_agent.config.connection import AI_OPTION_KEYS, resolve_api_key, resolve_connection, validate_ai_options
from security_analyzer.core import env_loader
from security_analyzer.core.ai_provider_registry import PROVIDERS as _PROVIDER_SPECS  # type: ignore[attr-defined]
from security_analyzer.core.env_loader import load_env_file

logger = logging.getLogger(__name__)

_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_MODES = {"quick", "standard", "deep", "diff"}

# provider -> (default base URL, LiteLLM model prefix, triage provider, triage key env)
# Backward-compatible tuple view derived from the central provider registry.
PROVIDERS = {
    name: (spec.default_base_url, spec.litellm_prefix, spec.triage_provider, spec.key_env)
    for name, spec in _PROVIDER_SPECS.items()
}
_SECRET_ENV = (
    "RIFTAVYR_LLM_API_KEY", "LLM_API_KEY", "DEDUPE_LLM_API_KEY", "ACTION_APPROVAL_API_KEY",
    "OPENAI_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY",
    "META_API_KEY", "ANTHROPIC_API_KEY", "RIFTAVYR_BURP_TOKEN",
    "DEEPSEEK_API_KEY", "MISTRAL_API_KEY", "TOGETHERAI_API_KEY", "TOGETHER_API_KEY",
    "XAI_API_KEY",
)
_AI_KEYS = AI_OPTION_KEYS


def _env(name: str) -> str:
    """Stripped value of an environment variable; unset and empty both mean ''."""
    return os.environ.get(name, "").strip()


def _env_flag(name: str):
    """True/False/'auto' from the environment, or None when unset or empty."""
    raw = _env(name).lower()
    if not raw:
        return None
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    if raw == "auto":
        return "auto"
    raise ValueError(f"{name} must be true, false, or auto")


def _ai_key(ai: dict, provider: str) -> tuple[str, str]:
    return resolve_api_key(ai, provider)


def _expand(value):
    if isinstance(value, str):
        return _ENV_REF.sub(lambda match: os.environ.get(match.group(1), ""), value).strip()
    if isinstance(value, dict):
        return {key: _expand(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand(item) for item in value]
    return value


def find_config(root: Path | None = None) -> Path | None:
    root = Path(root or Path.cwd()).expanduser().resolve()
    configured = os.environ.get("RIFTAVYR_CONFIG_FILE", "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        candidate = candidate.resolve()
        if not candidate.is_file():
            raise FileNotFoundError(
                f"RIFTAVYR_CONFIG_FILE points to a missing configuration file: {candidate}"
            )
        return candidate
    for relative in ("riftavyr.yaml", "config/riftavyr.yaml"):
        candidate = root / relative
        if candidate.is_file():
            return candidate
    return None


def _qito_ai_view(root: Path | None) -> dict | None:
    """Return the flat ``ai`` compatibility view owned by QITO, or None when absent.

    QITO is the single authority for transport selection. When ``config/settings.yaml``
    carries an ``ai`` block, that block wins over any legacy ``ai`` section in
    ``riftavyr.yaml``; literal ``api_key`` values are always stripped.
    """
    if root is not None:
        effective_root = Path(root).expanduser().resolve()
    else:
        env_root = os.environ.get("RIFTAVYR_PROJECT_ROOT", "").strip()
        effective_root = Path(env_root).expanduser().resolve() if env_root else Path.cwd().resolve()
    settings_path = effective_root / "config" / "settings.yaml"
    if os.environ.get("RIFTAVYR_SETTINGS_FILE", "").strip():
        # Explicit override: let the QITO loader resolve it.
        from qito.runtime_config import load_ai_execution_settings
        settings = load_ai_execution_settings()
        if not settings.source:
            return None
        # Only override when the file actually carries an ai block.
        try:
            document = yaml.safe_load(Path(settings.source).read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            return None
        if not isinstance(document, dict) or "ai" not in document or document.get("ai") is None:
            return None
        return _flatten_qito_ai(settings)
    if not settings_path.is_file():
        return None
    # Only override when the file actually carries an ai block; legacy projects
    # with a minimal settings.yaml (e.g. ``assessment: {}``) keep riftavyr.yaml ai.
    try:
        document = yaml.safe_load(settings_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    if not isinstance(document, dict) or "ai" not in document:
        return None
    if document.get("ai") is None:
        return None
    from qito.runtime_config import load_ai_execution_settings
    settings = load_ai_execution_settings(settings_path)
    return _flatten_qito_ai(settings)


def _flatten_qito_ai(settings) -> dict:
    view: dict = {"enabled": settings.enabled, "transport": settings.transport}
    if settings.transport == "api":
        view.update({
            "provider": settings.api.provider,
            "model": settings.api.model,
            "base_url": settings.api.base_url,
            "api_key_env": settings.api.api_key_env,
        })
    else:
        view["provider"] = settings.browser.provider
    return view


def load(root: Path | None = None) -> dict:
    # Native Kali/Ubuntu runs read the same .env file that Compose injects into
    # the scanner container. Existing process variables always take precedence.
    load_env_file(root)
    path = find_config(root)
    if path is None:
        ai_view = _qito_ai_view(root)
        return {"ai": ai_view} if ai_view is not None else {}
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Could not read {path}: {type(exc).__name__}") from exc
    if not isinstance(config, dict):
        raise ValueError("riftavyr.yaml must contain a YAML mapping")
    config = _expand(config)
    ai_view = _qito_ai_view(root)
    if ai_view is not None:
        legacy_ai = config.get("ai") if isinstance(config.get("ai"), dict) else {}
        merged = {**legacy_ai, **ai_view}
        merged.pop("api_key", None)
        config["ai"] = merged
    return config


def resolve_ai(config: dict) -> tuple[dict | None, str]:
    return resolve_connection(config.get("ai"))


def ai_enabled(config: dict) -> tuple[bool, str]:
    conn, reason = resolve_ai(config)
    return conn is not None, reason


def _side_model(ai: dict, name: str) -> str:
    value = ai.get(name) or ""
    if not isinstance(value, str):
        raise ValueError(f"ai.{name} must be a string")
    return value.strip()


def validate_ai_block(ai: dict) -> dict:
    return validate_ai_options(ai)


def apply_env(config: dict) -> None:
    conn, _ = resolve_ai(config)
    ai = config.get("ai") or {}
    if conn is not None:
        key, base_url = conn["key"], conn["base_url"]
        os.environ.update({
            "RIFTAVYR_LLM_API_KEY": key,
            "LLM_API_KEY": key,
            "LLM_API_BASE": base_url,
            "RIFTAVYR_AGENT_LLM": conn["litellm_id"],
            "RIFTAVYR_CONFIG_MANAGED": "1",
        })
        os.environ.setdefault("RIFTAVYR_AGENT_ACTION_APPROVALS", "1")
        os.environ["RIFTAVYR_AGENT_CONTEXT_AUTO_COMPACT"] = (
            "true" if ai.get("auto_compact", True) is not False else "false"
        )
        os.environ.setdefault("RIFTAVYR_AGENT_ACTION_APPROVAL_MODE", "auto")
        dedupe_model = _side_model(ai, "dedupe_model")
        if dedupe_model:
            os.environ.update({
                "RIFTAVYR_AGENT_DEDUPE_MODEL": dedupe_model,
                "DEDUPE_LLM_API_KEY": key,
                "DEDUPE_LLM_API_BASE": base_url,
            })
        approval_model = _side_model(ai, "approval_model")
        if approval_model:
            os.environ.update({
                "RIFTAVYR_AGENT_ACTION_APPROVAL_MODEL": approval_model,
                "ACTION_APPROVAL_API_KEY": key,
                "ACTION_APPROVAL_API_BASE": base_url,
            })
        triage_env = PROVIDERS[conn["provider"]][3]
        if triage_env:
            os.environ[triage_env] = key

    burp = config.get("burp") or {}
    if not isinstance(burp, dict):
        raise ValueError("burp must be a mapping")
    global LAST_BURP_DECISION
    use_burp, burp_env, why = _burp_decision(burp)
    LAST_BURP_DECISION = (use_burp, dict(burp_env), why)
    os.environ["RIFTAVYR_PROXY_PROVIDER"] = "burp" if use_burp else "native"
    os.environ["RIFTAVYR_BURP_ENABLED"] = "1" if use_burp else "0"
    os.environ["RIFTAVYR_BURP_REQUIRED"] = "1" if use_burp and burp_env["required"] else "0"
    if use_burp:
        os.environ["RIFTAVYR_BURP_URL"] = burp_env["url"]
        os.environ["RIFTAVYR_BURP_PROXY"] = burp_env["proxy"]


# (use_burp, values, reason) of the latest apply_env(); read by describe_sources().
LAST_BURP_DECISION: tuple[bool, dict, str] | None = None


def _burp_reachable(url: str, timeout: float = 1.5) -> bool:
    """Return True only when the RIFTAVYR bridge health API answers correctly.

    A TCP listener alone is insufficient: another service may own the port,
    and ambient HTTP_PROXY settings must never intercept this loopback check.
    """
    try:
        parsed = urlsplit(url)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            return False
        health_url = url.rstrip("/") + "/health"
        request = Request(health_url, headers={"Accept": "application/json"}, method="GET")  # noqa: S310
        opener = build_opener(ProxyHandler({}))
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                return False
            payload = response.read(4096)
        data = yaml.safe_load(payload)
        return isinstance(data, dict) and data.get("ok") is True and data.get("service") == "riftavyr-burp-bridge"
    except (OSError, ValueError, TypeError, yaml.YAMLError):
        return False


def _burp_decision(burp: dict) -> tuple[bool, dict, str]:
    """Decide Burp vs native capture. ``.env`` beats riftavyr.yaml beats defaults.

    Burp is used when enabled and not switched off. The CLI then calls
    :func:`fallback_if_burp_unreachable`; native capture is the alternative
    whenever the local bridge is not usable.
    """
    env_flag = _env_flag("RIFTAVYR_BURP_ENABLED")
    # An absent Burp section means native mode. "auto" is opt-in through an
    # explicit project setting; this avoids silently selecting an unconfigured bridge.
    flag = env_flag if env_flag is not None else burp.get("enabled", False)
    if flag not in (True, False, "true", "false", "on", "off", "auto"):
        raise ValueError("burp.enabled must be auto, true, or false")
    forced = _env("RIFTAVYR_PROXY_PROVIDER").lower()
    if forced not in ("", "auto", "burp", "native"):
        raise ValueError("RIFTAVYR_PROXY_PROVIDER must be auto, burp, or native")
    env_required = _env_flag("RIFTAVYR_BURP_REQUIRED")
    required = (env_required is True) if env_required is not None else burp.get("required") is True
    values = {
        "required": required, "forced": forced,
        "url": _env("RIFTAVYR_BURP_URL") or str(burp.get("api_url") or "http://127.0.0.1:1338"),
        "proxy": _env("RIFTAVYR_BURP_PROXY") or str(burp.get("proxy_listener") or "http://127.0.0.1:8080"),
    }
    if forced == "native":
        return False, values, "Burp switched off"
    if forced == "burp":
        return True, values, "Burp explicitly selected"
    if flag in (False, "false", "off"):
        return False, values, "Burp switched off"
    return True, values, "bridge enabled"


def fallback_if_burp_unreachable(timeout: float = 1.5) -> str | None:
    """Switch to native capture when Burp was selected but its bridge does not answer.

    Skipped when Burp is mandatory (``RIFTAVYR_BURP_REQUIRED``) or explicitly forced
    with ``RIFTAVYR_PROXY_PROVIDER=burp``; those fail closed later instead.
    """
    global LAST_BURP_DECISION
    if LAST_BURP_DECISION is None or not LAST_BURP_DECISION[0]:
        return None
    _use, values, _why = LAST_BURP_DECISION
    if values.get("required") or values.get("forced") == "burp":
        return None
    if _burp_reachable(values["url"], timeout):
        return None
    reason = f"Burp bridge not reachable at {values['url']}"
    os.environ["RIFTAVYR_PROXY_PROVIDER"] = "native"
    os.environ["RIFTAVYR_BURP_ENABLED"] = "0"
    os.environ["RIFTAVYR_BURP_REQUIRED"] = "0"
    LAST_BURP_DECISION = (False, values, reason)
    return reason


def auto_auth_profiles(out_dir: Path, target: str) -> tuple[Path | None, list[str]]:
    """Build the user A / user B identity file purely from ``.env`` values.

    The generated YAML only contains ``${VAR}`` references, never secrets.
    Names accepted per identity (``A`` or ``B``): ``USER_<X>_EMAIL``,
    ``USER_<X>_PASSWORD``, ``USER_<X>_TOKEN``, ``USER_<X>_ID`` (comma separated
    owned resource ids). ``RIFTAVYR_USER_<X>_*`` is accepted as an alias. A token
    gives a bearer identity; email + password needs ``RIFTAVYR_LOGIN_URL``.
    """
    def lookup(slot: str, field: str) -> tuple[str, str]:
        for prefix in ("USER_", "RIFTAVYR_USER_"):
            name = f"{prefix}{slot}_{field}"
            if _env(name):
                return _env(name), name
        return "", ""

    login_url, whoami_url = _env("RIFTAVYR_LOGIN_URL"), _env("RIFTAVYR_WHOAMI_URL")
    header_name = _env("RIFTAVYR_AUTH_HEADER") or "Authorization"
    header_prefix = os.environ.get("RIFTAVYR_AUTH_PREFIX", "Bearer").strip()
    identities: dict[str, dict] = {}
    notes: list[str] = []
    for slot in ("A", "B"):
        _email, email_name = lookup(slot, "EMAIL")
        _password, password_name = lookup(slot, "PASSWORD")
        _token, token_name = lookup(slot, "TOKEN")
        owned, _ = lookup(slot, "ID")
        entry: dict = {"role": "standard_user", "header_name": header_name, "header_prefix": header_prefix}
        if token_name:
            entry.update(auth_method="bearer_token", token=f"${{{token_name}}}")
        elif email_name and password_name:
            if not login_url:
                notes.append(f"user_{slot.lower()}: email/password found but RIFTAVYR_LOGIN_URL is empty; "
                             f"set it or use USER_{slot}_TOKEN")
                continue
            entry.update(
                auth_method="api_login", login_url=login_url,
                credentials={"username": f"${{{email_name}}}", "password": f"${{{password_name}}}"},
                token_json_path=_env("RIFTAVYR_TOKEN_JSON_PATH") or "access_token",
                refresh_token_json_path=_env("RIFTAVYR_REFRESH_JSON_PATH") or "refresh_token",
            )
        else:
            continue
        if whoami_url:
            entry["whoami_url"] = whoami_url
        if owned:
            entry["owned_resource_ids"] = [item.strip() for item in owned.split(",") if item.strip()]
        identities[f"user_{slot.lower()}"] = entry
    if not identities:
        return None, notes
    if len(identities) == 1:
        notes.append("only one identity configured; cross-user IDOR checks need user A and user B")
    document = {"verify_logout_invalidation": False, "identities": identities}
    key = hashlib.sha256((target + repr(document)).encode("utf-8")).hexdigest()[:16]
    path = Path(out_dir) / ".auth" / f"{key}.yaml"
    _write_private_yaml(path, document)
    return path, notes


def describe_sources(config: dict, *, auth_path: Path | None = None) -> list[str]:
    """Human-readable, secret-free summary of what was picked up from .env/config."""
    lines: list[str] = []
    loaded = env_loader.LAST_ENV_FILE
    lines.append(f".env      : {loaded}" if loaded else ".env      : not found (using process environment and riftavyr.yaml)")
    ai = config.get("ai") or {}
    conn, reason = resolve_ai(config)
    if conn is not None:
        _key, source = _ai_key(ai, conn["provider"])
        lines.append(f"AI creds  : found  model={conn['model']} provider={conn['provider']} key<-{source}")
    else:
        hint = {"no api_key": " - set RIFTAVYR_LLM_API_KEY in .env",
                "no model": " - set ai.model in riftavyr.yaml"}.get(reason, "")
        lines.append(f"AI creds  : missing ({reason}{hint})")
    burp = config.get("burp") or {}
    if LAST_BURP_DECISION is not None:
        use_burp, values, why = LAST_BURP_DECISION  # apply_env() already decided; env was rewritten since
    else:
        try:
            use_burp, values, why = _burp_decision(burp if isinstance(burp, dict) else {})
        except ValueError as exc:
            use_burp, values, why = False, {}, str(exc)
    if use_burp:
        lines.append(f"Burp      : on  api={values['url']} listener={values['proxy']} loopback bridge")
    else:
        lines.append(f"Burp      : off -> native browser capture ({why})")
    if auth_path is not None:
        try:
            names = ", ".join(yaml.safe_load(Path(auth_path).read_text(encoding="utf-8"))["identities"])
        except (OSError, yaml.YAMLError, KeyError, TypeError):
            names = "configured"
        lines.append(f"Identities: {names}")
    else:
        lines.append("Identities: none -> unauthenticated checks only (set USER_A_*/USER_B_* in .env)")
    return lines


def scrub_secret_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """Return an environment without AI credentials or the Burp bridge token."""
    source = os.environ if env is None else env
    return {key: value for key, value in source.items() if key not in _SECRET_ENV}


def warn_if_key_file_open(path: Path | None) -> str | None:
    """Warn if a literal AI or Burp token is stored in a broadly readable file."""
    if path is None or os.name == "nt":
        return None
    try:
        text = path.read_text(encoding="utf-8")
        mode = path.stat().st_mode
    except OSError:
        return None
    literal = re.search(r"^\s*(api_key|token):\s*[\"']?(?!\$\{)[^\s\"'#]+", text, re.M)
    if literal and mode & 0o077:
        return f"{path.name} contains a secret and is group/world-readable; run: chmod 600 {path.name}"
    return None


def _write_private_yaml(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent, text=True)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            yaml.safe_dump(data, stream, sort_keys=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def _bounded_int(value, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= result <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return result


def apply_settings(settings: dict, config: dict) -> dict:
    wordlist = config.get("wordlist") or {}
    if wordlist:
        if not isinstance(wordlist, dict):
            raise ValueError("wordlist must be a mapping")
        if wordlist.get("directories"):
            settings.setdefault("wordlists", {})["directories"] = str(wordlist["directories"])
    limits = config.get("limits") or {}
    if not isinstance(limits, dict):
        raise ValueError("limits must be a mapping")
    allowed_limits = {"max_concurrent_requests", "requests_per_host_per_sec", "max_total_requests", "max_scan_duration_sec"}
    unknown = set(limits) - allowed_limits
    if unknown:
        raise ValueError(f"Unsupported riftavyr.yaml limits: {', '.join(sorted(unknown))}")
    for key, value in limits.items():
        if key == "requests_per_host_per_sec":
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 1000:
                raise ValueError(f"limits.{key} must be between 0 and 1000")
            settings.setdefault("limits", {})[key] = value
        else:
            settings.setdefault("limits", {})[key] = _bounded_int(value, f"limits.{key}", 1, 10_000_000)
    scan = config.get("scan") or {}
    if not isinstance(scan, dict):
        raise ValueError("scan must be a mapping")
    mode = scan.get("mode", "deep")
    if mode not in _MODES:
        raise ValueError("scan.mode must be quick, standard, deep, or diff")
    if scan.get("output_root"):
        settings["output_root"] = str(scan["output_root"])

    ai = config.get("ai") or {}
    if not isinstance(ai, dict):
        raise ValueError("ai must be a mapping")
    conn, _ = resolve_ai(config)
    triage = settings.setdefault("ai_triage", {})
    triage_provider = PROVIDERS[conn["provider"]][2] if conn else None

    if conn and ai.get("triage", True) and triage_provider:
        model = _side_model(ai, "triage_model") or conn["model"]

        from ai_agent.providers.wire import endpoint_for

        endpoint = endpoint_for(conn["provider"], conn["base_url"], model)

        triage.update(
            {
                "enabled": True,
                "provider": triage_provider,
                "model": model,
                "endpoint_url": endpoint,
                "allowed_hosts": [],
            }
        )
    else:
        if conn and ai.get("triage", True):
            raise ValueError(
                f"ai.triage is not supported for ai.provider "
                f"{conn['provider']!r}; set ai.triage: false explicitly "
                "or use a supported provider"
            )

        triage["enabled"] = False
    # ``ai.engine`` is ignored for compatibility with older riftavyr.yaml files.
    validate_ai_block(ai)
    settings["agent_engine"] = {
        "enabled": conn is not None,
        "max_turns": _bounded_int(ai.get("max_turns", 80), "ai.max_turns", 1, 1000),
        "pause_timeout_sec": 3600.0,
    }
    settings["ai"] = {
        key: value for key, value in ai.items()
        if key not in {"api_key", "max_budget_usd", "budget_policy", "pause_timeout_sec"}
    }
    settings["ai"].setdefault("enabled", "auto")
    return settings
