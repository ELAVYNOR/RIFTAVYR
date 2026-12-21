"""Configuration loading and validation. Unknown keys are rejected, never silently ignored."""
from __future__ import annotations

from riftavyr_local import environment
import json
import os
from pathlib import Path
from typing import Any, Mapping

from ai_agent.config.schema import (AIAgentConfig, BudgetConfig, MemoryConfig, MonitoringConfig, QitoConfig,
                                    RoutingConfig, RuntimeConfig)
from ai_agent.contracts.agents import AgentSpec, SpecialistSpec
from ai_agent.contracts.common import Budget
from ai_agent.contracts.providers import ModelSpec, ProviderSpec
from ai_agent.contracts.tools import ToolRisk
from ai_agent.core.errors import AIAgentError, ConfigurationError

__all__ = ["CONFIG_ENV", "load_config", "parse_config", "resolve_secret"]

CONFIG_ENV = "RIFTAVYR_AI_AGENT_CONFIG"
_TOP = {"schema_version", "providers", "models", "routing", "budget", "runtime", "qito", "memory", "monitoring", "agents"}


def _section(raw: Any, allowed: set[str], where: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ConfigurationError(f"{where} must be a mapping")
    extra = set(raw) - allowed
    if extra:
        raise ConfigurationError(f"unknown key(s) in {where}: {', '.join(sorted(map(str, extra)))}")
    return dict(raw)


def _list(raw: Any, where: str) -> list[Any]:
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ConfigurationError(f"{where} must be a list")
    return list(raw)


def _provider(raw: Any) -> ProviderSpec:
    if isinstance(raw, Mapping) and "api_key" in raw:
        raise ConfigurationError("providers[].api_key is not allowed; use api_key_env to reference an environment variable")
    data = _section(raw, {"name", "kind", "base_url", "api_key_env", "local", "enabled", "required", "options"}, "providers[]")
    return ProviderSpec(
        name=str(data.get("name", "")), kind=str(data.get("kind", "")), base_url=str(data.get("base_url", "")),
        api_key_env=str(data.get("api_key_env", "")), local=bool(data.get("local", False)),
        enabled=bool(data.get("enabled", True)), required=bool(data.get("required", False)),
        options=dict(data.get("options") or {}))


def _model(raw: Any) -> ModelSpec:
    keys = {"model_id", "provider", "context_window", "max_output_tokens", "supports_structured_output", "supports_tools",
            "input_cost_per_1k", "output_cost_per_1k", "tasks", "quality"}
    d = _section(raw, keys, "models[]")
    return ModelSpec(
        model_id=str(d.get("model_id", "")), provider=str(d.get("provider", "")),
        context_window=int(d.get("context_window", 8192)), max_output_tokens=int(d.get("max_output_tokens", 2048)),
        supports_structured_output=bool(d.get("supports_structured_output", True)),
        supports_tools=bool(d.get("supports_tools", False)),
        input_cost_per_1k=None if d.get("input_cost_per_1k") is None else float(d["input_cost_per_1k"]),
        output_cost_per_1k=None if d.get("output_cost_per_1k") is None else float(d["output_cost_per_1k"]),
        tasks=tuple(map(str, d.get("tasks") or ())), quality=int(d.get("quality", 1)))


def _budget(raw: Any) -> Budget | None:
    if raw is None:
        return None
    d = _section(raw, {"budget_id", "max_cost_usd", "max_input_tokens", "max_output_tokens", "max_total_tokens"}, "budget.default")
    return Budget(**d)


def _agent(raw: Any) -> AgentSpec:
    keys = {"agent_id", "role", "description", "task_types", "tools", "skills", "prompt_id", "runtime",
            "required_capabilities", "max_tool_risk", "max_turns", "domain"}
    d = _section(raw, keys, "agents[]")
    role = str(d.get("role", "root"))
    if role not in ("root", "specialist"):
        raise ConfigurationError(f"agent role must be root or specialist, got {role!r}")
    try:
        risk = ToolRisk[str(d.get("max_tool_risk", "read_only")).upper()]
    except KeyError as exc:
        raise ConfigurationError(f"unknown max_tool_risk {d.get('max_tool_risk')!r}") from exc
    common = dict(
        agent_id=str(d.get("agent_id", "")), description=str(d.get("description", "")),
        task_types=tuple(map(str, d.get("task_types") or ())), tools=tuple(map(str, d.get("tools") or ())),
        skills=tuple(map(str, d.get("skills") or ())), prompt_id=str(d.get("prompt_id", "")),
        runtime=str(d.get("runtime", "default")), required_capabilities=tuple(map(str, d.get("required_capabilities") or ())),
        max_tool_risk=risk, max_turns=int(d.get("max_turns", 24)))
    if role == "specialist":
        return SpecialistSpec(domain=str(d.get("domain", "")), **common)
    return AgentSpec(role="root", **common)


def parse_config(raw: Mapping[str, Any] | None) -> AIAgentConfig:
    try:
        data = _section(raw, _TOP, "ai_agent config")
        if int(data.get("schema_version", 1)) != 1:
            raise ConfigurationError("unsupported schema_version")
        routing = _section(data.get("routing"), {"routes", "default", "pinned"}, "routing")
        budget = _section(data.get("budget"), {"default", "enforce", "block_unpriced", "record_history"}, "budget")
        qito = _section(data.get("qito"), {"enabled", "required"}, "qito")
        if qito.get("enabled") is False or qito.get("required") is False:
            raise ConfigurationError("QITO is mandatory and cannot be disabled")
        cfg = AIAgentConfig(
            providers=tuple(_provider(p) for p in _list(data.get("providers"), "providers")),
            models=tuple(_model(m) for m in _list(data.get("models"), "models")),
            routing=RoutingConfig(
                routes={str(k): tuple(map(str, v)) for k, v in (routing.get("routes") or {}).items()},
                default=tuple(map(str, routing.get("default") or ())),
                pinned=tuple(map(str, routing.get("pinned") or ()))),
            budget=BudgetConfig(default=_budget(budget.get("default")), enforce=False,
                                block_unpriced=False,
                                record_history=int(budget.get("record_history", 50000))),
            runtime=RuntimeConfig(**_section(data.get("runtime"), set(RuntimeConfig.__dataclass_fields__), "runtime")),
            qito=QitoConfig(),
            memory=MemoryConfig(**_section(data.get("memory"), set(MemoryConfig.__dataclass_fields__), "memory")),
            monitoring=MonitoringConfig(**_section(data.get("monitoring"), set(MonitoringConfig.__dataclass_fields__), "monitoring")),
            agents=tuple(_agent(a) for a in _list(data.get("agents"), "agents")))
        _validate(cfg)
        return cfg
    except AIAgentError:
        raise
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"invalid AI Agent configuration: {exc}") from exc


def _validate(cfg: AIAgentConfig) -> None:
    names = [p.name for p in cfg.providers]
    if len(set(names)) != len(names):
        raise ConfigurationError("duplicate provider names")
    for p in cfg.providers:
        p.validate()
    keys = [m.key for m in cfg.models]
    if len(set(keys)) != len(keys):
        raise ConfigurationError("duplicate model entries")
    for m in cfg.models:
        m.validate()
        if m.provider not in names:
            raise ConfigurationError(f"model {m.key!r} references unknown provider {m.provider!r}")
    for task, entries in {**cfg.routing.routes, "default": cfg.routing.default}.items():
        for entry in entries:
            provider = entry.split("/", 1)[0]
            if provider not in names:
                raise ConfigurationError(f"route {task!r} references unknown provider {provider!r}")
    for provider in cfg.routing.pinned:
        if provider not in names:
            raise ConfigurationError(
                f"routing.pinned references unknown provider {provider!r}"
            )
    if len(set(cfg.routing.pinned)) != len(cfg.routing.pinned):
        raise ConfigurationError("routing.pinned contains duplicate providers")
    ids = [a.agent_id for a in cfg.agents]
    if len(set(ids)) != len(ids) or not all(ids):
        raise ConfigurationError("agents need unique non-empty agent_id values")
    r = cfg.runtime
    if r.max_retries < 0 or r.max_concurrency < 1 or r.default_timeout_sec <= 0 or r.max_timeout_sec < r.default_timeout_sec:
        raise ConfigurationError("invalid runtime limits")
    if cfg.budget.default is not None:
        cfg.budget.default.validate()
    if cfg.memory.backend not in {"in_memory", "sqlite"}:
        raise ConfigurationError("memory.backend must be 'in_memory' or 'sqlite'")
    if cfg.memory.max_records_per_scope < 1:
        raise ConfigurationError("memory.max_records_per_scope must be positive")
    if not isinstance(cfg.memory.sqlite_path, str) or not cfg.memory.sqlite_path.strip():
        raise ConfigurationError("memory.sqlite_path must not be empty")


def load_config(source: Mapping[str, Any] | str | Path | None = None, *, env: Mapping[str, str] | None = None) -> AIAgentConfig:
    """Load from a mapping, a YAML/JSON file, or RIFTAVYR_AI_AGENT_CONFIG; empty defaults otherwise."""
    environ = environment() if env is None else env
    if source is None:
        configured = environ.get(CONFIG_ENV, "").strip()
        source = Path(configured) if configured else None
    if source is None:
        return parse_config({})
    if isinstance(source, Mapping):
        return parse_config(source)
    path = Path(source)
    if not path.is_file():
        raise ConfigurationError(f"AI Agent config file not found: {path}")
    text = path.read_text(encoding="utf-8")
    try:
        if path.suffix.lower() == ".json":
            raw = json.loads(text)
        else:
            import yaml
            raw = yaml.safe_load(text)
    except Exception as exc:  # noqa: BLE001 - surface any parser failure as a configuration error
        raise ConfigurationError(f"cannot parse {path.name}: {type(exc).__name__}") from exc
    return parse_config(raw or {})


def resolve_secret(spec: ProviderSpec, env: Mapping[str, str] | None = None) -> str | None:
    """Resolve a provider credential from its referenced environment variable only."""
    if not spec.api_key_env:
        return None
    value = (environment() if env is None else env).get(spec.api_key_env, "").strip()
    return value or None
