"""Typed AI Agent configuration."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from ai_agent.contracts.agents import AgentSpec
from ai_agent.contracts.common import Budget
from ai_agent.contracts.providers import ModelSpec, ProviderSpec

__all__ = ["RuntimeConfig", "QitoConfig", "BudgetConfig", "MemoryConfig", "MonitoringConfig", "RoutingConfig", "AIAgentConfig"]


@dataclass(frozen=True, slots=True)
class RuntimeConfig:
    default_timeout_sec: float = 60.0
    max_timeout_sec: float = 600.0
    max_retries: int = 2
    backoff_sec: float = 0.5
    max_concurrency: int = 8
    status_history: int = 10000
    shutdown_grace_sec: float = 10.0


@dataclass(frozen=True, slots=True)
class QitoConfig:
    """QITO is mandatory; there is nothing to configure."""


@dataclass(frozen=True, slots=True)
class BudgetConfig:
    default: Budget | None = None
    # Legacy compatibility fields; QITO measures usage and never enforces ceilings.
    enforce: bool = False
    block_unpriced: bool = False
    record_history: int = 50000


@dataclass(frozen=True, slots=True)
class MemoryConfig:
    backend: str = "in_memory"
    max_records_per_scope: int = 1000
    sqlite_path: str = "~/.local/share/riftavyr/ai_agent_memory.sqlite3"


@dataclass(frozen=True, slots=True)
class MonitoringConfig:
    enabled: bool = True
    event_buffer: int = 1000


@dataclass(frozen=True, slots=True)
class RoutingConfig:
    routes: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    default: tuple[str, ...] = ()
    pinned: tuple[str, ...] = ()  # providers always tried first, in configured order


@dataclass(frozen=True, slots=True)
class AIAgentConfig:
    schema_version: int = 1
    providers: tuple[ProviderSpec, ...] = ()
    models: tuple[ModelSpec, ...] = ()
    routing: RoutingConfig = field(default_factory=RoutingConfig)
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    runtime: RuntimeConfig = field(default_factory=RuntimeConfig)
    qito: QitoConfig = field(default_factory=QitoConfig)
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    agents: tuple[AgentSpec, ...] = ()
