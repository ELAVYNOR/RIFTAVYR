"""Central composition and lifecycle entry point for AI Agent."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping

from ai_agent.agents.catalog import PromptRuntime, builtin_specialists
from ai_agent.agents.registry import AgentFactory, AgentRegistry, RuntimeConstructor
from ai_agent.config.loader import load_config
from ai_agent.config.schema import AIAgentConfig
from ai_agent.contracts.common import AIRequest, AIResponse, StatusRecord
from ai_agent.contracts.context import QitoGateway
from ai_agent.contracts.lifecycle import LifecycleState
from ai_agent.contracts.memory import MemoryStore
from ai_agent.contracts.project import ProjectRegistration
from ai_agent.core.errors import AIAgentError, LifecycleError, QitoUnavailableError
from ai_agent.governance.usage import UsageService
from ai_agent.integrations.projects import ProjectRegistry
from ai_agent.integrations.qito.client import QitoContextClient, QitoManagedProvider, qito_importable
from ai_agent.memory.store import InMemoryMemoryStore
from ai_agent.models.registry import ModelRegistry
from ai_agent.models.router import ModelRouter
from ai_agent.monitoring.telemetry import Telemetry
from ai_agent.orchestration.orchestrator import Orchestrator
from ai_agent.prompts.registry import PromptRegistry
from ai_agent.providers.registry import ProviderFactory, ProviderRegistry
from ai_agent.skills.registry import SkillRegistry
from ai_agent.tools.registry import ToolRegistry
from ai_agent.verification.output import OutputVerifier

__all__ = ["AIAgentApp", "create_app"]


class AIAgentApp:
    def __init__(self, config: AIAgentConfig | Mapping[str, Any] | str | Path | None = None, *,
                 provider_factories: Mapping[str, ProviderFactory] | None = None,
                 agent_runtimes: Mapping[str, RuntimeConstructor] | None = None,
                 qito: QitoGateway | None = None, env: Mapping[str, str] | None = None) -> None:
        self.config = config if isinstance(config, AIAgentConfig) else load_config(config, env=env)
        self._factories = dict(provider_factories or {})
        self._runtimes = dict(agent_runtimes or {})
        self._injected_qito = qito
        self._env = os.environ if env is None else env
        self.state = LifecycleState.NEW
        self.init_order: list[str] = []
        self._closers: list[Callable[[], Awaitable[None]]] = []
        self.telemetry = Telemetry(self.config.monitoring.event_buffer, self.config.monitoring.enabled)
        self.projects = ProjectRegistry()
        self.providers = ProviderRegistry(self._env)
        self.models = ModelRegistry()
        self.router: ModelRouter | None = None
        self.usage: UsageService | None = None
        self.qito: QitoGateway | None = None
        self.agent_factory = AgentFactory()
        self.agents = AgentRegistry()
        self.tools = ToolRegistry()
        self.skills = SkillRegistry()
        self.prompts = PromptRegistry()
        self.memory: MemoryStore | None = None
        self.verifier: OutputVerifier | None = None
        self.orchestrator: Orchestrator | None = None

    @property
    def ready(self) -> bool:
        return self.state is LifecycleState.READY

    async def start(self) -> "AIAgentApp":
        if self.state is LifecycleState.READY:
            return self
        if self.state is not LifecycleState.NEW:
            raise LifecycleError(f"cannot start from state {self.state.value}")
        self.state = LifecycleState.INITIALIZING
        steps: tuple[tuple[str, Callable[[], Any]], ...] = (
            ("providers", self._init_providers), ("models", self._init_models), ("usage", self._init_usage),
            ("qito", self._init_qito), ("agent_factory", self._init_factory), ("root_agents", self._init_root_agents),
            ("specialists", self._init_specialists), ("tools_skills", self._init_tools_skills), ("memory", self._init_memory),
            ("verification", self._init_verification), ("monitoring", self._init_monitoring),
            ("orchestration", self._init_orchestration))
        try:
            for name, step in steps:
                step()
                self.init_order.append(name)
        except BaseException as exc:
            await self._cleanup()
            self.state = LifecycleState.FAILED
            if isinstance(exc, AIAgentError):
                raise
            if isinstance(exc, Exception):
                raise LifecycleError(f"initialization failed in step {len(self.init_order) + 1}: {type(exc).__name__}") from exc
            raise
        self.state = LifecycleState.READY
        self.telemetry.emit("started", steps=len(self.init_order))
        return self

    async def stop(self) -> None:
        if self.state in (LifecycleState.CLOSED, LifecycleState.NEW):
            self.state = LifecycleState.CLOSED
            return
        self.state = LifecycleState.SHUTTING_DOWN
        try:
            if self.orchestrator is not None:
                await self.orchestrator.drain(self.config.runtime.shutdown_grace_sec)
        finally:
            try:
                await self._cleanup()
            finally:
                self.state = LifecycleState.CLOSED

    async def _cleanup(self) -> None:
        closers, self._closers = self._closers[::-1], []
        for close in closers:
            try:
                await close()
            except Exception:  # noqa: BLE001 - keep closing the remaining resources
                self.telemetry.emit("close_failed")

    # -- init steps -----------------------------------------------------------------------------
    def _init_providers(self) -> None:
        # AI Agent retains provider/model metadata for task compatibility only.
        # Actual transport construction, credentials and execution belong to QITO.
        kinds = {spec.kind for spec in self.config.providers}
        for kind in kinds:
            self.providers.register_factory(
                kind,
                lambda spec, _env: QitoManagedProvider(spec.name),
            )
        self._closers.append(self.providers.aclose)
        self.providers.configure(self.config.providers)

    def _init_models(self) -> None:
        for spec in self.config.models:
            self.models.add(spec)
        self.router = ModelRouter(self.providers, self.models, self.config.routing)

    def _init_usage(self) -> None:
        b = self.config.budget
        self.usage = UsageService(b.default, enforce=b.enforce, block_unpriced=b.block_unpriced, history=b.record_history)

    def _init_qito(self) -> None:
        injected = self._injected_qito
        if injected is not None and callable(getattr(injected, "execute", None)) \
                and callable(getattr(injected, "aclose", None)):
            self.qito = injected
        elif qito_importable():
            if injected is not None:
                self.telemetry.emit("qito_gateway_replaced")
            self.qito = QitoContextClient()
        else:
            raise QitoUnavailableError("qito is required but not importable")
        # Do not export provider objects or credentials from AI Agent into QITO.
        # QITO constructs and registers the configured transport from settings.yaml.
        self._closers.append(self.qito.aclose)

    def _init_factory(self) -> None:
        for name, ctor in {"default": PromptRuntime, **self._runtimes}.items():
            self.agent_factory.register_runtime(name, ctor)

    def _init_root_agents(self) -> None:
        for spec in self.config.agents:
            if spec.role == "root":
                self.agents.add(spec)

    def _init_specialists(self) -> None:
        for spec in self.config.agents:
            if spec.role == "specialist":
                self.agents.add(spec)
        configured = {a.agent_id for a in self.config.agents}
        for builtin in builtin_specialists():
            if builtin.agent_id not in configured:
                self.agents.add(builtin)
        try:
            from ai_agent.agents.engine_specialists import register_engine_specialists

            added = register_engine_specialists(self.agents)
            self.telemetry.emit("engine_specialists", added=added)
        except ImportError as exc:  # no project bound: engine specialists need project profiles
            self.telemetry.emit("engine_specialists_unavailable", reason=str(exc)[:120])

    def _init_tools_skills(self) -> None:
        from ai_agent.tools.engine_tools import register_engine_tools

        register_engine_tools(self.tools)
        self.skills.load_library()
        self.prompts.load_library()
        self.telemetry.emit("tools_ready", tools=len(self.tools.specs()), skills=len(self.skills))

    def _init_memory(self) -> None:
        if self.config.memory.backend == "sqlite":
            from ai_agent.memory.sqlite_store import SQLiteMemoryStore

            self.memory = SQLiteMemoryStore(
                self.config.memory.sqlite_path,
                self.config.memory.max_records_per_scope,
            )
        else:
            self.memory = InMemoryMemoryStore(
                self.config.memory.max_records_per_scope
            )

    def _init_verification(self) -> None:
        self.verifier = OutputVerifier()

    def _init_monitoring(self) -> None:
        self.telemetry.emit("monitoring_ready")

    def _init_orchestration(self) -> None:
        assert self.router and self.usage and self.memory and self.verifier
        self.orchestrator = Orchestrator(
            config=self.config, router=self.router, usage=self.usage, qito=self.qito, agents=self.agents,
            factory=self.agent_factory, tools=self.tools, memory=self.memory, verifier=self.verifier,
            telemetry=self.telemetry, projects=self.projects,
            prompts=self.prompts, skills=self.skills)

    # -- runtime --------------------------------------------------------------------------------
    def register_project(self, registration: ProjectRegistration, *, replace: bool = False) -> None:
        self.projects.register(registration, replace=replace)
        caps = registration.capabilities
        if caps.tools is not None:
            self.tools.attach_provider(registration.project, caps.tools)
        else:
            self.tools.detach_provider(registration.project)
        if caps.telemetry is not None:
            self.telemetry.add_sink(caps.telemetry.emit, project=registration.project)
        else:
            self.telemetry.remove_sink(registration.project)
        if caps.qito_adapter is not None and hasattr(self.qito, "register_adapter"):
            self.qito.register_adapter(caps.qito_adapter)  # type: ignore[union-attr]

    async def execute(self, request: AIRequest) -> AIResponse:
        if not self.ready or self.orchestrator is None:
            raise LifecycleError("AI Agent is not ready")
        return await self.orchestrator.execute(request)

    def cancel(self, request_id: str, *, project: str) -> bool:
        return bool(self.orchestrator and self.orchestrator.cancel(request_id, project))

    def status(self, request_id: str) -> StatusRecord | None:
        return self.orchestrator.status(request_id) if self.orchestrator else None


async def create_app(config: AIAgentConfig | Mapping[str, Any] | str | Path | None = None, **kwargs: Any) -> AIAgentApp:
    return await AIAgentApp(config, **kwargs).start()
