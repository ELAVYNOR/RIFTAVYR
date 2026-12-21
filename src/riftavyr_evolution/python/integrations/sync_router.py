"""RIFTAVYR Evolution's project-specific synchronous adapter over AI Agent."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import os
import threading
import time
import weakref
from pathlib import Path
from typing import Any, Iterator

from ai_agent import api
from ai_agent.config.schema import (
    AIAgentConfig,
    BudgetConfig,
    QitoConfig,
    RoutingConfig,
    RuntimeConfig,
)
from ai_agent.contracts.common import (
    AIRequest,
    AIResponse,
    ModelPreference,
    ProjectIdentity,
    StatusRecord,
    TaskType,
    new_id,
)
from ai_agent.contracts.model_io import ModelRequest, ModelResponse
from ai_agent.contracts.providers import ModelSpec, ProviderSpec
from ai_agent.core.errors import (
    AIAgentError,
    BudgetExhaustedError,
    DuplicateRequestError,
    InvalidModelOutputError,
)
from ai_agent.governance.ledger import UsageLedger
from ai_agent.integrations.sync_bridge import default_bridge
from ai_agent.main import AIAgentApp
from ai_agent.providers.sync import (
    Provider,
    ProviderError,
    SyncPolicy,
    SyncProviderAdapter,
)

from ai.guard import grounding, parse_json_object

CONFIG_NAME = "ai.json"
PROJECT = "riftavyr_evolution"
_TASKS = {
    task: TaskType(task)
    for task in ("root_cause", "hypothesis", "plan_review", "summarize", "codegen")
}


def load_ai_config(root: Path) -> dict[str, Any]:
    path = root / "config" / CONFIG_NAME
    if path.is_symlink() or not path.is_file():
        raise ValueError("config/ai.json missing")

    config = json.loads(path.read_text(encoding="utf-8"))
    for key in ("providers", "routes", "timeout_seconds", "max_retries"):
        if key not in config:
            raise ValueError(f"ai config missing {key}")

    for task, provider_names in config["routes"].items():
        for provider_name in provider_names:
            if provider_name not in config["providers"]:
                raise ValueError(
                    f"route {task} references unknown provider {provider_name}"
                )
    return config


def fit_prompt(prompt: str, max_tokens: int, context_tokens: int) -> str:
    budget_chars = max(512, (context_tokens - max_tokens) * 4)
    if len(prompt) <= budget_chars:
        return prompt

    head, marker, tail = prompt.partition("CONTEXT_JSON:")
    if not marker:
        return prompt[:budget_chars]

    try:
        context = json.loads(tail)
    except json.JSONDecodeError:
        return prompt[:budget_chars]

    items = context.get("items", [])
    while (
        items
        and len(head) + len(marker) + len(json.dumps(context, sort_keys=True))
        > budget_chars
    ):
        removed = items.pop()
        if removed.get("id") in context.get("evidence_ids", []):
            context["evidence_ids"].remove(removed["id"])

    context["truncated"] = True
    return f"{head}{marker}{json.dumps(context, sort_keys=True)}"


class EvolutionPolicy(SyncPolicy):
    """Evolution-owned budget, schema, grounding and legacy usage policy."""

    def __init__(self) -> None:
        self.inflight: dict[str, tuple[ModelRequest, "EvolutionModelRouter", threading.Event]] = {}

    def request(self, request_id: str) -> ModelRequest | None:
        entry = self.inflight.get(request_id)
        if entry is None and ".r" in request_id:
            base, suffix = request_id.rsplit(".r", 1)
            if suffix.isdigit():
                entry = self.inflight.get(base)
        return entry[0] if entry is not None else None

    def router_for(self, request: ModelRequest) -> "EvolutionModelRouter":
        for original, router, _ in tuple(self.inflight.values()):
            if original is request:
                return router
        raise ProviderError("no Evolution request context for provider completion", False)

    @contextlib.contextmanager
    def guard(self, provider: Provider) -> Iterator[None]:
        yield

    def validate(self, request: ModelRequest, text: str) -> None:
        return None

    def finish(
        self,
        provider: Provider,
        request: ModelRequest,
        outcome: dict[str, Any],
    ) -> None:
        router = self.router_for(request)
        cost = outcome["cost"]
        params = {
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "timeout": float(router.cfg["timeout_seconds"]),
        }

        response = ModelResponse(
            ok=bool(outcome["ok"]),
            task=request.task,
            provider=provider.name,
            model=provider.model,
            model_version=provider.version,
            prompt_version=request.prompt_version,
            request_hash=request.digest(),
            text=outcome["text"],
            tokens_in=outcome["tokens_in"],
            tokens_out=outcome["tokens_out"],
            latency_ms=outcome["latency_ms"],
            attempts=1,
            error=outcome["error"],
            schema_errors=outcome["schema_errors"],
            cost_usd=float(cost or 0.0),
        )

        grounded: bool | None = None
        if cost is None and outcome["text"]:
            params["cost_source"] = "unknown"
        elif outcome["text"]:
            params["cost_source"] = "configured_rate"

        if outcome["ok"] and request.schema:
            response.parsed = parse_json_object(outcome["text"])
            grounded = grounding(
                response.parsed,
                set(request.context_ids),
            )["supported"]

        router.ledger.record(response, params, grounded)
        if response.ok:
            for original, owner, recorded in tuple(self.inflight.values()):
                if original is request and owner is router:
                    recorded.set()
                    break


class EvolutionModelRouter:
    """Evolution compatibility API; all model execution uses ai_agent.api."""

    def __init__(
        self,
        root: str | Path,
        usage_db: str | Path | None = None,
        providers: dict[str, Provider] | None = None,
    ) -> None:
        from runtime_paths import runtime_root
        self.root = Path(root)
        self.cfg = load_ai_config(self.root)
        self.project_root = self._find_project_root()
        self.providers: dict[str, Provider] = (
            providers if providers is not None else {}
        )

        if providers is None:
            from ai.providers import build_evolution_provider

            for name, spec in self.cfg["providers"].items():
                shared = spec.get("kind") == "security_analyzer"
                if (
                    not spec.get("local", False)
                    and not self.cfg.get("external_enabled", False)
                    and not shared
                ):
                    continue
                provider_cfg = dict(spec)
                if shared:
                    provider_cfg["project_root"] = self.project_root
                self.providers[name] = build_evolution_provider(
                    name,
                    provider_cfg,
                )

        self.started = time.time()
        self.ledger = UsageLedger(
            usage_db or runtime_root(self.root) / "state" / "intelligence.db"
        )
        self._injected = providers is not None
        self._lease: api.AppLease | None = None
        self._finalizer: weakref.finalize | None = None
        self._lease_lock = threading.Lock()
        self._closed = False

    def _find_project_root(self) -> Path | None:
        override = os.environ.get("RIFTAVYR_PROJECT_ROOT", "").strip()
        if override:
            path = Path(override).expanduser().resolve()
            return path if path.is_dir() else None

        for candidate in (self.root, *self.root.parents):
            if (
                (candidate / "riftavyr.yaml").is_file()
                or (candidate / "config" / "riftavyr.yaml").is_file()
                or (candidate / "src" / "security_analyzer").is_dir()
            ):
                return candidate
        return None

    def _budget_args(self) -> dict[str, Any]:
        args: dict[str, Any] = {}
        if self.project_root is not None:
            args["root"] = self.project_root

        scan_id = os.environ.get("RIFTAVYR_SCAN_ID", "").strip()
        db_path = os.environ.get("RIFTAVYR_AI_BUDGET_DB", "").strip()
        if scan_id:
            args["scan_id"] = scan_id
        if db_path:
            args["db_path"] = db_path
        return args

    def _config(
        self,
        policy: EvolutionPolicy,
    ) -> tuple[AIAgentConfig, dict[str, Any]]:
        provider_specs = []
        model_specs = []
        factories = {}

        for name, provider in self.providers.items():
            kind = f"sync:{name}"
            provider_specs.append(
                ProviderSpec(
                    name=name,
                    kind=kind,
                    local=provider.local,
                    options={"offline": provider.cfg.get("kind") == "offline"},
                )
            )
            window = max(2, int(provider.context_tokens))
            input_rate = provider.cfg.get("cost_per_1k_in")
            output_rate = provider.cfg.get("cost_per_1k_out")
            model_specs.append(
                ModelSpec(
                    model_id=provider.model,
                    provider=name,
                    context_window=window,
                    max_output_tokens=min(window - 1, 65536),
                    input_cost_per_1k=(
                        0.0 if provider.local
                        else float(input_rate) if input_rate is not None
                        else None
                    ),
                    output_cost_per_1k=(
                        0.0 if provider.local
                        else float(output_rate) if output_rate is not None
                        else None
                    ),
                    quality=provider.quality,
                )
            )
            factories[kind] = (
                lambda current: (
                    lambda spec, env: SyncProviderAdapter(
                        current,
                        policy,
                        prepare=fit_prompt,
                    )
                )
            )(provider)

        timeout = float(self.cfg["timeout_seconds"])
        config = AIAgentConfig(
            providers=tuple(provider_specs),
            models=tuple(model_specs),
            routing=RoutingConfig(
                routes={
                    task: tuple(names)
                    for task, names in self.cfg["routes"].items()
                },
                pinned=tuple(
                    name for name in self.providers
                    if name == "security_analyzer"
                ),
            ),
            budget=BudgetConfig(
                enforce=False,
                block_unpriced=False,
            ),
            runtime=RuntimeConfig(
                default_timeout_sec=timeout,
                max_timeout_sec=max(timeout, 1.0),
                max_retries=int(self.cfg["max_retries"]),
                backoff_sec=float(self.cfg.get("backoff_seconds", 0.5)),
                shutdown_grace_sec=0.0,
            ),
            qito=QitoConfig(),
        )
        return config, factories

    def _app_key(self) -> str:
        providers = {
            name: [
                type(provider).__qualname__,
                id(provider) if self._injected else provider.cfg,
            ]
            for name, provider in self.providers.items()
        }
        settings = [
            self.cfg.get(key)
            for key in (
                "routes",
                "timeout_seconds",
                "max_retries",
                "backoff_seconds",
            )
        ]
        return PROJECT + ":" + json.dumps(
            [providers, settings],
            sort_keys=True,
            default=str,
        )

    def _build(self) -> tuple[AIAgentConfig, dict[str, Any], tuple[Any, ...]]:
        policy = EvolutionPolicy()
        config, factories = self._config(policy)
        return (
            config,
            {"provider_factories": factories, "env": {}},
            (policy, dict(self.providers)),
        )

    def _central(self) -> AIAgentApp:
        if self._closed:
            raise RuntimeError("EvolutionModelRouter is closed")

        with self._lease_lock:
            if self._lease is None:
                lease = api.lease_app(self._app_key(), self._build)
                self._lease = lease
                self.providers = dict(lease.resources[1])
                self._finalizer = weakref.finalize(
                    self,
                    lease.release,
                    wait=False,
                )
                self._finalizer.atexit = False
            return self._lease.app

    def close(self) -> None:
        with self._lease_lock:
            if self._closed:
                return
            self._closed = True
            lease, self._lease = self._lease, None
            finalizer, self._finalizer = self._finalizer, None

        if finalizer is not None:
            finalizer.detach()
        if lease is not None:
            lease.release()

    def __enter__(self) -> "EvolutionModelRouter":
        if self._closed:
            raise RuntimeError("EvolutionModelRouter is closed")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def status(self, request_id: str) -> StatusRecord | None:
        return api.get_status(request_id, app=self._central())

    def cancel(self, request_id: str) -> bool:
        app = self._central()

        async def run() -> bool:
            return api.cancel(
                request_id,
                project=PROJECT,
                app=app,
            )

        return default_bridge().run(run())

    def usage_summary(self, **filters: Any) -> dict[str, Any]:
        return api.get_usage(
            app=self._central(),
            project=PROJECT,
            **filters,
        )

    @staticmethod
    def _ai_request(
        request: ModelRequest,
        request_id: str,
        preference: ModelPreference | None = None,
    ) -> AIRequest:
        scan_id = os.environ.get("RIFTAVYR_SCAN_ID", "").strip()
        identity = ProjectIdentity(PROJECT, run_id=scan_id)
        try:
            identity.validate()
        except AIAgentError:
            identity = ProjectIdentity(PROJECT)

        return AIRequest(
            project=identity,
            task_type=_TASKS[request.task],
            system=request.system,
            prompt=request.prompt,
            output_schema=request.schema or None,
            max_output_tokens=request.max_tokens,
            temperature=request.temperature,
            request_id=request_id,
            model_preference=preference,
            metadata={
                "complexity": request.complexity,
                "stage": f"evolution_{request.task}",
                "qito_task_type": request.task,
            },
        )

    def select(self, task: str, complexity: str) -> list[Provider]:
        request = AIRequest(
            project=ProjectIdentity(PROJECT),
            task_type=_TASKS[task],
            prompt="route",
            metadata={"complexity": complexity},
        )
        try:
            routes = self._central().router.candidates(request)
        except AIAgentError:
            return []

        selected = []
        for route in routes:
            provider = self.providers[route.model.provider]
            if provider not in selected and provider.available():
                selected.append(provider)
        return selected

    def call(
        self,
        request: ModelRequest,
        *,
        preference: ModelPreference | None = None,
        request_id: str = "",
    ) -> ModelResponse:
        app, ai_request = self._prepare(
            request,
            preference,
            request_id,
        )
        with self._bound(request, ai_request) as recorded:
            try:
                response = api.execute_task_sync(
                    ai_request,
                    app=app,
                )
            except AIAgentError as exc:
                return self._failure(request, exc)
        return self._success(request, response, recorded.is_set())

    async def acall(
        self,
        request: ModelRequest,
        *,
        preference: ModelPreference | None = None,
        request_id: str = "",
    ) -> ModelResponse:
        app, ai_request = await asyncio.to_thread(
            self._prepare,
            request,
            preference,
            request_id,
        )
        with self._bound(request, ai_request) as recorded:
            future = default_bridge().submit(
                api.execute_task(ai_request, app=app)
            )
            try:
                response = await asyncio.wrap_future(future)
            except AIAgentError as exc:
                return self._failure(request, exc)
        return await asyncio.to_thread(self._success, request, response, recorded.is_set())

    def _prepare(
        self,
        request: ModelRequest,
        preference: ModelPreference | None,
        request_id: str,
    ) -> tuple[AIAgentApp, AIRequest]:
        ai_request = self._ai_request(request, request_id or new_id(), preference)
        args = self._budget_args()
        if "root" in args:
            args["project_root"] = str(args.pop("root"))
        return (
            self._central(),
            dataclasses.replace(ai_request, metadata={**ai_request.metadata, **args}),
        )

    @contextlib.contextmanager
    def _bound(
        self,
        request: ModelRequest,
        ai_request: AIRequest,
    ) -> Iterator[threading.Event]:
        assert self._lease is not None
        inflight = self._lease.resources[0].inflight
        if ai_request.request_id in inflight:
            raise DuplicateRequestError(
                f"request {ai_request.request_id!r} is already in flight"
            )

        recorded = threading.Event()
        # Each invocation gets a distinct identity even when a request is reused.
        inflight[ai_request.request_id] = (dataclasses.replace(request), self, recorded)
        try:
            yield recorded
        finally:
            inflight.pop(ai_request.request_id, None)

    @staticmethod
    def _failure(
        request: ModelRequest,
        exc: AIAgentError,
    ) -> ModelResponse:
        if isinstance(exc, BudgetExhaustedError):
            if exc.__cause__ is not None:
                raise exc.__cause__ from exc
            raise exc

        field = "errors" if isinstance(exc, InvalidModelOutputError) else "schema_errors"
        details = exc.details.get(field, ())
        errors = [str(item) for item in details[:5]] if isinstance(details, (tuple, list)) else []
        return ModelResponse(
            ok=False,
            task=request.task,
            prompt_version=request.prompt_version,
            request_hash=request.digest(),
            error=str(exc) or f"no healthy provider for task {request.task}",
            schema_errors=errors,
        )

    def _success(
        self,
        request: ModelRequest,
        response: AIResponse,
        recorded: bool,
    ) -> ModelResponse:
        provider = self.providers[response.execution.provider]
        parsed = None
        if request.schema:
            parsed = parse_json_object(response.text)
            parsed = {
                **parsed,
                "_grounding": grounding(
                    parsed,
                    set(request.context_ids),
                ),
            }

        result = ModelResponse(
            ok=True,
            task=request.task,
            provider=provider.name,
            model=provider.model,
            model_version=provider.version,
            prompt_version=request.prompt_version,
            request_hash=request.digest(),
            text=response.text,
            parsed=parsed,
            tokens_in=response.usage.input_tokens,
            tokens_out=response.usage.output_tokens,
            latency_ms=response.execution.latency_ms,
            cost_usd=response.usage.cost_usd,
            attempts=response.execution.attempts,
        )
        # QITO may return usage without going through the legacy provider hook.
        if not recorded:
            params = {
                "temperature": request.temperature,
                "max_tokens": request.max_tokens,
                "timeout": float(self.cfg["timeout_seconds"]),
                "cost_source": "qito" if response.usage.cost_known else "unknown",
            }
            grounded = parsed["_grounding"]["supported"] if parsed is not None else None
            self.ledger.record(result, params, grounded)
        return result


ModelRouter = EvolutionModelRouter

__all__ = [
    "EvolutionModelRouter",
    "ModelRouter",
    "Provider",
    "ProviderError",
    "fit_prompt",
    "load_ai_config",
]
