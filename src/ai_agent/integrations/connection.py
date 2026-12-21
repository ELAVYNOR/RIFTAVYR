"""Run one completion for a connection that a project resolved from its own configuration."""
from __future__ import annotations

from typing import Any, Mapping

from ai_agent.config.schema import AIAgentConfig, BudgetConfig, QitoConfig, RuntimeConfig
from ai_agent.contracts.common import AIRequest, AIResponse, ProjectIdentity, TaskType
from ai_agent.contracts.context import QitoGateway
from ai_agent.contracts.project import ProjectRegistration
from ai_agent.contracts.providers import ModelSpec, ProviderSpec
from ai_agent.core.errors import AIAgentError, AITimeoutError
from ai_agent.main import AIAgentApp

__all__ = ["complete_with_connection"]

_PROVIDER = "connection"
async def complete_with_connection(
    conn: Mapping[str, Any], *, project: str, system: str, user: str, max_tokens: int, timeout: float,
    gateway: QitoGateway | None = None, metadata: Mapping[str, Any] | None = None, json_mode: bool = True,
    task_type: TaskType = TaskType.GENERATE, output_schema: Mapping[str, Any] | None = None,
    project_registration: ProjectRegistration | None = None,
) -> AIResponse:
    """Use compatibility metadata only. QITO owns credentials and execution."""
    model = str(conn["litellm_id"])
    spec = ProviderSpec(
        name=_PROVIDER, kind="litellm", base_url=str(conn.get("base_url") or ""),
        local=conn.get("provider") == "local",
        required=True, options={"json_mode": json_mode})
    config = AIAgentConfig(
        providers=(spec,),
        models=(ModelSpec(model_id=model, provider=_PROVIDER, context_window=max(1_000_000, max_tokens + 1),
                          max_output_tokens=max_tokens),),
        budget=BudgetConfig(enforce=False, block_unpriced=False),
        runtime=RuntimeConfig(default_timeout_sec=timeout, max_timeout_sec=timeout,
                              shutdown_grace_sec=0.0),
        qito=QitoConfig())
    app = await AIAgentApp(config, qito=gateway, env={}).start()
    try:
        from ai_agent.api import _register_pending

        _register_pending(app)
        if project_registration is not None:
            app.register_project(project_registration, replace=True)
        return await app.execute(AIRequest(
            project=ProjectIdentity(project), task_type=task_type, system=system, prompt=user,
            max_output_tokens=max_tokens, timeout_sec=timeout, metadata=dict(metadata or {}),
            output_schema=output_schema))
    except AITimeoutError as exc:
        raise TimeoutError(str(exc)) from exc
    except AIAgentError as exc:
        # Callers keep handling the original provider/QITO exception types.
        if exc.__cause__ is not None:
            raise exc.__cause__ from exc
        raise
    finally:
        await app.stop()
