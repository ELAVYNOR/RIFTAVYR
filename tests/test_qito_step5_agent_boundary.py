from __future__ import annotations

import ast
from pathlib import Path

import pytest

from ai_agent.contracts.common import ProjectIdentity, TaskType
from ai_agent.contracts.context import ModelExecution
from ai_agent.integrations.qito.client import (
    QitoBypassError,
    QitoContextClient,
    QitoManagedProvider,
    SealedProvider,
)


def test_ai_agent_cannot_register_or_replace_qito_transports() -> None:
    assert not hasattr(QitoContextClient, "register_transport")


def test_metadata_provider_rejects_direct_model_execution() -> None:
    provider = QitoManagedProvider("legacy-provider")
    with pytest.raises(QitoBypassError):
        import asyncio
        asyncio.run(provider.generate(object()))


def test_sealed_provider_contains_no_qito_controller_methods() -> None:
    assert not hasattr(SealedProvider, "transport_names")
    assert not hasattr(SealedProvider, "_ensure_configured_transport")
    assert not hasattr(SealedProvider, "_authoritative_request")


def test_qito_client_discards_ai_agent_provider_and_model_hints() -> None:
    from qito import QitoExecutionError

    class Controller:
        request = None

        async def execute(self, request):
            self.request = request
            raise QitoExecutionError("configuration_error", "capture-only test")

    controller = Controller()
    client = QitoContextClient(controller=controller)
    request = ModelExecution(
        project=ProjectIdentity("test-project"),
        task_type=TaskType.GENERATE,
        request_id="step5-boundary",
        messages=({"role": "user", "content": "hello"},),
        provider="attacker-selected-provider",
        model="attacker-selected-model",
    )
    with pytest.raises(Exception):  # noqa: B017
        import asyncio
        asyncio.run(client.execute(request))

    assert controller.request is not None
    assert controller.request.request.provider == "qito"
    assert controller.request.request.model == "qito-configured"
    assert controller.request.routes == ()


def test_orchestrator_does_not_select_or_fallback_between_model_routes() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "ai_agent" / "orchestration" / "orchestrator.py"
    tree = ast.parse(root.read_text(encoding="utf-8"))
    method = next(
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_generate"
    )
    names = {node.attr for node in ast.walk(method) if isinstance(node, ast.Attribute)}
    assert "candidates" not in names
    assert "register_transport" not in names
