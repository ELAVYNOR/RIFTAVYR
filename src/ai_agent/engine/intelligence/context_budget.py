"""Compatibility re-export; QITO is reached only through its integration boundary."""

from typing import Any

__all__ = ["ContextBudget", "estimate_tokens"]  # noqa: F822


def __getattr__(name: str) -> Any:
    if name not in __all__:
        raise AttributeError(name)
    from ai_agent.integrations.qito.client import qito_budget_api

    return dict(zip(__all__, qito_budget_api(), strict=False))[name]
