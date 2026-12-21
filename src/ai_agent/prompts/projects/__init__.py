"""Project-namespaced prompt assets owned by the central AI Agent."""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ai_agent.prompts.registry import PromptRegistry


def register_project_prompts(registry: "PromptRegistry") -> int:
    """Register every centrally owned project prompt and its output schema."""
    from ai_agent.prompts.projects.riftavyr_evolution import register_prompts as register_evolution
    from ai_agent.prompts.projects.security_analyzer import register_prompts as register_security

    return register_security(registry) + register_evolution(registry)


__all__ = ["register_project_prompts"]
