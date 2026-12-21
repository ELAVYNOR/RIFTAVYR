"""Lazy public exports for the centralized RIFTAVYR tool framework.

Lazy imports keep the low-level tool error/contracts modules usable by governance
without creating a tools <-> governance package initialization cycle.
"""
from __future__ import annotations

from importlib import import_module

_EXPORTS = {
    "ToolBudget": ("security_analyzer.tools.limits", "ToolBudget"),
    "ToolDefinition": ("security_analyzer.tools.models", "ToolDefinition"),
    "ToolExecutor": ("security_analyzer.tools.execution", "ToolExecutor"),
    "ToolInvocationContext": ("security_analyzer.tools.models", "ToolInvocationContext"),
    "ToolPermissionPolicy": ("security_analyzer.tools.permissions", "ToolPermissionPolicy"),
    "ToolRegistry": ("security_analyzer.tools.registry", "ToolRegistry"),
    "ApprovalManager": ("security_analyzer.governance.approval_manager", "ApprovalManager"),
}

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    if name not in _EXPORTS:
        raise AttributeError(name)
    module_name, attribute = _EXPORTS[name]
    value = getattr(import_module(module_name), attribute)
    globals()[name] = value
    return value
