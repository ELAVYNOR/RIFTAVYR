"""Base abstractions and typed failures for registered RIFTAVYR tools."""

from __future__ import annotations


class ToolError(RuntimeError):
    """Base class for expected tool execution failures."""


class ToolNotFoundError(ToolError):
    pass


class ToolPermissionError(ToolError):
    pass


class ToolScopeError(ToolError):
    pass


class ToolBudgetExceeded(ToolError):
    pass


class ToolCancelledError(ToolError):
    pass


class ToolInputError(ToolError):
    pass


class RetryableToolError(ToolError):
    """A transient tool failure safe to retry within the registered tool budget."""
