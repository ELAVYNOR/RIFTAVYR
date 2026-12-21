"""Typed definitions and execution context for the RIFTAVYR tool framework."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping

from security_analyzer.agent_runtime.contracts import AgentRole, ToolRisk

_NAME_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,127}$")


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    description: str
    risk: ToolRisk
    handler: Callable[[ToolInvocationContext, Mapping[str, Any]], Awaitable[Any]]
    allowed_roles: tuple[AgentRole, ...]
    capability: str
    required_arguments: tuple[str, ...] = ()
    allowed_arguments: tuple[str, ...] = ()
    timeout_sec: float = 30.0
    max_concurrency: int = 2
    max_retries: int = 0
    enabled: bool = True
    requires_scope: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _NAME_RE.fullmatch(self.name):
            raise ValueError("tool name must be a lowercase canonical identifier")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("tool description must be non-empty")
        if not callable(self.handler):
            raise ValueError("tool handler must be callable")
        if not isinstance(self.risk, ToolRisk):
            raise ValueError("risk must be ToolRisk")
        if not self.allowed_roles or any(not isinstance(role, AgentRole) for role in self.allowed_roles):
            raise ValueError("allowed_roles must contain at least one AgentRole")
        if not isinstance(self.capability, str) or not self.capability.strip():
            raise ValueError("capability must be non-empty")
        if (
            isinstance(self.timeout_sec, bool)
            or not isinstance(self.timeout_sec, (int, float))
            or not math.isfinite(float(self.timeout_sec))
            or not 0.1 <= float(self.timeout_sec) <= 86400
        ):
            raise ValueError("timeout_sec must be finite and between 0.1 and 86400")
        if type(self.max_concurrency) is not int or not 1 <= self.max_concurrency <= 32:
            raise ValueError("max_concurrency must be an integer from 1 to 32")
        if type(self.max_retries) is not int or not 0 <= self.max_retries <= 3:
            raise ValueError("max_retries must be an integer from 0 to 3")
        if not isinstance(self.enabled, bool) or not isinstance(self.requires_scope, bool):
            raise ValueError("enabled and requires_scope must be booleans")
        if not isinstance(self.required_arguments, tuple) or not isinstance(self.allowed_arguments, tuple):
            raise ValueError("required_arguments and allowed_arguments must be tuples")
        if any(not isinstance(arg, str) or not arg for arg in self.allowed_arguments):
            raise ValueError("tool argument names must be non-empty strings")
        if set(self.required_arguments) - set(self.allowed_arguments):
            raise ValueError("required_arguments must be a subset of allowed_arguments")
        if len(set(self.allowed_arguments)) != len(self.allowed_arguments):
            raise ValueError("allowed_arguments cannot contain duplicates")


@dataclass(frozen=True, slots=True)
class ToolInvocationContext:
    scan: Any
    workspace: Any
    agent_id: str
    role: AgentRole
    task_id: str
    invocation_id: str
    task_capabilities: tuple[str, ...]
    scope_engine: Any
    cancellation_event: Any = None
    resource_governor: Any = None
