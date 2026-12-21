"""Stable error contracts for AI Agent."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "AIAgentError", "ErrorInfo", "ConfigurationError", "ContractValidationError", "InvalidRequestError",
    "DuplicateRequestError", "ProviderUnavailableError", "ProviderError", "ModelNotFoundError",
    "BudgetExhaustedError", "AITimeoutError", "InvalidModelOutputError", "QitoUnavailableError",
    "ContextError", "LifecycleError", "AgentNotFoundError", "ProjectCapabilityError", "RegistryError",
]


@dataclass(frozen=True, slots=True)
class ErrorInfo:
    code: str
    message: str
    retryable: bool = False
    details: dict[str, Any] = field(default_factory=dict)


class AIAgentError(Exception):
    code = "ai_agent_error"
    retryable = False

    def __init__(self, message: str = "", *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message or self.code)
        self.details: dict[str, Any] = dict(details or {})

    def to_info(self) -> ErrorInfo:
        return ErrorInfo(self.code, str(self), self.retryable, dict(self.details))


class ConfigurationError(AIAgentError):
    code = "configuration_error"


class ContractValidationError(AIAgentError):
    code = "invalid_contract"


class InvalidRequestError(AIAgentError):
    code = "invalid_request"


class DuplicateRequestError(InvalidRequestError):
    code = "duplicate_request"


class ProviderUnavailableError(AIAgentError):
    code = "provider_unavailable"
    retryable = True


class ProviderError(AIAgentError):
    code = "provider_error"

    def __init__(self, message: str = "", *, retryable: bool = False, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, details=details)
        self.retryable = retryable


class ModelNotFoundError(AIAgentError):
    code = "model_not_found"


class BudgetExhaustedError(AIAgentError):
    code = "budget_exhausted"


class AITimeoutError(AIAgentError):
    code = "timeout"
    retryable = True


class InvalidModelOutputError(AIAgentError):
    code = "invalid_model_output"


class QitoUnavailableError(AIAgentError):
    code = "qito_unavailable"


class ContextError(AIAgentError):
    code = "context_error"


class LifecycleError(AIAgentError):
    code = "lifecycle_error"


class AgentNotFoundError(AIAgentError):
    code = "agent_not_found"


class ProjectCapabilityError(AIAgentError):
    code = "project_capability_error"


class RegistryError(AIAgentError):
    code = "registry_error"
