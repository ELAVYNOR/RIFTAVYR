"""RIFTAVYR Intelligent Token Optimization Engine (QITO)."""
from .adapters import ApplicationAdapter, get_adapter, register_adapter
from .adapters.riftavyr_evolution import EVOLUTION_ADAPTER, EVOLUTION_TASKS
from .api import QITO
from .compression.evidence import REF_PREFIX, EvidenceVault
from .compression.integrity import redact_secrets
from .config import QitoSettings
from .configured_transport import OpenAICompatibleTransport
from .context.tokens import ContextBudget, estimate_tokens
from .contracts import (
                        OptimizedRequest,
                        OptimizeRequest,
                        ProviderCapabilities,
                        QitoMode,
                        QitoRequest,
                        QitoResult,
                        TaskType,
)
from .credentials import CredentialResolutionError, CredentialResolver
from .engine import QitoEngine, get_engine, reset_engine
from .executor import (
                        ExecutionAttempt,
                        ExecutionRequest,
                        ExecutionResult,
                        ExecutionRoute,
                        GovernedStream,
                        NativeCall,
                        NativeUsage,
                        QitoExecutionError,
                        dispatch_native,
                        dispatch_native_stream,
                        dispatch_native_sync,
)
from .gateway import QitoGatewayError, optimize_messages, optimize_prompt
from .inventory import inventory, register_inventory
from .policies import QitoConfig
from .provider_adapter import ProviderAdapter, normalize_provider
from .receipt import OptimizationReceipt
from .receipt import verify_token as verify_receipt
from .recovery.overflow import is_overflow
from .runtime_config import (
                        AIExecutionSettings,
                        APITransportSettings,
                        BrowserTransportSettings,
                        load_ai_execution_settings,
)
from .task_package import (
                        NormalizedResponse,
                        TaskAttachment,
                        TaskExecution,
                        TaskPackage,
                        TaskPackageStore,
                        build_task_package,
                        deserialize_json,
                        normalize_output,
                        serialize_json,
                        serialize_txt,
                        validate_task_package,
)
from .transport import (
                        ModelTransport,
                        StreamingTransport,
                        TransportChunk,
                        TransportError,
                        TransportReply,
                        TransportRequest,
)
from .version import __version__

__all__ = [
    "QITO", "QitoRequest", "QitoResult", "QitoGatewayError", "ApplicationAdapter", "QitoSettings",
    "AIExecutionSettings", "APITransportSettings", "BrowserTransportSettings", "load_ai_execution_settings",
    "CredentialResolutionError", "CredentialResolver", "OpenAICompatibleTransport",
    "OptimizationReceipt", "verify_receipt", "__version__", "optimize_messages", "optimize_prompt",
    "QitoEngine", "QitoConfig", "QitoMode", "TaskType", "OptimizeRequest", "OptimizedRequest",
    "ProviderCapabilities", "EvidenceVault", "get_engine", "reset_engine", "get_adapter",
    "register_adapter", "register_inventory", "inventory", "ContextBudget", "estimate_tokens",
    "REF_PREFIX", "redact_secrets", "ProviderAdapter", "normalize_provider", "is_overflow",
    "EVOLUTION_ADAPTER", "EVOLUTION_TASKS",
    "TaskAttachment", "TaskExecution", "TaskPackage", "TaskPackageStore",
    "build_task_package", "deserialize_json", "serialize_json", "serialize_txt",
    "validate_task_package", "NormalizedResponse", "normalize_output",
    "ExecutionAttempt", "ExecutionRequest", "ExecutionResult", "ExecutionRoute", "GovernedStream",
    "QitoExecutionError", "NativeCall", "NativeUsage", "dispatch_native", "dispatch_native_stream",
    "dispatch_native_sync", "shared_controller",
    "ModelTransport", "StreamingTransport", "TransportChunk", "TransportError", "TransportReply",
    "TransportRequest",
]

from .api import shared_controller  # noqa: E402
