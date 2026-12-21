"""Compatibility exports for the canonical synchronous provider contract.

Evolution-specific routing, configuration, policy and persistence do not belong
inside ai_agent. Reusable synchronous provider primitives remain owned here.
"""

from ai_agent.providers.sync import (
    Provider,
    ProviderError,
    SyncPolicy,
    SyncProviderAdapter,
    build_provider,
)

__all__ = [
    "Provider",
    "ProviderError",
    "SyncPolicy",
    "SyncProviderAdapter",
    "build_provider",
]
