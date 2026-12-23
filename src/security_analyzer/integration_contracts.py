"""Step 1 integration contracts: one import surface over RIFTAVYR's existing schemas.

Existing types are re-exported, never redefined: FindingRecord (models/finding),
EvidenceEnvelope (models/unified_evidence), exploitation constants
(exploitation/contracts). Only genuinely missing contracts are defined here,
as thin records that reference those types by ID.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .exploitation.contracts import QUEUE_STATES, RESULT_STATUSES
from .exploitation.contracts import STATUSES as EXPLOITATION_STATUSES
from .models.finding import FindingRecord, Severity, Verdict
from .models.unified_evidence import EvidenceEnvelope

__all__ = ["AgentContract", "TaskContract", "AttackChainContract", "ToolContract",
           "MemoryContract", "CoverageContract", "FindingRecord", "EvidenceEnvelope",
           "Severity", "Verdict", "QUEUE_STATES", "RESULT_STATUSES", "EXPLOITATION_STATUSES",
           "RELATION_PROVENANCE", "COVERAGE_STATES"]

RELATION_PROVENANCE = ("observed", "inferred", "hypothesized", "verified")  # Step 4 attack graph
COVERAGE_STATES = ("tested", "untested", "blocked", "unresolved")


@dataclass(frozen=True, slots=True)
class AgentContract:
    agent_id: str
    capabilities: tuple[str, ...] = ()
    task_id: str = ""
    finding_id: str = ""          # -> FindingRecord.finding_id
    status: str = "pending"


@dataclass(frozen=True, slots=True)
class TaskContract:
    task_id: str
    finding_id: str = ""
    category: str = ""
    endpoint: str = ""
    method: str = "GET"
    identity_context: str = "anonymous"
    hypothesis: str = ""
    required_evidence: tuple[str, ...] = ()
    priority: int = 0
    scope_authorized: bool = False
    prerequisites: tuple[str, ...] = ()   # task_ids that must finish first
    status: str = "PENDING"              # exploitation.contracts.QUEUE_STATES


@dataclass(frozen=True, slots=True)
class AttackChainContract:
    chain_id: str
    node_ids: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = ()
    provenance: str = "hypothesized"      # RELATION_PROVENANCE
    validated: bool = False


@dataclass(frozen=True, slots=True)
class ToolContract:
    tool_id: str
    invocation_id: str = ""
    evidence_ids: tuple[str, ...] = ()    # -> EvidenceEnvelope.evidence_id
    status: str = "pending"


@dataclass(frozen=True, slots=True)
class MemoryContract:
    scan_id: str
    key: str
    source: str = ""                      # agent/tool that wrote it (provenance)
    confidence: float = 0.0
    evidence_ids: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class CoverageContract:
    area: str
    state: str = "untested"               # COVERAGE_STATES
    finding_ids: tuple[str, ...] = ()
