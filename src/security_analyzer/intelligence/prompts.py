"""Backward-compatible imports for centrally owned Security Analyzer prompts."""
from ai_agent.prompts.projects.security_analyzer import (
    BATCH_SCHEMA,
    DECISION_SCHEMA,
    SECOND_OPINION_SCHEMA,
    SECOND_OPINION_SYSTEM,
    THREAT_REASONER_SYSTEM,
    TRIAGE_RULES,
    TRIAGE_SCHEMA,
    build_batch_triage_prompt,
    build_decision_prompt,
    build_triage_prompt,
)

__all__ = [
    "SECOND_OPINION_SYSTEM", "TRIAGE_RULES", "THREAT_REASONER_SYSTEM",
    "SECOND_OPINION_SCHEMA", "TRIAGE_SCHEMA", "BATCH_SCHEMA", "DECISION_SCHEMA",
    "build_triage_prompt", "build_batch_triage_prompt", "build_decision_prompt",
]
