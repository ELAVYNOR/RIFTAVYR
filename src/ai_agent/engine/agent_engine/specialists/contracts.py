from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = "1.0"
VERDICTS = ("supported", "unsupported", "inconclusive")  # "confirmed" is intentionally impossible for agents
REVIEW_VERDICTS = ("upheld", "challenged", "disagreement")
TOOL_CAPABILITIES = frozenset({"evidence_read", "memory_read", "memory_write", "source_inspection",
                               "http_probe", "scanner_gateway", "browser_capture"})
EVIDENCE_SCOPES = frozenset({"reconciled", "exploitation", "source", "graph"})
LIFECYCLE_STATES = ("pending", "queued", "running", "paused", "retrying", "completed", "failed", "cancelled",
                    "timed_out")
OUTPUT_DIR = "agents"
OUTPUT_FILES = {
    "tasks": f"{OUTPUT_DIR}/specialist_tasks.json",
    "results": f"{OUTPUT_DIR}/specialist_results.json",
    "reviews": f"{OUTPUT_DIR}/review_results.json",
    "decisions": f"{OUTPUT_DIR}/agent_decisions.json",
    "findings": f"{OUTPUT_DIR}/specialist_findings.json",
    "manifest": f"{OUTPUT_DIR}/specialist_manifest.json",
    "executions": f"{OUTPUT_DIR}/agent_executions.json",
}


@dataclass(frozen=True)
class SpecialistSpec:
    agent_id: str
    role: str
    categories: frozenset[str]
    profile_ids: tuple[str, ...]
    allowed_tools: frozenset[str]
    instructions: str
    max_seconds: int = 120
    max_tool_calls: int = 12
    max_tokens: int = 24_000
    evidence_scopes: frozenset[str] = frozenset({"reconciled"})
    max_parallel: int = 2
    max_attempts: int = 3
    input_schema: dict[str, Any] = field(default_factory=lambda: {
        "required": ["task_id", "finding_id", "category", "endpoint", "parameter"]})
    output_schema: dict[str, Any] = field(default_factory=lambda: {
        "required": ["task_id", "agent_id", "finding_id", "category", "verdict", "summary", "evidence_refs",
                     "reasoning_summary"], "verdicts": list(VERDICTS)})

    def __post_init__(self) -> None:
        if not self.allowed_tools <= TOOL_CAPABILITIES:
            raise ValueError(f"{self.agent_id}: unknown tool capability")
        if not self.evidence_scopes <= EVIDENCE_SCOPES:
            raise ValueError(f"{self.agent_id}: unknown evidence scope")
        if not 1 <= self.max_attempts <= 10:
            raise ValueError(f"{self.agent_id}: max_attempts out of range")
        if not (1 <= self.max_seconds <= 3600 and 1 <= self.max_tool_calls <= 100 and self.max_tokens > 0):
            raise ValueError(f"{self.agent_id}: limits out of range")


class ClassificationError(ValueError):
    """Task category is outside the specialist's declared vulnerability classes."""


class OutputSchemaError(ValueError):
    pass


def validate_output(out: Any, spec: SpecialistSpec, task: dict[str, Any]) -> list[str]:
    if not isinstance(out, dict):
        return ["output is not an object"]
    errs = [f"missing {k}" for k in spec.output_schema["required"] if k not in out]
    if errs:
        return errs
    if out["agent_id"] != spec.agent_id:
        errs.append("agent_id mismatch")
    if out["task_id"] != task["task_id"] or out["finding_id"] != task["finding_id"]:
        errs.append("output does not match assigned task")
    if out["category"] not in spec.categories:
        errs.append("category outside specialist scope")
    if out["verdict"] not in VERDICTS:
        errs.append("invalid verdict")
    if not isinstance(out["evidence_refs"], list) or not all(isinstance(x, str) for x in out["evidence_refs"]):
        errs.append("evidence_refs must be a list of strings")
    for key in ("summary", "reasoning_summary"):
        if not isinstance(out[key], str) or len(out[key]) > 4000:
            errs.append(f"{key} invalid")
    return errs
