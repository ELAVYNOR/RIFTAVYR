"""Typed wrapper around an existing stage runner."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageDefinition, StageResult


@dataclass(frozen=True)
class AdapterSummary:
    stage_id: str
    counts: dict[str, int] = field(default_factory=dict)
    artifacts: tuple[str, ...] = ()
    available: bool = False


class StageAdapter:
    stage_id: str = ""
    count_keys: dict[str, str] = {}

    def __init__(self, runner: Callable[..., StageResult]) -> None:
        if not self.stage_id:
            raise ValueError("adapter must set stage_id")
        self._runner = runner

    def run(self, ctx, stage_def: StageDefinition) -> StageResult:
        """Register this bound method with the orchestrator."""
        return self._runner(ctx, stage_def)

    def summarize(self, workspace) -> AdapterSummary:
        counts: dict[str, int] = {}
        found: list[str] = []
        for relative, key in self.count_keys.items():
            try:
                payload = workspace.read_json(relative)
            except Exception:  # noqa: BLE001,S112
                continue
            value = payload.get(key)
            counts[key] = len(value) if isinstance(value, (list, dict)) else 0
            found.append(relative)
        return AdapterSummary(self.stage_id, counts, tuple(found), bool(found))


def stage_definition(stage_id: str) -> StageDefinition:
    return next(definition for definition in STAGE_DEFINITIONS if definition.stage_id == stage_id)
