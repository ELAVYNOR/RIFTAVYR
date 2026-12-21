"""Tool and skill contracts."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

__all__ = ["ToolRisk", "ToolSpec", "ToolHandler", "SkillSpec"]


class ToolRisk(enum.IntEnum):
    READ_ONLY = 0
    CONTROLLED_TEST = 1
    ACTIVE_PROBE = 2
    STATE_CHANGING = 3


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    description: str = ""
    input_schema: Mapping[str, Any] = field(default_factory=dict)
    risk: ToolRisk = ToolRisk.READ_ONLY
    provided_by: str = "ai_agent"


ToolHandler = Callable[[Mapping[str, Any]], "Any | Awaitable[Any]"]


@dataclass(frozen=True, slots=True)
class SkillSpec:
    skill_id: str
    instructions: str
    version: str = "1"
    description: str = ""
    tags: tuple[str, ...] = ()
