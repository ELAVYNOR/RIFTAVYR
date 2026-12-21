"""AI Agent resource resolution: skills and prompt templates ship inside ai_agent."""
from __future__ import annotations

import sys
from pathlib import Path

AI_AGENT_ROOT = Path(__file__).resolve().parents[3]
SKILLS_DIR = AI_AGENT_ROOT / "skills" / "resources"
PROMPT_TEMPLATES_DIR = AI_AGENT_ROOT / "prompts" / "templates"


def _root() -> Path:
    frozen = getattr(sys, "_MEIPASS", None)
    if frozen and (Path(frozen) / "ai_agent").exists():
        return Path(frozen) / "ai_agent"
    return AI_AGENT_ROOT


def get_riftavyr_agent_resource_path(*parts: str) -> Path:
    root = _root()
    if parts and parts[0] == "skills":
        return root.joinpath("skills", "resources", *parts[1:])
    if parts[:2] == ("agents", "prompts"):
        return root.joinpath("prompts", "templates", *parts[2:])
    return root.joinpath("engine", "agent_engine", *parts)
