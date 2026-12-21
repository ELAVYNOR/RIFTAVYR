"""Context diet (Step 2.5): keep the fixed core prompt short, give each
specialist only its slice of the application map, and compact old tool
output into structured notes instead of replaying raw transcripts.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import json

from qito import ContextBudget, estimate_tokens, redact_secrets


@dataclass(frozen=True, slots=True)
class ToolCallNote:
    """What was asked, what came back, what it means — replaces a raw transcript."""
    asked: str
    result_summary: str
    meaning: str

    def render(self) -> str:
        return f"- asked: {self.asked}\n  result: {self.result_summary}\n  meaning: {self.meaning}"


def compact_tool_output(tool_name: str, call_args: dict, raw_result: Any, *, meaning: str) -> ToolCallNote:
    asked = f"{tool_name}({', '.join(f'{k}={v!r}' for k, v in call_args.items())})"[:300]
    summary = redact_secrets(str(raw_result))[:400]
    return ToolCallNote(asked=redact_secrets(asked), result_summary=summary,
                        meaning=redact_secrets(meaning[:300]))


def application_map_slice(full_map: dict, *, specialist_category: str, endpoint: str) -> dict:
    """Give a specialist only its own slice (its endpoint + directly related
    routes), not the whole application map, cutting median input tokens."""
    routes = full_map.get("routes", [])
    related = [r for r in routes if endpoint.split("?")[0] in (r.get("url") or "")]
    return {
        "routes": related[:20],
        "auth_roles": full_map.get("auth_roles", []),
        "tech_stack": full_map.get("tech_stack", []),
        "category": specialist_category,
    }


def fit_specialist_context(
    core_prompt: str, skill_bundle_text: str, app_map_slice: dict, notes: list[ToolCallNote],
    *, budget: ContextBudget,
) -> dict[str, str]:
    sections = {
        "core_prompt": core_prompt,
        "skills": skill_bundle_text,
        "app_map": json.dumps(app_map_slice, ensure_ascii=False, separators=(",", ":")),
        "notes": "\n".join(n.render() for n in notes),
    }
    return budget.fit_sections(sections, required=("core_prompt",), priority=("core_prompt", "skills", "app_map", "notes"))
