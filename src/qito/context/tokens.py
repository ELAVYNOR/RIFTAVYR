"""Provider-independent context-window budgeting and safe token estimation (generic, owned by QITO)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


def estimate_tokens(text: str) -> int:
    """Conservative heuristic only; use provider-reported usage when available."""
    return max(1, (len(text.encode("utf-8")) + 2) // 3) if text else 0


@dataclass(frozen=True, slots=True)
class ContextBudget:
    context_window_tokens: int = 32_000
    reserved_output_tokens: int = 4_000
    safety_margin_tokens: int = 1_000

    def __post_init__(self) -> None:
        if any(type(v) is not int or v < 0 for v in (
            self.context_window_tokens, self.reserved_output_tokens, self.safety_margin_tokens
        )):
            raise ValueError("context budget values must be non-negative integers")
        if self.context_window_tokens <= self.reserved_output_tokens + self.safety_margin_tokens:
            raise ValueError("context window must exceed output reservation and safety margin")

    @property
    def input_limit_tokens(self) -> int:
        return self.context_window_tokens - self.reserved_output_tokens - self.safety_margin_tokens

    def fit_sections(self, sections: Mapping[str, str], *,
                     priority: tuple[str, ...] | None = None,
                     required: tuple[str, ...] = ()) -> dict[str, str]:
        """Fit context while keeping required sections whole or fail closed.

        Required sections are placed first and are never truncated. Optional
        sections follow the supplied priority and only the final optional
        section may be truncated.
        """
        if any(name not in sections for name in required):
            raise ValueError("required context section is missing")
        order = tuple(dict.fromkeys((*required, *(priority or tuple(sections)))))
        remaining = self.input_limit_tokens
        result: dict[str, str] = {}
        for name in order:
            value = sections.get(name)
            if name in required:
                # Required sections are validated even after an exact budget fit.
                cost = estimate_tokens(value)
                if cost > remaining:
                    raise ValueError(
                        f"required context section {name!r} exceeds the reserved input budget"
                    )
                result[name] = value
                remaining -= cost
                continue
            if not value or remaining <= 0:
                continue
            cost = estimate_tokens(value)
            if cost <= remaining:
                result[name] = value
                remaining -= cost
                continue
            # Find a prefix that remains inside the token budget even for
            # multibyte text; character-count heuristics are unsafe for Unicode.
            marker = "\\n[section truncated by RIFTAVYR context budget]"
            low, high, best = 0, len(value), ""
            while low <= high:
                middle = (low + high) // 2
                candidate = value[:middle] + marker
                if estimate_tokens(candidate) <= remaining:
                    best = candidate
                    low = middle + 1
                else:
                    high = middle - 1
            if best:
                result[name] = best
            break
        return result

    def usage(self, sections: Mapping[str, str]) -> dict[str, int | float]:
        used = sum(estimate_tokens(v) for v in sections.values())
        return {"estimated_input_tokens": used, "input_limit_tokens": self.input_limit_tokens,
                "utilization": round(used / self.input_limit_tokens, 4)}
