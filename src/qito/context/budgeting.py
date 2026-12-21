"""Adaptive, task- and model-aware token budgets (spec 2.5)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping

from .tokens import ContextBudget

from ..compression.evidence import EvidenceVault, is_protected_line
from ..compression.semantic import compress_checked
from ..contracts import QitoMode, TaskType
from ..policies import escalation
from ..provider_adapter import ProviderAdapter
from .filtering import omit_stub

_OUTPUT_FRACTION = {
    TaskType.REPORT: 0.25,
    TaskType.BUSINESS_LOGIC: 0.15,
    TaskType.VERIFICATION: 0.12,
    TaskType.TRIAGE: 0.08,
    TaskType.RECON: 0.08,
    TaskType.GENERAL: 0.10,
}
# Share of the remaining input budget reserved for conversation history (rest -> context).
_HISTORY_SHARE = {
    TaskType.RECON: 0.25,
    TaskType.TRIAGE: 0.30,
    TaskType.VERIFICATION: 0.40,
    TaskType.BUSINESS_LOGIC: 0.45,
    TaskType.REPORT: 0.20,
    TaskType.GENERAL: 0.40,
}
# Per-task cap on context sections, applied even when history is small (Step 2.3 correction:
# previously context simply absorbed all unused history budget, making task budgets equal).
_CONTEXT_SHARE = {task: 1.0 - share for task, share in _HISTORY_SHARE.items()}


def build_budget(adapter: ProviderAdapter, task: TaskType) -> ContextBudget:
    window = adapter.context_window()
    output_limit = adapter.output_limit()
    if type(window) is not int or window < 2 or type(output_limit) is not int or output_limit < 1:
        raise ValueError("model window and output limit must allow positive input and output budgets")
    reserve = min(output_limit, max(256, int(window * _OUTPUT_FRACTION[task])))
    margin = max(64, window // 50)
    if window <= reserve + margin:
        reserve = min(output_limit, max(1, window // 4))
        margin = min(max(0, window // 20), window - reserve - 1)
    return ContextBudget(window, reserve, margin)


@dataclass(frozen=True, slots=True)
class TaskBudget:
    context_window_tokens: int
    input_limit_tokens: int
    reserved_output_tokens: int
    safety_margin_tokens: int
    system_tokens: int
    history_tokens: int
    evidence_reserve: int
    history_cap: int
    context_tokens: int  # tokens available to context sections


def allocate(adapter: ProviderAdapter, task: TaskType, mode: QitoMode, *, system_tokens: int = 0,
             history_tokens: int = 0, evidence_tokens: int = 0) -> TaskBudget:
    """Allocate a provider-bounded budget with task- and mode-specific shares.

    Token inputs are normalized at this boundary because callers can pass
    estimates from SDK metadata, tokenizer libraries, or external integrations.
    Negative and boolean values are rejected rather than silently corrupting
    the remaining budget arithmetic.
    """
    task = TaskType(task)
    mode = QitoMode(mode)
    counts = {
        "system_tokens": system_tokens,
        "history_tokens": history_tokens,
        "evidence_tokens": evidence_tokens,
    }
    for name, value in counts.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")

    base = build_budget(adapter, task)
    system = min(system_tokens, base.input_limit_tokens)
    avail = max(0, base.input_limit_tokens - system)
    evidence_reserve = min(evidence_tokens, avail // 2)
    rest = max(0, avail - evidence_reserve)

    # Aggressive mode prioritizes the current task context; precision mode
    # protects more conversational history. The final context cap remains
    # task-specific in every mode.
    history_share = _HISTORY_SHARE[task]
    if mode is QitoMode.AGGRESSIVE:
        history_share *= 0.80
    elif mode is QitoMode.PRECISION:
        history_share = min(0.80, history_share * 1.20)
    context_share = 1.0 - history_share

    history_cap = int(rest * history_share)
    retained_history = min(history_tokens, history_cap)
    context = min(max(0, rest - retained_history), int(rest * context_share))
    return TaskBudget(base.context_window_tokens, base.input_limit_tokens, base.reserved_output_tokens,
                      base.safety_margin_tokens, system, history_tokens, evidence_reserve,
                      history_cap, context)


def fit_context(context: Mapping[str, str], limit_tokens: int, count: Callable[[str], int],
                mode: QitoMode, vault: EvidenceVault | None, *, normalize: bool = True,
                validate_output: bool = True,
                keep: frozenset[str] = frozenset()) -> tuple[dict[str, str], list[str], int, int]:
    """Shrink context to ``limit_tokens`` only if it does not fit: escalate compression
    (validated), then vault whole sections that hold no protected security lines.
    Returns (context, notes, fallbacks, failures). Evidence is never touched."""
    out = dict(context)
    notes: list[str] = []
    fallbacks = failures = 0
    total = sum(count(v) for v in out.values())
    if total <= limit_tokens or vault is None:
        return out, notes, fallbacks, failures
    for stronger in escalation(mode):
        for name in sorted(out, key=lambda n: -count(out[n])):
            if total <= limit_tokens:
                break
            before = count(out[name])
            res = compress_checked(out[name], stronger, vault, validate_output=validate_output,
                                   normalize=normalize, redact=not name.startswith("tool"),
                                   count_tokens=count)
            fallbacks += res.fallbacks
            failures += 1 if res.issues else 0
            if res.changed:
                out[name] = res.text
                total -= before - count(res.text)
        notes.append(f"escalated compression to {stronger.value} to fit context budget")
        if total <= limit_tokens:
            return out, notes, fallbacks, failures
    for name in sorted(out, key=lambda n: -count(out[n])):
        if total <= limit_tokens:
            break
        text = out[name]
        # NOTE: ``is_always_kept`` (relevance.py) is deliberately NOT consulted here.
        # It protects semantically-named sections ("findings", "evidence", ...) from
        # being *dropped* as irrelevant during relevance filtering, where loss is
        # permanent. Vaulting here is lossless (vault.put() keeps a hash-verified,
        # retrievable original), so the very sections that dominate token count in a
        # findings-heavy payload must remain eligible for digesting; exempting them
        # by name previously made a configured cost cap unenforceable in practice.
        if name in keep or any(is_protected_line(ln) for ln in text.splitlines()):
            continue
        stub = omit_stub(name, text, vault.put(text), "does not fit token budget")
        savings = count(text) - count(stub)
        if savings <= 0:
            continue
        total -= savings
        out[name] = stub
        notes.append(f"vaulted section '{name}' to fit context budget")
    return out, notes, fallbacks, failures