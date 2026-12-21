"""Relevance filtering: unrelated sections become a one-line stub with a retrieval ref."""
from __future__ import annotations

from typing import Callable, Mapping

from .tokens import estimate_tokens

from ..compression.evidence import EvidenceVault
from ..contracts import QitoMode
from ..policies import policy_for
from .relevance import is_relevant


def omit_stub(name: str, text: str, ref: str, reason: str) -> str:
    return (f"[qito: section '{name}' omitted ({reason}); {len(text)} chars "
            f"(~{estimate_tokens(text)} tokens); retrieve: {ref}]")


def filter_context(context: Mapping[str, str], task: str, mode: QitoMode = QitoMode.BALANCED,
                   focus: str = "", vault: EvidenceVault | None = None, *,
                   count_tokens: Callable[[str], int] = estimate_tokens) -> dict[str, str]:
    """Never drops anything without a recoverable reference (no vault => keep as is)."""
    threshold = policy_for(mode).relevance_threshold
    if threshold <= 0 or vault is None:
        return dict(context)
    out: dict[str, str] = {}
    for name, text in context.items():
        if not text or is_relevant(text, task, focus, name=name, threshold=threshold):
            out[name] = text
            continue
        reason = f"not relevant to {task}" + (f"/{focus}" if focus else "")
        stub = omit_stub(name, text, vault.put(text), reason)
        out[name] = stub if count_tokens(stub) < count_tokens(text) else text
    return out
