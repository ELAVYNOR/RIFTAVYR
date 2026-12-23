"""QitoOptimizer: dedupe -> relevance -> evidence -> semantic compression -> adaptive fit."""
from __future__ import annotations

import json
from typing import Any

from .compression.deduplication import deduplicate_with_stats
from .compression.evidence import REF_RE, EvidenceVault, protect
from .compression.semantic import compress_checked, compress_history
from .context.budgeting import allocate, fit_context
from .context.filtering import filter_context
from .context.relevance import detect_focus
from .contracts import OptimizedRequest, OptimizeRequest
from .policies import QitoConfig, policy_for
from .provider_adapter import ProviderAdapter

_EXACT_FOCUS = frozenset({"idor", "auth"})  # object ids / identities are the evidence here
_STAT_KEYS = ("messages_deduplicated", "sections_filtered", "sections_compressed",
              "evidence_vaulted", "history_compressed", "integrity_failures", "fallbacks",
              "budget_escalations")


def _msg_text(msg: dict[str, Any]) -> str:
    content = msg.get("content", "")
    if isinstance(content, str):
        return content
    try:
        return json.dumps(content, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(content)


class QitoOptimizer:
    def __init__(self, config: QitoConfig, vault: EvidenceVault | None = None) -> None:
        self.config = config
        self.vault = vault if vault is not None else EvidenceVault()

    @staticmethod
    def _used(adapter: ProviderAdapter, req: OptimizeRequest, messages: list[dict[str, Any]],
              context: dict[str, str], evidence: dict[str, str]) -> int:
        message_tokens = adapter.count_request_tokens(
            messages, instructions=req.instructions, tools_text=req.tools_text)
        return (message_tokens + req.accounting_overhead
                + sum(adapter.count_tokens(v) for v in context.values())
                + sum(adapter.count_tokens(v) for v in evidence.values()))

    def optimize(self, req: OptimizeRequest) -> OptimizedRequest:
        cfg = self.config
        adapter = ProviderAdapter(req.model, req.provider)
        mode, pol, task = cfg.mode, policy_for(cfg.mode), req.task_type
        messages, context, evidence = list(req.messages), dict(req.context), dict(req.evidence)
        stats = dict.fromkeys(_STAT_KEYS, 0)
        notes: list[str] = []
        focus = req.focus
        original = self._used(adapter, req, messages, context, evidence)
        original_evidence = dict(evidence)
        validate_output = cfg.quality_checks
        # Without a vault no pass can create a qito:// reference or drop content.
        vault = self.vault if req.retrieval_available else None

        if True:
            if not focus:
                focus = detect_focus(req.instructions, _msg_text(messages[-1]) if messages else "")
            normalize = focus not in _EXACT_FOCUS
            if cfg.deduplication:
                messages, stats["messages_deduplicated"] = deduplicate_with_stats(
                    messages, mode, retrieval_available=req.retrieval_available)
            if cfg.relevance_filtering:
                filtered = filter_context(context, task.value, mode, focus, vault,
                                          count_tokens=adapter.count_tokens)
                stats["sections_filtered"] = sum(1 for k in context if filtered.get(k) != context[k])
                context = filtered
            if cfg.evidence_preservation:
                evidence = protect(evidence, vault, inline_chars=pol.evidence_inline_chars)
                stats["evidence_vaulted"] = sum(1 for k in evidence if evidence[k] != original_evidence[k])
            if cfg.semantic_compression:
                for name, text in list(context.items()):
                    res = compress_checked(text, mode, vault, validate_output=validate_output,
                                           normalize=normalize, redact=not name.startswith("tool"),
                                           count_tokens=adapter.count_tokens)
                    stats["fallbacks"] += res.fallbacks
                    stats["integrity_failures"] += 1 if res.issues else 0
                    if res.changed:
                        context[name] = res.text
                        stats["sections_compressed"] += 1
                    for issue in res.issues:
                        notes.append(f"integrity: section '{name}' kept uncompressed ({issue})")

        sys_tokens = (adapter.count_request_tokens([], instructions=req.instructions, tools_text=req.tools_text)
                      + req.accounting_overhead)
        hist_tokens = adapter.count_request_tokens(messages)
        ev_tokens = sum(adapter.count_tokens(v) for v in evidence.values())
        budget = allocate(adapter, task, mode, system_tokens=sys_tokens, history_tokens=hist_tokens,
                          evidence_tokens=ev_tokens)
        used = self._used(adapter, req, messages, context, evidence)

        cost_cap = int(getattr(cfg, "cost_target_tokens", 0) or 0)
        trigger = int(budget.input_limit_tokens * pol.target_ratio)
        if cost_cap:
            trigger = min(trigger, cost_cap)
        if cfg.semantic_compression and used > trigger:
            ctx_limit = budget.context_tokens
            if cost_cap:
                non_context = used - sum(adapter.count_tokens(v) for v in context.values())
                ctx_limit = min(ctx_limit, max(2000, cost_cap - non_context))
            names = list(context)
            # Under an active hard cost cap, a wide verbatim-exemption window directly
            # defeats the cap (it can protect most/all of a findings-heavy payload from
            # ever being vaulted). Shrink the untouchable window to just the newest
            # section in that case; fit_context() still vaults losslessly (hash-verified,
            # retrievable), so nothing but the single freshest section is pinned.
            keep = frozenset(names[-1:]) if cost_cap else frozenset(names[:1] + names[-6:])
            messages, changed, fb, fail = compress_history(messages, mode, vault,
                                                           validate_output=validate_output,
                                                           normalize=focus not in _EXACT_FOCUS,
                                                           count_tokens=adapter.count_tokens)
            stats["history_compressed"] += changed
            stats["fallbacks"] += fb
            stats["integrity_failures"] += fail
            context, fnotes, fb, fail = fit_context(context, ctx_limit, adapter.count_tokens,
                                                    mode, vault, normalize=focus not in _EXACT_FOCUS,
                                                    validate_output=validate_output, keep=keep)
            stats["fallbacks"] += fb
            stats["integrity_failures"] += fail
            stats["budget_escalations"] += len(fnotes)
            notes.extend(fnotes)
            used = self._used(adapter, req, messages, context, evidence)

        needs = used > int(budget.input_limit_tokens * pol.trigger_ratio)
        refs = {}
        for key, value in evidence.items():
            found = REF_RE.search(value) if value != original_evidence.get(key) else None
            if found:
                refs[key] = found.group(0)
        result = OptimizedRequest(
            messages=messages, model=req.model, provider=adapter.provider, task_type=task, mode=mode,
            input_tokens=used, input_limit=budget.input_limit_tokens,
            output_reserve=budget.reserved_output_tokens, context_window=budget.context_window_tokens,
            needs_compaction=needs, context=context, evidence=evidence,
            focus=focus, original_tokens=original, saved_tokens=max(0, original - used),
            compression_ratio=round(used / original, 4) if original else 1.0,
            context_budget=budget.context_tokens, integrity_ok=stats["integrity_failures"] == 0,
            fallbacks=stats["fallbacks"], evidence_refs=refs, stats=stats, notes=notes,
            cost_target_tokens=cost_cap,
        )
        result.reconcile_counts(original, used, trigger_ratio=pol.trigger_ratio)
        return result
