"""Universal QITO gateway (corrected): every generation call is optimized here first.

Correction vs first version: a bare prompt sent as a chat *message* was protected
history and never compressed. Prompts now go through the context-compression
route (semantic/dedup/evidence/integrity), so repetitive content actually shrinks.
System instructions are never compressed; tool/multimodal items are preserved;
already-optimized input is never re-compressed. Any failure blocks provider I/O.
Cache: bounded LRU + TTL, provider/model/policy/task-aware, thread-safe.
"""
from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections import OrderedDict
from typing import Any

from contextlib import contextmanager
from contextvars import ContextVar

from .contracts import QitoMode
from .compression.semantic import compress_checked
from .context.tokens import estimate_tokens
from . import receipt as _rc
from .adapters.hooks import current_app
from .compression.integrity import redact_secrets
from .contracts import TaskType
from .engine import get_engine
from .policies import policy_for
from .provider_adapter import ProviderAdapter

logger = logging.getLogger(__name__)
_CACHE_MAX, _CACHE_TTL = 128, 300.0
_cache: "OrderedDict[str, tuple[float, str]]" = OrderedDict()
_lock = threading.Lock()
BYPASS = ("token_count", "pricing", "cost")
TOOL_OUTPUT_TYPES = frozenset({"function_call_output", "custom_tool_call_output"})


_SINK: ContextVar[list | None] = ContextVar("qito_sink", default=None)


@contextmanager
def capture():
    """Collect per-call outcomes (optimized output or skipped receipt) for the QITO API."""
    events: list = []
    token = _SINK.set(events)
    try:
        yield events
    finally:
        _SINK.reset(token)


def _emit(event: dict[str, Any]) -> None:
    sink = _SINK.get()
    if sink is not None:
        sink.append(event)


class QitoGatewayError(RuntimeError):
    """Raised when mandatory prompt optimization or validation fails."""


def _live():
    """Return the optional display bus without coupling it to optimization."""
    try:
        from .adapters import get_live_bus
        return get_live_bus()
    except Exception:  # noqa: BLE001 - the display is optional
        return None


def _live_begin(stage: str) -> tuple[Any, str]:
    live = _live()
    try:
        return (live, live.qito_begin(stage)) if live is not None else (None, "")
    except Exception:  # noqa: BLE001 - display must never affect optimization
        return None, ""


def _live_end(live: Any, sid: str, stats: dict[str, Any] | None, *, dispatches: bool = True) -> None:
    if live is None or not sid:
        return
    try:
        live.qito_end(sid, stats, dispatches=dispatches)
    except Exception:  # noqa: BLE001 - display must never affect optimization
        pass


def _can_retrieve(retrieval_available: bool, workspace: Any) -> bool:
    """References are usable only with the retrieval tool and a scan workspace."""
    return bool(retrieval_available and getattr(workspace, "scan_id", None))


def _key(prompt: str, model: str, provider: str, task_type: Any, focus: str, mode: str, scope: str) -> str:
    return hashlib.sha256(f"{scope}|{provider}|{model}|{mode}|{task_type}|{focus}|{prompt}".encode()).hexdigest()


def _cache_get(k: str) -> str | None:
    with _lock:
        hit = _cache.get(k)
        if hit and time.monotonic() - hit[0] <= _CACHE_TTL:
            _cache.move_to_end(k)
            return hit[1]
        if hit:
            del _cache[k]
        return None


def _cache_put(k: str, v: str) -> None:
    with _lock:
        _cache[k] = (time.monotonic(), v)
        _cache.move_to_end(k)
        while len(_cache) > _CACHE_MAX:
            _cache.popitem(last=False)


def optimize_prompt(prompt: str, *, model: str = "", provider: str = "",
                    task_type: TaskType | str = TaskType.GENERAL, focus: str = "",
                    stage: str = "unknown", cache_scope: str = "",
                    workspace: Any = None,
                    retrieval_available: bool = False) -> tuple[str, dict[str, Any]]:
    live, live_sid = _live_begin(stage)
    info: dict[str, Any] = {}
    try:
        optimized_prompt, info = _optimize_prompt(
            prompt, model=model, provider=provider, task_type=task_type,
            focus=focus, stage=stage, cache_scope=cache_scope, workspace=workspace,
            retrieval_available=retrieval_available,
        )
    finally:
        _live_end(live, live_sid, info, dispatches=True)
    return optimized_prompt, info


def _optimize_prompt(prompt: str, *, model: str = "", provider: str = "",
                     task_type: TaskType | str = TaskType.GENERAL, focus: str = "",
                     stage: str = "unknown", cache_scope: str = "",
                     workspace: Any = None,
                     retrieval_available: bool = False) -> tuple[str, dict[str, Any]]:
    try:
        engine = get_engine()
        prior = _rc.STORE.find_output(
            _rc.fingerprint([{"content": prompt}]), application=current_app())
        if prior is not None:
            _emit({"event": "skipped", "receipt": prior})
            return redact_secrets(prompt), {"already_optimized": 1, "stage": stage}
        workspace_scan = str(getattr(workspace, "scan_id", "") or "")
        workspace_tenant = str(
            getattr(workspace, "tenant_id", "") or getattr(workspace, "org_id", "") or ""
        )
        if workspace_scan:
            effective_scope = (
                f"tenant:{workspace_tenant}|scan:{workspace_scan}|scope:{cache_scope}"
                if cache_scope else f"tenant:{workspace_tenant}|scan:{workspace_scan}"
            )
        elif cache_scope:
            # An explicit caller-provided scope is the only cache namespace
            # available when no workspace object is supplied.
            effective_scope = f"scope:{cache_scope}"
        else:
            effective_scope = ""
        # Evidence references are scan-local. A global cache can return a
        # compacted prompt whose qito:// reference exists only in another scan.
        # Therefore cache reuse is opt-in and requires an explicit scan-scoped
        # namespace; tenant identity alone is deliberately insufficient.
        if effective_scope and current_app():
            effective_scope = f"app:{current_app()}|{effective_scope}"
        cache_allowed = bool(effective_scope)
        retrieval = _can_retrieve(retrieval_available, workspace)
        if effective_scope:
            effective_scope = f"retrieval:{int(retrieval)}|{effective_scope}"
        k = _key(prompt, model, provider, task_type, focus, engine.config.mode.value, effective_scope)
        cached = _cache_get(k) if cache_allowed else None
        if cached is not None:
            engine.telemetry.record_cache(hit=True)
            return cached, {"cached": 1, "stage": stage}
        if cache_allowed:
            engine.telemetry.record_cache(hit=False)
        with engine.workspace_scope(workspace):
            out = engine.optimize(messages=[], model=model or "default", provider=provider,
                                  task_type=task_type, focus=focus, context={"content": prompt},
                                  retrieval_available=retrieval, record_telemetry=False)
        if not out.integrity_ok:
            engine.telemetry.record_failure()
            raise QitoGatewayError(f"QITO integrity validation failed for stage {stage!r}")
        optimized = redact_secrets(out.context.get("content", prompt))
        adapter = ProviderAdapter(model or "default", provider)
        out.reconcile_counts(adapter.count_tokens(prompt), adapter.count_tokens(optimized),
                             trigger_ratio=policy_for(out.mode).trigger_ratio)
        engine.record_optimization(out)
        stats = {"stage": stage, "original_tokens": out.original_tokens, "input_tokens": out.input_tokens,
                 "saved_tokens": max(0, out.original_tokens - out.input_tokens),
                 "compression_ratio": out.compression_ratio, "needs_compaction": out.needs_compaction,
                 "evidence_refs": out.evidence_refs, "token_count_source": out.token_count_source,
                 "cost_target_tokens": out.cost_target_tokens,
                 "cost_target_exceeded": out.cost_target_exceeded}
        if cache_allowed:
            _cache_put(k, optimized)
        _rc.record([{"content": prompt}], [{"content": optimized}], config=engine.config,
                   application=current_app())
        _emit({"event": "optimized", "out": out})
        return optimized, stats
    except QitoGatewayError:
        raise
    except Exception as exc:  # noqa: BLE001 - provider requests must fail closed
        try:
            get_engine().telemetry.record_failure()
        except Exception:
            logger.debug("QITO telemetry unavailable while recording failure", exc_info=True)
        logger.exception("QITO optimization failed stage=%s", stage)
        raise QitoGatewayError(
            f"QITO optimization failed for stage {stage!r} ({type(exc).__name__})"
        ) from exc


def _redact_message_content(content: Any) -> Any:
    """Redact secrets without changing non-text multimodal payloads."""
    if isinstance(content, str):
        return redact_secrets(content)
    if isinstance(content, list):
        redacted = []
        for part in content:
            if isinstance(part, dict):
                item = dict(part)
                if isinstance(item.get("text"), str):
                    item["text"] = redact_secrets(item["text"])
                redacted.append(item)
            else:
                redacted.append(part)
        return redacted
    return content


def _redact_item(item: Any) -> Any:
    if not isinstance(item, dict) or "content" not in item:
        return item
    return {**item, "content": _redact_message_content(item["content"])}


def _has_text(content: Any) -> bool:
    """False for a turn that only carries tool results or media."""
    if isinstance(content, list):
        return any(isinstance(p, str) or (isinstance(p, dict) and isinstance(p.get("text"), str))
                   for p in content)
    return isinstance(content, str)


def _shrink_content(content: Any, saved: list[int]) -> Any:
    """Lossless log/JSON compaction of a string or of text blocks; adds saved tokens to ``saved``."""
    def shrink(text: str) -> str:
        result = compress_checked(text, QitoMode.BALANCED, None, redact=False)
        if result.changed:
            saved[0] += max(0, estimate_tokens(text) - estimate_tokens(result.text))
        return result.text

    if isinstance(content, str):
        return shrink(content)
    if isinstance(content, list):
        return [{**p, "text": shrink(p["text"])} if isinstance(p, dict) and isinstance(p.get("text"), str) else p
                for p in content]
    return content


def optimize_messages(messages: list[dict[str, Any]], *, model: str = "", provider: str = "",
                      task_type: TaskType | str = TaskType.GENERAL, stage: str = "agent_engine",
                      workspace: Any = None, mode: Any = None,
                      instructions: str = "", tools_text: str = "",
                      retrieval_available: bool = False) -> list[dict[str, Any]]:
    """Optimize per-request text while preserving system/tool semantics and media.

    Secret redaction is unconditional for textual content, including system and
    tool messages. Compression applies only to user/assistant text and tool
    outputs. Only QITO's own receipts mark content as already optimized.
    """
    try:
        engine = get_engine()

        prior = _rc.STORE.find_output(_rc.fingerprint(messages), application=current_app())
        if prior is not None:  # already optimized upstream: redact only, never re-compress
            _emit({"event": "skipped", "receipt": prior})
            return [_redact_item(dict(m)) if isinstance(m, dict) else m for m in messages]

        # Instructions and tool schemas are part of the provider prompt even
        # though the Agents SDK keeps them outside ModelInputData.input. Include
        # them in QITO's model-aware budget accounting without rewriting them.
        instructions = instructions if isinstance(instructions, str) else ""
        tools_text = tools_text if isinstance(tools_text, str) else ""

        sections: dict[str, str] = {}
        targets: list[tuple[int, int | None, str]] = []
        result = [{k: v for k, v in m.items() if k != "_qito_optimized"} if isinstance(m, dict) else m
                  for m in messages]

        # The latest user question is redacted only: never compressed, filtered or
        # replaced. Its text is still passed to the engine so it counts in the budget.
        latest = next((i for i in range(len(result) - 1, -1, -1)
                       if isinstance(result[i], dict)
                       and str(result[i].get("role", "")).lower() == "user"
                       and _has_text(result[i].get("content"))), None)
        question: list[dict[str, Any]] = []
        latest_saved, tool_saved = [0], [0]

        for i, message in enumerate(result):
            if not isinstance(message, dict):
                continue
            role = str(message.get("role", "")).lower()
            content = message.get("content")
            if not role and str(message.get("type", "")).lower() in TOOL_OUTPUT_TYPES:
                output = message.get("output")
                if isinstance(output, str):
                    sections[f"tool{i}"] = output
                    targets.append((i, None, "output"))
                elif isinstance(output, list):
                    safe_parts = [dict(part) if isinstance(part, dict) else part for part in output]
                    for j, part in enumerate(safe_parts):
                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                            sections[f"tool{i}_{j}"] = part["text"]
                            targets.append((i, j, "output"))
                    message["output"] = safe_parts
                continue
            # Secrets must never pass through just because a message is protected
            # from compression.
            if role in {"system", "developer"}:
                message["content"] = _redact_message_content(content)
                continue
            if role in {"tool", "function"}:
                message["content"] = _shrink_content(_redact_message_content(content), tool_saved)
                continue
            if i == latest:
                message["content"] = _redact_message_content(content)
                parts = message["content"] if isinstance(message["content"], list) else [message["content"]]
                text = "\n".join(
                    part if isinstance(part, str) else str(part.get("text") or "")
                    for part in parts if isinstance(part, (str, dict)))
                question = [{"role": "user", "content": text}]
                message["content"] = _shrink_content(message["content"], latest_saved)
                continue
            if isinstance(content, str):
                sections[f"m{i}"] = content
                targets.append((i, None, "content"))
            elif isinstance(content, list):
                safe_parts = [dict(part) if isinstance(part, dict) else part for part in content]
                for j, part in enumerate(safe_parts):
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        sections[f"m{i}_{j}"] = part["text"]
                        targets.append((i, j, "content"))
                message["content"] = safe_parts

        if not messages and not (instructions or tools_text):
            return result

        adapter = ProviderAdapter(model or "default", provider)
        original_tokens = adapter.count_request_tokens(
            messages, instructions=instructions, tools_text=tools_text)
        projected_tokens = (adapter.count_request_tokens(question)
                            + sum(adapter.count_tokens(v) for v in sections.values()))
        # Untransformed fields still consume input capacity. Subtract the
        # projected content already represented in the optimizer.
        overhead = max(0, adapter.count_request_tokens(result) - projected_tokens)

        live, live_sid = _live_begin(stage)
        out = None
        try:
            with engine.workspace_scope(workspace):
                out = engine.optimize(
                    messages=question, model=model or "default", provider=provider,
                    task_type=task_type, context=sections, mode=mode,
                    instructions=instructions, tools_text=tools_text,
                    retrieval_available=_can_retrieve(retrieval_available, workspace),
                    accounting_overhead=overhead, record_telemetry=False,
                )
            if not out.integrity_ok:
                engine.telemetry.record_failure()
                raise QitoGatewayError(
                    f"QITO integrity validation failed for stage {stage!r}"
                )

            for i, j, field in targets:
                prefix = "tool" if field == "output" else "m"
                key = f"{prefix}{i}" if j is None else f"{prefix}{i}_{j}"
                optimized_text = out.context.get(key, sections[key])
                if field != "output":
                    optimized_text = redact_secrets(optimized_text)
                if j is None:
                    result[i][field] = optimized_text
                else:
                    parts = list(result[i][field])
                    part = dict(parts[j])
                    part["text"] = optimized_text
                    parts[j] = part
                    result[i][field] = parts
                result[i]["_qito_optimized"] = True  # output-only; incoming values are discarded above
            final_tokens = adapter.count_request_tokens(
                result, instructions=instructions, tools_text=tools_text)
            out.reconcile_counts(original_tokens, final_tokens,
                                 trigger_ratio=policy_for(out.mode).trigger_ratio)
            engine.record_optimization(out)
            _rc.record(messages, result, config=engine.config, application=current_app())
            _emit({"event": "optimized", "out": out})
            return result
        finally:
            _live_end(live, live_sid, {
                "original_tokens": getattr(out, "original_tokens", 0),
                "input_tokens": getattr(out, "input_tokens", 0),
            })
    except QitoGatewayError:
        raise
    except Exception as exc:  # noqa: BLE001 - provider requests must fail closed
        try:
            get_engine().telemetry.record_failure()
        except Exception:
            pass
        logger.exception("QITO message optimization failed stage=%s", stage)
        raise QitoGatewayError(
            f"QITO message optimization failed for stage {stage!r} ({type(exc).__name__})"
        ) from exc
