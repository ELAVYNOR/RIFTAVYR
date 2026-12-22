"""Offline token and retention benchmarking, plus separately attributed API usage."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import time
from dataclasses import asdict, dataclass, field, replace
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterable, Mapping

from .compression.evidence import REF_RE
from .compression.structured import MARK, expand_tables
from .contracts import TaskType
from .engine import QitoEngine, get_engine

_COUNTER = "utf8_bytes_div_3_per_request_field"


@dataclass(frozen=True, slots=True)
class BenchmarkCase:
    name: str
    messages: tuple[dict[str, Any], ...] = ()
    context: Mapping[str, str] = field(default_factory=dict)
    evidence: Mapping[str, str] = field(default_factory=dict)
    instructions: str = ""
    tools_text: str = ""
    retrieval_available: bool = False
    json_sections: tuple[str, ...] = ()
    jsonl_sections: tuple[str, ...] = ()
    required_literals: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


def _count(text: str) -> int:
    # Fixed counter for comparisons across versions. Not a billing tokenizer.
    return (len(text.encode("utf-8", "surrogatepass")) + 2) // 3 if text else 0


def _request_count(messages, context, evidence, instructions, tools_text) -> int:
    return (_count(instructions) + _count(tools_text)
            + sum(_count(json.dumps({k: v for k, v in message.items() if k != "_qito_optimized"},
                                    ensure_ascii=False, separators=(",", ":"), default=str)) for message in messages)
            + sum(_count(value) for value in context.values())
            + sum(_count(value) for value in evidence.values()))


def _digest(case: BenchmarkCase) -> str:
    data = json.dumps(asdict(case), sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _source_body(text: str) -> str:
    # Strip only QITO's final retrieval annotation, not arbitrary lines in the document.
    lines = text.split("\n")
    if lines and lines[-1].startswith("[qito: compressed section; original: ") and REF_RE.search(lines[-1]):
        return "\n".join(lines[:-1])
    return text


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise ValueError("nonstandard JSON constant")


def _load_json(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_json_object, parse_float=Decimal,
                      parse_constant=_reject_constant)


def _decode(text: str, *, jsonl: bool) -> Any:
    body = _source_body(text).strip()
    if body.startswith(MARK):
        return _load_json(expand_tables(body))
    if jsonl:
        return [_load_json(line) for line in body.splitlines() if line.strip()]
    return _load_json(body)


def _same_value(left: Any, right: Any) -> bool:
    # Python otherwise treats True == 1 and False == 0.
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(_same_value(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(_same_value(a, b) for a, b in zip(left, right, strict=False))
    return left == right


def _visible_exact(before: str, after: str, *, json_section: bool, jsonl: bool) -> bool:
    if before == after:
        return True
    if json_section or jsonl:
        try:
            return _same_value(_decode(before, jsonl=jsonl), _decode(after, jsonl=jsonl))
        except (ValueError, TypeError, RecursionError):
            return False
    return False


def _quality(case: BenchmarkCase, out: Any, vault: Any) -> dict[str, Any]:
    original_messages = list(case.messages)
    messages = out.messages
    framing_ok = len(original_messages) == len(messages) and all(
        {k: v for k, v in original.items() if k != "content"}
        == {k: v for k, v in result.items() if k not in {"content", "_qito_optimized"}}
        for original, result in zip(original_messages, messages, strict=False)
    )
    newest_user = next((i for i in range(len(original_messages) - 1, -1, -1)
                        if original_messages[i].get("role") == "user"), None)
    protected = {i for i, msg in enumerate(original_messages)
                 if (msg.get("role") in {"system", "developer"} or msg.get("tool_calls")
                     or msg.get("function_call") or i == newest_user or i == len(original_messages) - 1)}
    continuity_ok = framing_ok and all(
        original_messages[i].get("content") == messages[i].get("content") for i in protected
    )
    history_visible = history_recoverable = 0
    for original, result in zip(original_messages, messages, strict=False):
        old_content, new_content = original.get("content"), result.get("content")
        exact = old_content == new_content
        recovered = False
        if isinstance(old_content, str) and isinstance(new_content, str):
            exact = _visible_exact(old_content, new_content,
                                   json_section=old_content.lstrip().startswith(("{", "[")), jsonl=False)
            recovered = case.retrieval_available and any(
                vault.get(ref) == old_content for ref in REF_RE.findall(new_content))
        history_visible += int(exact)
        history_recoverable += int(exact or recovered)
    sections = []
    for kind, before_sections, after_sections in (
        ("context", case.context, out.context), ("evidence", case.evidence, out.evidence),
    ):
        for name, before in before_sections.items():
            after = after_sections.get(name, "")
            visible = name in after_sections and _visible_exact(
                before, after, json_section=(kind == "context" and name in case.json_sections),
                jsonl=(kind == "context" and name in case.jsonl_sections))
            refs = REF_RE.findall(after)
            recoverable = visible or (case.retrieval_available and any(
                vault.get(ref) == before for ref in refs))
            required = case.required_literals.get(name, ())
            # Check visible expanded values as well as the actual encoded representation.
            expanded = expand_tables(after) if MARK in after else ""
            sections.append({
                "kind": kind, "name": name, "exact_visible": visible,
                "exact_recoverable": recoverable,
                "required_literals": len(required),
                "visible_literals": sum(literal in after or literal in expanded for literal in required),
                "recoverable_literals": sum(literal in after or literal in expanded
                                            or (recoverable and literal in before) for literal in required),
            })
    return {
        "message_framing_ok": framing_ok, "conversation_continuity_ok": continuity_ok,
        "message_count": len(original_messages), "exact_visible_messages": history_visible,
        "exact_recoverable_messages": history_recoverable,
        "sections": sections, "exact_visible_sections": sum(row["exact_visible"] for row in sections),
        "exact_recoverable_sections": sum(row["exact_recoverable"] for row in sections),
        "section_count": len(sections),
        "required_literals": sum(row["required_literals"] for row in sections),
        "visible_literals": sum(row["visible_literals"] for row in sections),
        "recoverable_literals": sum(row["recoverable_literals"] for row in sections),
        # This suite evaluates input data, not generated answers.
        "generated_answer_quality": None,
    }


def _isolated_engine() -> QitoEngine:
    return QitoEngine(replace(get_engine().config, evidence_dir="", telemetry=False))


def _price(rate: float | None, tokens: int) -> float | None:
    if rate is None:
        return None
    if isinstance(rate, bool) or not isinstance(rate, (float, int)) or not math.isfinite(rate) or rate < 0:
        raise ValueError("input benchmark rate must be finite and non-negative")
    return tokens / 1_000_000 * rate


def benchmark_cases(cases: Iterable[BenchmarkCase], *, model: str = "gpt-4o", provider: str = "",
                    task_type: TaskType | str = TaskType.GENERAL,
                    input_price_per_1m: float | None = None) -> dict[str, Any]:
    """Run the actual optimizer locally, without dispatch or live telemetry side effects."""
    _price(input_price_per_1m, 0)
    rows = []
    started = time.perf_counter()
    config = _isolated_engine().config
    for case in cases:
        before = _request_count(case.messages, case.context, case.evidence, case.instructions, case.tools_text)
        row: dict[str, Any] = {"name": case.name, "case_id": _digest(case), "before": before}
        engine = QitoEngine(config)  # no state, vault, or receipts reused between cases
        t0 = time.perf_counter()
        try:
            out = engine.optimize(messages=list(case.messages), context=dict(case.context),
                                  evidence=dict(case.evidence), instructions=case.instructions,
                                  tools_text=case.tools_text, model=model, provider=provider,
                                  task_type=task_type, retrieval_available=case.retrieval_available)
            after = _request_count(out.messages, out.context, out.evidence, case.instructions, case.tools_text)
            row.update(after=after, saved=max(0, before - after), growth=max(0, after - before),
                       optimizer_before=out.original_tokens, optimizer_after=out.input_tokens,
                       optimizer_count_source=getattr(out, "token_count_source", "legacy_estimate"),
                       integrity_ok=out.integrity_ok, fallbacks=out.fallbacks,
                       quality=_quality(case, out, engine.vault), error=None)
        except Exception as exc:  # benchmark errors are reported, never treated as successful optimization  # noqa: BLE001
            row.update(after=None, saved=None, growth=None, integrity_ok=None, quality=None,
                       error=type(exc).__name__)
        row["latency_ms"] = round((time.perf_counter() - t0) * 1000, 3)
        rows.append(row)
    completed = [row for row in rows if row["error"] is None]
    before = sum(row["before"] for row in completed)
    after = sum(row["after"] for row in completed)
    saved = max(0, before - after)
    return {
        "model": model, "provider": provider, "task_type": getattr(task_type, "value", task_type),
        "counter": _COUNTER, "mode": config.mode.value, "requests": len(rows), "completed": len(completed),
        "failed": len(rows) - len(completed), "input_tokens_before": before, "input_tokens_after": after,
        "saved_tokens": saved, "net_token_change": after - before,
        "compression_ratio": after / before if before else 1.0,
        "est_cost_saved_usd": _price(input_price_per_1m, saved),
        "integrity_failures": sum(not row["integrity_ok"] for row in completed),
        "continuity_failures": sum(not row["quality"]["conversation_continuity_ok"] for row in completed),
        "provider_calls": 0, "provider_input_tokens": None, "provider_output_tokens": None,
        "provider_cached_tokens": None, "actual_cost_usd": None, "generated_answer_quality": None,
        "latency_ms": round((time.perf_counter() - started) * 1000, 3), "rows": rows,
    }


def compare_benchmark_reports(baseline: Mapping[str, Any], updated: Mapping[str, Any]) -> dict[str, Any]:
    """Compare matched inputs with one counter. Reject incomparable reports, not model requests."""
    for key in ("model", "provider", "task_type", "counter", "mode"):
        if baseline[key] != updated[key]:
            raise ValueError(f"benchmark comparison differs in {key}")
    old = {row["case_id"]: row for row in baseline["rows"]}
    new = {row["case_id"]: row for row in updated["rows"]}
    if old.keys() != new.keys() or len(old) != len(baseline["rows"]) or len(new) != len(updated["rows"]):
        raise ValueError("benchmark comparison must contain identical unique cases")
    rows = []
    for key, row in old.items():
        revised = new[key]
        if row["before"] != revised["before"]:
            raise ValueError("benchmark input count changed")
        comparable = row["after"] is not None and revised["after"] is not None
        rows.append({"name": row["name"], "unoptimized": row["before"], "baseline": row["after"],
                     "updated": revised["after"], "comparable": comparable,
                     "additional_tokens_saved": row["after"] - revised["after"] if comparable else None,
                     "baseline_quality": row["quality"], "updated_quality": revised["quality"]})
    matched = [row for row in rows if row["comparable"]]
    return {"counter": baseline["counter"], "matched_cases": len(matched), "total_cases": len(rows),
            "unoptimized_tokens": sum(row["unoptimized"] for row in matched),
            "baseline_tokens": sum(row["baseline"] for row in matched),
            "updated_tokens": sum(row["updated"] for row in matched),
            "additional_tokens_saved": sum(row["additional_tokens_saved"] for row in matched),
            "rows": rows}


def reference_cases() -> tuple[BenchmarkCase, ...]:
    """Deterministic non-sensitive fixtures; no network, tools, or provider calls."""
    rows = [{"index": i, "category": "sample", "description": "entry"} for i in range(100)]
    empties = [{**row, "note": None, "labels": [], "metadata": {}, "blank": ""} for row in rows]
    jsonl = "\n".join(json.dumps(row, ensure_ascii=False, separators=(",    ", ":    ")) for row in empties)
    repeated = "2025-01-01T00:00:00Z INFO sample batch completed\n" * 140
    unique = "\n".join(f"Paragraph {i}: unique example detail number {i * 17}." for i in range(250))
    prompt = "Please retain the complete example requirements. " * 25
    history = ({"role": "system", "content": "Respond accurately."},
               {"role": "developer", "content": "Do not change quoted values."},
               {"role": "user", "content": prompt},
               *tuple({"role": "assistant", "content": f"Example response {i}."} for i in range(30)),
               {"role": "user", "content": prompt},
               {"role": "assistant", "content": "Acknowledged."})
    extended_history = (
        {"role": "system", "content": "Keep the example record values."},
        *tuple({"role": "assistant", "content": json.dumps(
            [{"index": i, "batch": batch, "description": "sample record"} for i in range(120)],
            indent=4)} for batch in range(14)),
        {"role": "user", "content": "Please summarize this example."},
    )
    return (
        BenchmarkCase("short", messages=({"role": "user", "content": "Say hello."},)),
        BenchmarkCase("long_conversation", messages=history),
        BenchmarkCase("extended_history", messages=extended_history),
        BenchmarkCase("json_table", context={"data": json.dumps(rows, indent=4)}, json_sections=("data",)),
        BenchmarkCase("json_empty_values", context={"data": json.dumps(empties, indent=4)},
                      json_sections=("data",)),
        BenchmarkCase("jsonl", context={"data": jsonl}, jsonl_sections=("data",)),
        BenchmarkCase("repeated_logs", context={"data": repeated}, retrieval_available=True,
                      required_literals={"data": ("sample batch completed",)}),
        BenchmarkCase("unique_document", context={"data": unique}, retrieval_available=True,
                      required_literals={"data": ("Paragraph 0:", "Paragraph 249:")}),
        BenchmarkCase("multilingual", context={"data": json.dumps(
            [{"index": i, "text": "नमस्ते 世界 مرحبا 😀", "note": None} for i in range(100)],
            ensure_ascii=False, indent=4)}, json_sections=("data",)),
        BenchmarkCase("ambiguous_json", context={"data": "[\n" + ",\n".join(
            ['{"value":1,"value":2}'] * 150) + "\n]"}),
        BenchmarkCase("evidence_retrieval", evidence={"example": unique}, retrieval_available=True,
                      required_literals={"example": ("Paragraph 249:",)}),
    )


def benchmark(texts: Iterable[str], *, model: str = "gpt-4o", provider: str = "",
              task_type: TaskType | str = TaskType.GENERAL,
              input_price_per_1m: float | None = None) -> dict[str, Any]:
    """Backward-compatible context-only benchmark using the optimizer's estimate."""
    _price(input_price_per_1m, 0)
    engine = _isolated_engine()
    rows, t0 = [], time.perf_counter()
    for text in texts:
        out = engine.optimize(messages=[], model=model, provider=provider, task_type=task_type,
                              context={"data": text})
        rows.append({"before": out.original_tokens, "after": out.input_tokens,
                     "saved": out.saved_tokens, "ratio": out.compression_ratio,
                     "integrity_ok": out.integrity_ok})
    before = sum(r["before"] for r in rows)
    after = sum(r["after"] for r in rows)
    saved = max(0, before - after)
    estimated_cost_saved = _price(input_price_per_1m, saved)
    pricing_source = "caller_supplied_input_rate" if input_price_per_1m is not None else None
    if input_price_per_1m is None:
        try:
            from .adapters import resolve_price
            model_for_pricing = f"{provider}/{model}" if provider else model
            before_cost = resolve_price(model_for_pricing, before)
            after_cost = resolve_price(model_for_pricing, after)
            if before_cost is not None and after_cost is not None:
                estimated_cost_saved = max(0.0, before_cost - after_cost)
                pricing_source = "litellm_model_price_table"
        except Exception:  # noqa: BLE001,S110
            pass
    return {"requests": len(rows), "input_tokens_before": before, "input_tokens_after": after,
            "output_tokens": 0, "cached_tokens": 0, "provider_calls": 0,
            "provider_output_tokens": None, "provider_cached_tokens": None, "actual_cost_usd": None,
            "saved_tokens": saved, "compression_ratio": after / before if before else 1.0,
            "est_cost_saved_usd": estimated_cost_saved, "pricing_source": pricing_source,
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            "integrity_failures": sum(not r["integrity_ok"] for r in rows), "rows": rows}


def dashboard(*, input_price_per_1m: float | None = None, root: str | Path | None = None,
              scan_id: str | None = None, db_path: str | Path | None = None) -> dict[str, Any]:
    rec = get_engine().telemetry.to_record()
    before, after = rec["original_tokens"], rec["optimized_tokens"]
    if root is not None or scan_id is not None or db_path is not None:
        from .governance import usage_breakdown
        usage = usage_breakdown(root=root, scan_id=scan_id, db_path=db_path)
        scope = "selected_ledger"
    elif rec["execution_usage"]:
        usage = {}
        for row in rec["execution_usage"].values():
            for key, value in row.items():
                usage[key] = usage.get(key, 0) + value
        scope = "engine_execution_telemetry"
    else:
        # The legacy aggregate has no missingness metadata. Do not combine it with
        # execution telemetry or ledger totals, which may describe the same calls.
        legacy = rec["provider_usage"].values()
        usage = {"calls": sum(row["requests"] for row in legacy),
                 "reported_output_tokens": sum(row["output_tokens"] for row in legacy),
                 "cached_input_tokens": sum(row["cached_tokens"] for row in legacy),
                 "reported_cost_usd": sum(row["reported_cost"] for row in legacy)}
        scope = "legacy_provider_telemetry"
    output = usage.get("recorded_output_tokens", usage.get("reported_output_tokens", 0))
    cached = usage.get("cached_input_tokens", 0)
    return {**rec, "output_tokens": output, "cached_tokens": cached,
            "provider_output_tokens": usage.get("reported_output_tokens") if usage.get("reported_output_calls") else None,
            "provider_cached_tokens": usage.get("reported_cached_input_tokens") if usage.get("reported_cache_calls") else None,
            "usage_scope": scope, "usage_breakdown": usage,
            "compression_ratio": after / before if before else 1.0,
            "net_saved_tokens": max(0, before - after),
            "est_cost_saved_usd": _price(input_price_per_1m, max(0, before - after)),
            "requests_by_stage": rec["by_task"], "compression_failures": rec["failures"]}


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline QITO retention and token benchmark")
    parser.add_argument("--model", default="custom-model")
    parser.add_argument("--provider", default="")
    parser.add_argument("--input-price-per-1m", type=float)
    parser.add_argument("--baseline", type=Path, help="Prior report from the same benchmark cases and counter")
    args = parser.parse_args()
    report = benchmark_cases(reference_cases(), model=args.model, provider=args.provider,
                             input_price_per_1m=args.input_price_per_1m)
    if args.baseline:
        report["comparison"] = compare_benchmark_reports(json.loads(args.baseline.read_text()), report)
    print(json.dumps(report, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
