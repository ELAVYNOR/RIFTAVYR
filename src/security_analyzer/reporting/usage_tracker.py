"""Aggregate bounded, privacy-minimized LLM usage events for one assessment."""
from __future__ import annotations

import json
import math
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class UsageTracker:
    MAX_FILE_BYTES = 32 * 1024 * 1024
    MAX_LINES = 100_000
    MAX_GROUPS = 500
    MAX_TOKEN_COUNT = 10**12

    @staticmethod
    def _count(value: Any) -> int | None:
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            number = value
        elif isinstance(value, str) and value.isdecimal() and len(value) <= 13:
            number = int(value)
        else:
            return None
        return number if 0 <= number <= UsageTracker.MAX_TOKEN_COUNT else None

    @staticmethod
    def _cost(value: Any) -> float | None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        try:
            number = float(value)
        except (OverflowError, ValueError):
            return None
        return number if math.isfinite(number) and 0 <= number <= 1_000_000 else None

    @staticmethod
    def _label(value: Any) -> str:
        text = str(value or "unknown")
        return text[:128] if text.strip() else "unknown"

    SAVINGS_PATH = "agent_runtime/token_savings.jsonl"
    SAVING_KINDS = ("cache_hit", "batching")

    @staticmethod
    def record_saving(workspace, kind: str, *, tokens_saved: int, calls_avoided: int = 0,
                      agent_id: str = "system", price_per_million: float | None = None) -> None:
        """Append an estimated saving separately from billed usage."""
        if kind not in UsageTracker.SAVING_KINDS:
            raise ValueError("unknown saving kind")
        workspace.append_jsonl(UsageTracker.SAVINGS_PATH, {
            "scan_id": workspace.scan_id, "kind": kind, "agent_id": str(agent_id)[:128],
            "tokens_saved": max(0, int(tokens_saved)),
            "calls_avoided": max(0, int(calls_avoided)),
            "price_per_million": UsageTracker._cost(price_per_million),
        })

    def summarize_savings(self, workspace, *, fallback_price: float | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "estimated": True, "cache_hits": 0, "batched_calls_avoided": 0,
            "tokens_saved_cache": 0, "tokens_saved_batching": 0, "tokens_saved_total": 0,
            "cost_saved_usd": 0.0, "unpriced_tokens": 0,
        }
        path = workspace.resolve_path(self.SAVINGS_PATH)
        if path.is_symlink() or not path.is_file() or path.stat().st_size > self.MAX_FILE_BYTES:
            return out
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:self.MAX_LINES]:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict) or row.get("scan_id") != workspace.scan_id:
                continue
            tokens = self._count(row.get("tokens_saved")) or 0
            if row.get("kind") == "cache_hit":
                out["cache_hits"] += 1
                out["tokens_saved_cache"] += tokens
            elif row.get("kind") == "batching":
                out["batched_calls_avoided"] += self._count(row.get("calls_avoided")) or 0
                out["tokens_saved_batching"] += tokens
            else:
                continue
            price = self._cost(row.get("price_per_million"))
            price = fallback_price if price is None else price
            if price is None:
                out["unpriced_tokens"] += tokens
            else:
                out["cost_saved_usd"] += tokens * price / 1_000_000
        out["tokens_saved_total"] = out["tokens_saved_cache"] + out["tokens_saved_batching"]
        out["cost_saved_usd"] = round(out["cost_saved_usd"], 8)
        return out

    def append_release_ledger(self, workspace, output_root: Path, *, release: str) -> Path:
        """Maintain one row per scan in <output>/cost_ledger.json."""
        path = Path(output_root) / "cost_ledger.json"
        try:
            rows = json.loads(path.read_text(encoding="utf-8"))["scans"]
            if not isinstance(rows, list):
                rows = []
        except (OSError, ValueError, KeyError, TypeError):
            rows = []
        usage = self.summarize(workspace)
        rows = [row for row in rows if isinstance(row, dict) and row.get("scan_id") != workspace.scan_id]
        rows.append({
            "scan_id": workspace.scan_id, "release": release,
            "recorded_at": datetime.now(UTC).isoformat(),
            "calls": usage["calls"], "total_tokens": usage["total_tokens"],
            "known_cost_usd": usage["known_cost_usd"],
            "tokens_saved_total": usage["savings"]["tokens_saved_total"],
            "cost_saved_usd": usage["savings"]["cost_saved_usd"],
        })
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps({"schema_version": "1.0", "scans": rows[-1000:]}, indent=2),
                        encoding="utf-8")
        temp.replace(path)
        return path

    def summarize(self, workspace) -> dict[str, Any]:
        totals = self._summarize_calls(workspace)
        tokens = totals["total_tokens"]
        priced = totals["calls"] - totals["unknown_cost_calls"]
        blended = (totals["known_cost_usd"] / tokens * 1_000_000
                   if tokens and priced and not totals["unknown_cost_calls"] else None)
        totals["savings"] = self.summarize_savings(workspace, fallback_price=blended)
        return totals

    def _summarize_calls(self, workspace) -> dict[str, Any]:
        totals: dict[str, Any] = {
            "calls": 0, "successes": 0, "errors": 0,
            "input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
            "known_cost_usd": 0.0, "unknown_cost_calls": 0,
            "malformed_rows": 0, "truncated": False,
            "by_agent": {}, "by_model": {},
        }
        path = workspace.resolve_path("agent_runtime/llm_requests.jsonl")
        if path.is_symlink() or not path.is_file():
            return totals
        try:
            if path.stat().st_size > self.MAX_FILE_BYTES:
                totals["truncated"] = True
            agents: dict[str, dict[str, Any]] = defaultdict(
                lambda: {"calls": 0, "tokens": 0, "known_cost_usd": 0.0}
            )
            models: dict[str, dict[str, Any]] = defaultdict(
                lambda: {"calls": 0, "tokens": 0, "known_cost_usd": 0.0}
            )
            with path.open("rb") as stream:
                for _line_no in range(1, self.MAX_LINES + 1):
                    remaining = self.MAX_FILE_BYTES - stream.tell()
                    if remaining <= 0:
                        totals["truncated"] = True
                        break
                    line_limit = 256 * 1024
                    raw_line = stream.readline(min(line_limit + 1, remaining + 1))
                    if not raw_line:
                        break
                    if len(raw_line) > min(line_limit, remaining):
                        totals["truncated"] = True
                        # Discard the remainder of this oversized JSONL record
                        # in bounded chunks; never parse its suffix as a new row.
                        while raw_line and not raw_line.endswith(b"\n"):
                            raw_line = stream.readline(64 * 1024)
                        continue
                    try:
                        row = json.loads(raw_line.decode("utf-8"))
                    except (UnicodeError, ValueError):
                        totals["malformed_rows"] += 1
                        continue
                    if not isinstance(row, dict) or row.get("scan_id") != workspace.scan_id:
                        continue
                    parsed = {
                        key: self._count(row.get(key))
                        for key in ("input_tokens", "output_tokens", "total_tokens")
                    }
                    if any(value is None for value in parsed.values()):
                        totals["malformed_rows"] += 1
                        continue
                    totals["calls"] += 1
                    outcome = row.get("outcome")
                    totals["successes" if outcome == "success" else "errors"] += 1
                    for key, value in parsed.items():
                        totals[key] += value
                    cost = self._cost(row.get("cost_usd"))
                    if cost is None:
                        totals["unknown_cost_calls"] += 1
                    else:
                        totals["known_cost_usd"] += cost
                    for bucket, raw_label in (
                        (agents, self._label(row.get("agent_id"))),
                        (models, self._label(row.get("model"))),
                    ):
                        label = raw_label
                        if label not in bucket and len(bucket) >= self.MAX_GROUPS:
                            label = "[other]"
                        bucket[label]["calls"] += 1
                        bucket[label]["tokens"] += parsed["total_tokens"]
                        if cost is not None:
                            bucket[label]["known_cost_usd"] += cost
                else:
                    totals["truncated"] = True
            totals["known_cost_usd"] = round(totals["known_cost_usd"], 8)
            totals["by_agent"] = {
                key: {**value, "known_cost_usd": round(value["known_cost_usd"], 8)}
                for key, value in sorted(agents.items())
            }
            totals["by_model"] = {
                key: {**value, "known_cost_usd": round(value["known_cost_usd"], 8)}
                for key, value in sorted(models.items())
            }
            return totals
        except OSError:
            totals["truncated"] = True
            return totals
