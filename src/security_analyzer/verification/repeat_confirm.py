"""Require a two-of-three majority for deterministic replay verdicts."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
from typing import Callable

from security_analyzer.models.finding import Verdict
from security_analyzer.verification.poc_replayer import ReplayOutcome

_DECIDING = {Verdict.CONFIRMED, Verdict.FALSE_POSITIVE, Verdict.NEEDS_HUMAN_REVIEW}


def repeat_replay(
    run_once: Callable[[], ReplayOutcome], *, runs: int = 3, needed: int = 2
) -> ReplayOutcome:
    if isinstance(runs, bool) or not isinstance(runs, int) or runs < 1:
        raise ValueError("runs must be a positive integer")
    if isinstance(needed, bool) or not isinstance(needed, int) or not 1 <= needed <= runs:
        raise ValueError("needed must be between one and runs")
    outcomes: list[ReplayOutcome] = []
    for _ in range(runs):
        outcomes.append(run_once())
        votes = Counter(item.verdict for item in outcomes if item.verdict in _DECIDING)
        if votes and votes.most_common(1)[0][1] >= needed:
            break
    votes = Counter(item.verdict for item in outcomes if item.verdict in _DECIDING)
    if votes:
        verdict, count = votes.most_common(1)[0]
        if count >= needed:
            chosen = next(item for item in reversed(outcomes) if item.verdict is verdict)
            evidence_ids = [
                item.evidence_record.evidence_id
                for item in outcomes
                if item.evidence_record is not None
            ]
            return replace(chosen, telemetry={
                **chosen.telemetry,
                "repeat_runs": len(outcomes),
                "repeat_agree": count,
                "repeat_evidence_ids": evidence_ids[:10],
            })
    last = outcomes[-1]
    return replace(last, verdict=Verdict.INCONCLUSIVE, reproducible=False,
                   reason=f"Replay did not agree on {needed} of {len(outcomes)} runs",
                   telemetry={**last.telemetry, "repeat_runs": len(outcomes), "repeat_agree": 0})
