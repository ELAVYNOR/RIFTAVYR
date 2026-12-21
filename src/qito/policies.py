"""QITO configuration (RIFTAVYR_QITO_* env) and per-mode policies."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping

from .contracts import QitoMode

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}
NO_GROUPING = 10**9


def _int(env: Mapping[str, str], key: str, default: int) -> int:
    try:
        return max(0, int(str(env.get(key, default)).strip()))
    except ValueError:
        return default


def _flag(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ValueError(f"{key} must be a boolean, got {raw!r}")


@dataclass(frozen=True, slots=True)
class QitoConfig:
    mode: QitoMode = QitoMode.BALANCED
    semantic_compression: bool = True
    deduplication: bool = True
    evidence_preservation: bool = True
    relevance_filtering: bool = True
    telemetry: bool = True
    quality_checks: bool = True
    evidence_dir: str = ""
    # Start escalated compression above this input-token count; zero disables it.
    cost_target_tokens: int = 16000

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "QitoConfig":
        env = os.environ if env is None else env
        raw_mode = (env.get("RIFTAVYR_QITO_MODE") or "balanced").strip().lower()
        try:
            mode = QitoMode(raw_mode)
        except ValueError as exc:
            raise ValueError(f"RIFTAVYR_QITO_MODE invalid: {raw_mode!r}") from exc
        d = cls()
        return cls(
            mode=mode,
            semantic_compression=_flag(env, "RIFTAVYR_QITO_SEMANTIC_COMPRESSION", d.semantic_compression),
            deduplication=_flag(env, "RIFTAVYR_QITO_DEDUPLICATION", d.deduplication),
            evidence_preservation=_flag(env, "RIFTAVYR_QITO_EVIDENCE_PRESERVATION", d.evidence_preservation),
            relevance_filtering=_flag(env, "RIFTAVYR_QITO_RELEVANCE_FILTERING", d.relevance_filtering),
            telemetry=_flag(env, "RIFTAVYR_QITO_TELEMETRY", d.telemetry),
            quality_checks=_flag(env, "RIFTAVYR_QITO_QUALITY_CHECKS", d.quality_checks),
            evidence_dir=(env.get("RIFTAVYR_QITO_EVIDENCE_DIR") or "").strip(),
            cost_target_tokens=_int(env, "RIFTAVYR_QITO_COST_TARGET_TOKENS", d.cost_target_tokens),
        )


@dataclass(frozen=True, slots=True)
class ModePolicy:
    trigger_ratio: float  # fraction of input limit at which compaction is requested
    keep_ratio: float  # fraction of input limit kept verbatim (existing compaction)
    target_ratio: float = 0.80  # adaptive compression kicks in above this utilisation
    min_compress_chars: int = 1_500  # shorter sections are left untouched
    list_run_min: int = 15  # min consecutive list-like lines before grouping
    group_examples: int = 3  # exact examples kept per endpoint pattern
    global_dedup: bool = True  # collapse repeated non-security lines across blocks
    section_cap_chars: int = 24_000  # oversized non-security runs are vaulted
    relevance_threshold: float = 0.15  # 0 disables relevance filtering
    history_keep_messages: int = 8  # newest messages never compressed
    history_min_chars: int = 1_500
    evidence_inline_chars: int = 2_000  # larger evidence becomes digest + immutable ref


MODE_POLICIES: dict[QitoMode, ModePolicy] = {
    QitoMode.BALANCED: ModePolicy(0.85, 0.30),
    QitoMode.AGGRESSIVE: ModePolicy(
        0.60, 0.15, target_ratio=0.55, min_compress_chars=600, list_run_min=8,
        group_examples=2, section_cap_chars=8_000, relevance_threshold=0.30,
        history_keep_messages=4, history_min_chars=600, evidence_inline_chars=800),
    QitoMode.PRECISION: ModePolicy(
        0.95, 0.50, target_ratio=0.92, min_compress_chars=6_000, list_run_min=NO_GROUPING,
        global_dedup=False, section_cap_chars=120_000, relevance_threshold=0.0,
        history_keep_messages=16, history_min_chars=6_000, evidence_inline_chars=8_000),
}

_ESCALATION: dict[QitoMode, tuple[QitoMode, ...]] = {
    QitoMode.PRECISION: (QitoMode.BALANCED, QitoMode.AGGRESSIVE),
    QitoMode.BALANCED: (QitoMode.AGGRESSIVE,),
    QitoMode.AGGRESSIVE: (),
}


def policy_for(mode: QitoMode) -> ModePolicy:
    return MODE_POLICIES[mode]


def escalation(mode: QitoMode) -> tuple[QitoMode, ...]:
    """Stronger modes tried (in order) only when a request cannot fit its budget."""
    return _ESCALATION[mode]
