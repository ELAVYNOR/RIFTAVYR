"""Rule-based root-cause inference for misses and false positives. Every decision lists its evidence."""

from __future__ import annotations

from typing import Any

from knowledge.knowledge_store import KnowledgeStore
from reasoning.failure_taxonomy import UNKNOWN

MIN_CONFIDENCE = 0.5
AUTH_HINTS = ("{id}", "/user", "/account", "/profile", "/basket", "/order", "/admin", "/me", "/login", "/auth", "/session", "/token", "/reset")
BLIND_CLASSES = {"ssrf", "xxe", "insecure_deserialization"}
SECOND_ORDER_CLASSES = {"xss_stored"}
ERROR_WORDS = ("error", "exception", "500", "stack", "not found", "generic")
REFLECT_WORDS = ("reflect", "echo", "escaped", "encoded", "marker")
TEMPLATE_WORDS = ("template", "banner", "footer", "header", "shared", "every page", "static")
WEAK_WORDS = ("slow", "timing", "length", "size", "jitter", "differ")


def _result(cause: str, confidence: float, evidence: list[str], rule: str) -> dict[str, Any]:
    confidence = round(max(0.0, min(1.0, confidence)), 4)
    if confidence < MIN_CONFIDENCE and cause != UNKNOWN:
        return {"cause": UNKNOWN, "confidence": confidence, "evidence": evidence + [f"best candidate {cause} below {MIN_CONFIDENCE}"], "rule": rule}
    return {"cause": cause, "confidence": confidence, "evidence": evidence, "rule": rule}


def _diagnose_miss(outcome: dict[str, Any], scan: dict[str, Any] | None, store: KnowledgeStore) -> dict[str, Any]:
    reason, cls, endpoint = outcome["reason"], outcome["vuln_class"], outcome["endpoint"]
    if reason == "stage_not_run":
        return _result("stage_skipped_or_crashed", 0.92, ["expected stage has no execution record"], "R1")
    if reason == "stage_timeout":
        return _result("timing_too_short", 0.88, [f"stage {outcome['stage_id']} ended with status timeout"], "R2")
    if reason in ("stage_error", "stage_skipped"):
        return _result("stage_skipped_or_crashed", 0.92, [f"stage {outcome['stage_id']} status {reason[6:]}"], "R3")
    if reason == "wrong_class_same_location":
        return _result("response_not_recognized", 0.72, ["a finding exists at the location with a different class"], "R4")
    if reason == "right_class_wrong_parameter":
        return _result("wrong_probe", 0.74, ["right class found at the endpoint but on another parameter"], "R5")
    shares = store.miss_cause_shares(cls)
    if not shares:
        return _result(UNKNOWN, 0.0, [f"no knowledge entries for class {cls}"], "R0")
    evidence: list[str] = []
    scores: dict[str, float] = {}
    for cause, share in shares.items():
        scores[cause] = 0.35 + 0.35 * share
    if reason == "right_class_wrong_endpoint":
        scores["no_probe_sent"] = scores.get("no_probe_sent", 0.35) + 0.2
        evidence.append("right class found on a different endpoint of the same target")
    if any(h in endpoint for h in AUTH_HINTS):
        scores["state_auth_missing"] = scores.get("state_auth_missing", 0.35) + 0.15
        evidence.append(f"endpoint {endpoint} suggests authenticated or object-scoped state")
    if cls in BLIND_CLASSES:
        scores["blind_no_visible_output"] = scores.get("blind_no_visible_output", 0.35) + 0.15
        evidence.append(f"class {cls} is commonly blind")
    if cls in SECOND_ORDER_CLASSES:
        scores["second_order_trigger_missing"] = scores.get("second_order_trigger_missing", 0.35) + 0.15
        evidence.append(f"class {cls} usually needs a later request to observe the effect")
    if scan is not None and scan.get("duplicates_removed", 0) > 0:
        scores["duplicate_suppression_too_aggressive"] = scores.get("duplicate_suppression_too_aggressive", 0.35) + 0.2
        evidence.append("duplicates were removed in this scan")
    ordered = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    best, best_score = ordered[0]
    if len(ordered) > 1 and best_score - ordered[1][1] < 0.02:
        best_score -= 0.1
        evidence.append(f"tie with {ordered[1][0]}")
    evidence.append(f"knowledge share for {best} in class {cls} is {shares.get(best, 0.0)}")
    return _result(best, best_score, evidence, "R6")


def _diagnose_fp(outcome: dict[str, Any], finding: dict[str, Any] | None, store: KnowledgeStore) -> dict[str, Any]:
    reason, cls = outcome["reason"], outcome["vuln_class"]
    conf = outcome.get("confidence")
    text = (finding or {}).get("evidence", "").lower()
    evidence: list[str] = []
    allowed = set(store.false_positive_causes(cls))
    scores: dict[str, float] = {}

    def add(cause: str, value: float, why: str) -> None:
        if allowed and cause not in allowed and cause != "confidence_too_high_for_evidence":
            value -= 0.1
        scores[cause] = max(scores.get(cause, 0.0), value)
        evidence.append(why)

    if any(w in text for w in REFLECT_WORDS):
        add("reflection_mistaken_for_execution", 0.8, "evidence text describes reflection or echo")
    if any(w in text for w in ERROR_WORDS):
        add("generic_error_page", 0.78, "evidence text describes a generic error")
    if any(w in text for w in TEMPLATE_WORDS):
        add("shared_template_noise", 0.78, "evidence text describes shared template content")
    if any(w in text for w in WEAK_WORDS):
        add("weak_signal_trusted", 0.7, "evidence text describes a weak timing or size signal")
    text_hit = bool(scores)
    if reason == "clean_location_flagged":
        add("shared_template_noise", 0.6, "location was declared clean and still flagged")
    if reason == "trap_triggered":
        add("weak_signal_trusted", 0.62, "a declared false-positive trap was triggered")
    if reason == "spurious":
        add("weak_signal_trusted", 0.55, "finding matches no ground-truth entry")
    if conf is not None and conf >= 0.9 and not text_hit:
        add("confidence_too_high_for_evidence", 0.66, f"confidence {conf} is very high for an incorrect finding with no textual cue")
    if not scores:
        return _result(UNKNOWN, 0.0, ["no rule matched"], "R0")
    ordered = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    return _result(ordered[0][0], ordered[0][1], evidence, "R7")


def diagnose(outcome: dict[str, Any], store: KnowledgeStore, scan: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Diagnose one matcher outcome. Returns None for outcomes that are not errors."""
    kind = outcome["kind"]
    if kind not in ("fn", "fp"):
        return None
    if kind == "fn":
        diag = _diagnose_miss(outcome, scan, store)
    else:
        finding = None
        if scan is not None and outcome.get("finding_id"):
            finding = next((f for f in scan["findings"] if f["finding_id"] == outcome["finding_id"]), None)
        diag = _diagnose_fp(outcome, finding, store)
    return {**diag, "kind": kind, "vuln_class": outcome["vuln_class"], "stage_id": outcome["stage_id"],
            "endpoint": outcome["endpoint"], "parameter": outcome["parameter"], "ref_id": outcome.get("ref_id"),
            "finding_id": outcome.get("finding_id")}


def diagnose_all(outcomes: list[dict[str, Any]], store: KnowledgeStore, scan: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    return [d for o in outcomes if (d := diagnose(o, store, scan)) is not None]


def coverage(diagnoses: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(diagnoses)
    known = sum(1 for d in diagnoses if d["cause"] != UNKNOWN)
    return {"total": total, "known": known, "unknown": total - known, "known_fraction": None if total == 0 else round(known / total, 6)}
