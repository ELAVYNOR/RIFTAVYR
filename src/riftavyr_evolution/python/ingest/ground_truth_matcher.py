"""Compare normalized findings with normalized ground truth and label every outcome."""

from __future__ import annotations

from typing import Any

OUTCOME_KINDS = ("tp", "fn", "fp", "tn", "tp_optional", "fn_optional")
UNATTRIBUTED = "unattributed"


def _same_location(finding: dict[str, Any], endpoint: str, parameter: str) -> bool:
    if finding["endpoint"] != endpoint:
        return False
    return parameter == "" or finding["parameter"] == parameter


def _outcome(kind: str, **fields: Any) -> dict[str, Any]:
    return {"kind": kind, **fields}


def _miss_reason(entry: dict[str, Any], scan: dict[str, Any], unused: list[dict[str, Any]]) -> str:
    stage = scan["stages"].get(entry["expected_stage"])
    if stage is None:
        return "stage_not_run"
    if stage["status"] != "ok":
        return f"stage_{stage['status']}"
    for f in unused:
        if f["endpoint"] == entry["endpoint"] and f["vuln_class"] != entry["vuln_class"]:
            return "wrong_class_same_location"
    for f in unused:
        if f["vuln_class"] == entry["vuln_class"] and f["endpoint"] == entry["endpoint"]:
            return "right_class_wrong_parameter"
    for f in unused:
        if f["vuln_class"] == entry["vuln_class"]:
            return "right_class_wrong_endpoint"
    return "not_detected"


def match_case(scan: dict[str, Any], truth: dict[str, Any]) -> dict[str, Any]:
    """Return outcomes for one case. Each finding is consumed at most once."""
    findings = scan["findings"]
    used: set[str] = set()
    outcomes: list[dict[str, Any]] = []

    def unused_findings() -> list[dict[str, Any]]:
        return [f for f in findings if f["finding_id"] not in used]

    for entry in truth["entries"]:
        hit = next(
            (f for f in unused_findings()
             if f["vuln_class"] == entry["vuln_class"] and _same_location(f, entry["endpoint"], entry["parameter"])),
            None,
        )
        base = {
            "vuln_class": entry["vuln_class"], "severity": entry["severity"],
            "endpoint": entry["endpoint"], "parameter": entry["parameter"],
            "ref_id": entry["entry_id"],
        }
        if hit is not None:
            used.add(hit["finding_id"])
            kind = "tp" if entry["must_find"] else "tp_optional"
            outcomes.append(_outcome(
                kind, stage_id=hit["stage_id"], reason="matched", confidence=hit["confidence"],
                duration_ms=hit["duration_ms"], finding_id=hit["finding_id"], **base))
        else:
            kind = "fn" if entry["must_find"] else "fn_optional"
            outcomes.append(_outcome(
                kind, stage_id=entry["expected_stage"],
                reason=_miss_reason(entry, scan, unused_findings()),
                confidence=None, duration_ms=None, finding_id=None, **base))

    for trap in truth["traps"]:
        hit = next(
            (f for f in unused_findings()
             if f["vuln_class"] == trap["vuln_class"] and _same_location(f, trap["endpoint"], trap["parameter"])),
            None,
        )
        base = {
            "vuln_class": trap["vuln_class"], "endpoint": trap["endpoint"],
            "parameter": trap["parameter"], "ref_id": trap["trap_id"],
        }
        if hit is not None:
            used.add(hit["finding_id"])
            outcomes.append(_outcome(
                "fp", severity=hit["severity"], stage_id=hit["stage_id"], reason="trap_triggered",
                confidence=hit["confidence"], duration_ms=hit["duration_ms"], finding_id=hit["finding_id"], **base))
        else:
            outcomes.append(_outcome(
                "tn", severity="info", stage_id=trap["expected_stage"] or UNATTRIBUTED, reason="trap_avoided",
                confidence=None, duration_ms=None, finding_id=None, **base))

    for clean in truth["clean_locations"]:
        hit = next((f for f in unused_findings() if f["endpoint"] == clean["endpoint"]), None)
        base = {
            "vuln_class": clean["vuln_class"], "endpoint": clean["endpoint"],
            "parameter": "", "ref_id": clean["check_id"],
        }
        if hit is not None:
            used.add(hit["finding_id"])
            outcomes.append(_outcome(
                "fp", severity=hit["severity"], stage_id=hit["stage_id"], reason="clean_location_flagged",
                confidence=hit["confidence"], duration_ms=hit["duration_ms"], finding_id=hit["finding_id"], **base))
        else:
            outcomes.append(_outcome(
                "tn", severity="info", stage_id=clean["expected_stage"] or UNATTRIBUTED, reason="clean_location_ok",
                confidence=None, duration_ms=None, finding_id=None, **base))

    for f in unused_findings():
        outcomes.append(_outcome(
            "fp", vuln_class=f["vuln_class"], severity=f["severity"], endpoint=f["endpoint"],
            parameter=f["parameter"], ref_id=None, stage_id=f["stage_id"], reason="spurious",
            confidence=f["confidence"], duration_ms=f["duration_ms"], finding_id=f["finding_id"]))

    failed = sorted(s for s, rec in scan["stages"].items() if rec["status"] != "ok")
    counts = {kind: sum(1 for o in outcomes if o["kind"] == kind) for kind in OUTCOME_KINDS}
    return {
        "target_id": truth["target_id"],
        "outcomes": outcomes,
        "counts": counts,
        "failed_stages": failed,
        "duplicates_removed": scan["duplicates_removed"],
    }
