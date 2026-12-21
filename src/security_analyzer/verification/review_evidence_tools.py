"""Read-only evidence tools for `ai_triage` (triage) and `ai_final_review` (final review)
(Step 3.1). Replaces the 600-character excerpt with the ability to fetch a
request/response pair by id, the control request, the replay log, and the
screenshot description, across several turns, within a turn/token cap.
Redaction, host allow-listing and sanitization stay in front of every call.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from security_analyzer.ai.triage import _sanitize_location, _sanitize_text, sanitize_for_llm

_MAX_TURNS = 6
_MAX_TOKENS_PER_CALL = 1_500
_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


@dataclass(frozen=True, slots=True)
class EvidenceToolCall:
    name: str
    args: dict


class ReviewEvidenceTools:
    """Bound to one finding for the duration of one AI review. Every method
    reads only from the scan workspace already produced for this finding —
    it never issues a live HTTP request."""

    def __init__(self, workspace, finding_id: str) -> None:
        self.workspace = workspace
        self.finding_id = finding_id
        self._turns_used = 0

    def _budgeted(self, payload: dict) -> dict:
        self._turns_used += 1
        if self._turns_used > _MAX_TURNS:
            return {"error": "evidence tool turn limit reached for this review"}
        text = json.dumps(sanitize_for_llm(payload))[:_MAX_TOKENS_PER_CALL * 4]
        return json.loads(text) if text.strip().startswith("{") else {"evidence": text}

    @staticmethod
    def _valid_id(value: str) -> bool:
        return isinstance(value, str) and bool(_SAFE_ID.fullmatch(value))

    def _read_evidence(self, evidence_id: str) -> dict | None:
        if not self._valid_id(evidence_id):
            return None
        try:
            record = self.workspace.read_json(f"verification/evidence/{evidence_id}.json")
        except (OSError, ValueError):
            return None
        return record if isinstance(record, dict) and record.get("finding_id") == self.finding_id else None

    def get_request_response_pair(self, evidence_id: str) -> dict:
        record = self._read_evidence(evidence_id)
        if record is None:
            return {"error": "evidence_id not found or does not belong to this finding"}
        return self._budgeted({
            "request": _sanitize_location(record.get("request_summary", "")),
            "response_status": record.get("response_status"),
            "response_excerpt": _sanitize_text(record.get("response_excerpt", ""), 1200),
            "sha256": record.get("payload_sha256"),
        })

    def get_control_request(self, evidence_id: str) -> dict:
        record = self._read_evidence(evidence_id)
        if record is None:
            return {"error": "evidence_id not found or does not belong to this finding"}
        control = record.get("telemetry", {}).get("control_used")
        return self._budgeted({"control_used": control, "control_evidence_id": record.get("telemetry", {}).get("control_evidence_id")})

    def get_replay_log(self, finding_id: str) -> dict:
        if finding_id != self.finding_id or not self._valid_id(finding_id):
            return {"error": "finding_id mismatch"}
        if not self._valid_id(finding_id):
            return {"error": "finding_id mismatch"}
        try:
            log = self.workspace.read_json(f"verification/replay_log/{finding_id}.json")
        except (OSError, ValueError):
            return {"error": "no replay log recorded"}
        return self._budgeted({"attempts": log.get("attempts", [])[:10]})

    def get_screenshot_description(self, evidence_id: str) -> dict:
        record = self._read_evidence(evidence_id)
        if record is None:
            return {"error": "evidence_id not found or does not belong to this finding"}
        return self._budgeted({"screenshot_description": _sanitize_text(record.get("screenshot_description", ""), 500)})

    def cite_required(self, verdict_payload: dict) -> tuple[bool, str | None]:
        """Step 3.1 'done when': reject a verdict with no valid citation."""
        cited = verdict_payload.get("evidence_ids")
        if not isinstance(cited, list) or not cited:
            return False, "verdict must cite at least one evidence_id it inspected"
        for eid in cited:
            if not self._valid_id(eid):
                return False, f"cited evidence_id {eid!r} is invalid"
            try:
                record = self.workspace.read_json(f"verification/evidence/{eid}.json")
            except (OSError, ValueError):
                return False, f"cited evidence_id {eid} does not exist"
            if record.get("finding_id") != self.finding_id:
                return False, f"cited evidence_id {eid} belongs to a different finding"
        return True, None
