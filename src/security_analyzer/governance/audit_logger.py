"""Append-only, privacy-minimized governance audit events."""
from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit


class GovernanceAuditLogger:
    RELATIVE_PATH = "agent_runtime/governance_audit.jsonl"

    def __init__(self, workspace) -> None:
        if workspace is None or not getattr(workspace, "scan_id", None):
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace

    @staticmethod
    def _origin(target: str | None) -> str | None:
        if not target:
            return None
        try:
            parsed = urlsplit(target)
            if parsed.scheme and parsed.hostname:
                port = parsed.port
                default = (parsed.scheme == "https" and port in (None, 443)) or (parsed.scheme == "http" and port in (None, 80))
                return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}" + ("" if default else f":{port}")
        except ValueError:
            pass
        return "[invalid-target]"

    def record(self, *, event: str, actor_id: str, actor_type: str,
               request_id: str | None = None, scan_id: str | None = None,
               agent_id: str | None = None, tool_name: str | None = None,
               risk: str | None = None, status: str | None = None,
               target: str | None = None, reason: str | None = None,
               finding_id: str | None = None, policy_verdict: str | None = None,
               rerun_diff: dict[str, Any] | None = None) -> None:
        if scan_id not in (None, self.workspace.scan_id):
            raise ValueError("governance event belongs to another scan")
        row: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "scan_id": self.workspace.scan_id, "event": event,
            "actor_id": actor_id[:128], "actor_type": actor_type,
            "request_id": request_id, "agent_id": agent_id,
            "tool_name": tool_name, "risk": risk, "status": status,
            "target_origin": self._origin(target),
            "reason": reason[:500] if reason else None,
            "finding_id": finding_id[:128] if finding_id else None,
            "policy_verdict": policy_verdict[:500] if policy_verdict else None,
        }
        if isinstance(rerun_diff, dict):
            path = rerun_diff.get("artifact_path")
            has_prior = rerun_diff.get("has_prior_result")
            row["rerun_diff"] = {
                "artifact_path": path[:512] if isinstance(path, str) else None,
                "has_prior_result": has_prior if type(has_prior) is bool else None,
                **{
                    key: value if type(value) is int else None
                    for key, value in (
                        (name, rerun_diff.get(name))
                        for name in (
                            "record_count_before", "record_count_after",
                            "record_count_delta", "new_records_count",
                            "resolved_records_count",
                        )
                    )
                },
            }
        self.workspace.append_jsonl(self.RELATIVE_PATH, row)
        # Governance records can contain operator identifiers and decision notes.
        resolver = getattr(self.workspace, "resolve_path", None)
        if callable(resolver):
            os.chmod(resolver(self.RELATIVE_PATH), 0o600)
