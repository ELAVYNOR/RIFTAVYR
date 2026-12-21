"""Read-only approval queue projection with authenticated decision methods."""
from __future__ import annotations

from typing import Any, Callable


class ApprovalQueueView:
    def __init__(self, approval_manager, *, authenticate_actor: Callable[[str], bool] | None = None):
        self.approval_manager = approval_manager
        self.authenticate_actor = authenticate_actor

    def pending(self) -> tuple[dict[str, Any], ...]:
        rows = []
        for item in self.approval_manager.list_pending():
            review = item.get("review") if isinstance(item.get("review"), dict) else {}
            rows.append({
                "request_id": item.get("request_id"),
                "scan_id": item.get("scan_id"),
                "status": item.get("status"),
                "created_at": item.get("created_at"),
                "expires_at": item.get("expires_at"),
                "tool_name": review.get("tool_name"),
                "risk": review.get("risk"),
                "assessment_mode": review.get("assessment_mode", (item.get("binding") or {}).get("assessment_mode", "active")),
                "target": review.get("target"),
                "argument_names": review.get("argument_names", []),
                "argument_preview": review.get("argument_preview", {}),
            })
        return tuple(rows)

    def _require_authenticated(self, actor_id: str) -> None:
        if self.authenticate_actor is None:
            raise PermissionError("Approval actions require a host-authenticated actor")
        if not self.authenticate_actor(actor_id):
            raise PermissionError("Actor authentication failed")

    def approve(self, request_id: str, *, actor_id: str, reason: str) -> dict[str, Any]:
        self._require_authenticated(actor_id)
        return self.approval_manager.approve(request_id, actor_id=actor_id, reason=reason)

    def reject(self, request_id: str, *, actor_id: str, reason: str) -> dict[str, Any]:
        self._require_authenticated(actor_id)
        return self.approval_manager.reject(request_id, actor_id=actor_id, reason=reason)
