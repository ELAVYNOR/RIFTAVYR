import hashlib
import json
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime

from browser.contracts.errors import DuplicateRequest, StorageError
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from browser.recovery.checkpoint_store import record, verify

# The provider definitely did not produce output, so the same request may be sent again.
RETRY_SAFE = frozenset(
    {
        ExecutionStatus.INVALID_REQUEST,
        ExecutionStatus.PROVIDER_UNAVAILABLE,
        ExecutionStatus.AUTHENTICATION_REQUIRED,
        ExecutionStatus.AUTHORIZATION_DENIED,
        ExecutionStatus.POLICY_BLOCKED,
        ExecutionStatus.RATE_LIMITED,
        ExecutionStatus.RESEND_AUTHORIZED,
    }
)


def fingerprint(request: BrowserRequest) -> str:
    fields = {
        "correlation_id",
        "provider",
        "model",
        "conversation_id",
        "account_id",
        "messages",
        "output_requirements",
        "timeout_seconds",
    }
    data = request.model_dump(mode="json", include=fields)
    if request.attachments:
        data["attachments"] = list(request.attachments)
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def claim(
    db: sqlite3.Connection,
    request: BrowserRequest,
    owner: str = "",
    reveal: Callable[[str], str] = lambda value: value,
    seal: Callable[[str], str | None] = lambda _value: None,
) -> BrowserResponse | None:
    """Claims a request and retains its encrypted payload for reconciliation."""
    digest = fingerprint(request)
    row = db.execute(
        "SELECT fingerprint, status, response FROM requests WHERE request_id = ?",
        (request.request_id,),
    ).fetchone()
    now = datetime.now(UTC).isoformat()
    if row is not None:
        if row[0] != digest:
            raise DuplicateRequest("request_id was already used for a different request")
        status = ExecutionStatus(row[1])
        if status is ExecutionStatus.COMPLETED:
            if row[2] is None:
                raise DuplicateRequest("Completed response has been deleted")
            return BrowserResponse.model_validate_json(reveal(row[2]))
        if status not in RETRY_SAFE:
            raise DuplicateRequest(f"Request cannot be resent (status={status.value})")
        if not verify(db, request.request_id, status):
            raise DuplicateRequest("Checkpoint does not match; reconcile before resending")
        db.execute("DELETE FROM requests WHERE request_id = ?", (request.request_id,))
    payload = seal(request.model_dump_json())
    if payload is None:
        raise StorageError("Cannot retain request payload for execution recovery")
    db.execute(
        "INSERT INTO requests (request_id, correlation_id, provider, conversation_id, "
        "fingerprint, status, created_at, updated_at, owner, request_payload) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            request.request_id,
            request.correlation_id,
            request.provider,
            request.conversation_id,
            digest,
            ExecutionStatus.CREATED.value,
            now,
            now,
            owner,
            payload,
        ),
    )
    record(db, request.request_id, ExecutionStatus.CREATED)
    return None
