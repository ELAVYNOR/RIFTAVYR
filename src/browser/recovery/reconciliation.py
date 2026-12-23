import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime

from browser.contracts.errors import ResponseInvalid
from browser.contracts.providers import ProviderAdapter
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from browser.conversation_manager.context_state import build_context
from browser.conversation_manager.conversation_store import ConversationStore
from browser.recovery.checkpoint_store import record
from browser.response_handler.normalizer import normalize
from browser.response_handler.validation import validate_response
from browser.storage.database import Database

UNRESOLVED = (
    ExecutionStatus.TIMEOUT,
    ExecutionStatus.RESPONSE_INCOMPLETE,
    ExecutionStatus.RESPONSE_INVALID,
    ExecutionStatus.EXECUTION_UNKNOWN,
    ExecutionStatus.CANCELLED,
    ExecutionStatus.INTERNAL_ERROR,
)
_SELECT = (
    "SELECT request_id, correlation_id, provider, status FROM requests "  # noqa: S608
    f"WHERE status IN ({','.join('?' * len(UNRESOLVED))})"
)


@dataclass(frozen=True, slots=True)
class UnresolvedRequest:
    request_id: str
    correlation_id: str
    provider: str
    status: ExecutionStatus


class Reconciler:
    def __init__(self, database: Database, conversations: ConversationStore) -> None:
        self._database = database
        self._conversations = conversations

    async def list_unresolved(self) -> tuple[UnresolvedRequest, ...]:
        def work(db: sqlite3.Connection) -> tuple[UnresolvedRequest, ...]:
            rows = db.execute(_SELECT, tuple(s.value for s in UNRESOLVED))
            return tuple(UnresolvedRequest(a, b, c, ExecutionStatus(d)) for a, b, c, d in rows)

        return await self._database.run(work)

    async def find(self, request_id: str) -> UnresolvedRequest | None:
        entries = await self.list_unresolved()
        return next((e for e in entries if e.request_id == request_id), None)

    async def _load_request(self, entry: UnresolvedRequest) -> BrowserRequest | None:
        payload = await self._database.run(
            lambda db: (
                row[0]
                if (
                    row := db.execute(
                        "SELECT request_payload FROM requests WHERE request_id = ?",
                        (entry.request_id,),
                    ).fetchone()
                )
                is not None
                else None
            )
        )
        if payload is None:
            return None

        request = BrowserRequest.model_validate_json(self._conversations.reveal(payload))
        if (
            request.request_id != entry.request_id
            or request.correlation_id != entry.correlation_id
            or request.provider != entry.provider
        ):
            raise ResponseInvalid("Stored request payload does not match its recovery record")

        return request

    async def _with_history(self, request: BrowserRequest) -> BrowserRequest:
        if request.conversation_id is None:
            return request
        conversation = await self._conversations.get(
            request.conversation_id, request.provider, request.account_id
        )
        if conversation is None:
            return request
        history = tuple(item.message for item in conversation.messages)
        metadata = dict(request.metadata)
        remote_id = conversation.provider_conversation_ids.get(request.provider)
        if remote_id:
            metadata["provider_conversation_id"] = remote_id
        return request.model_copy(
            update={
                "messages": build_context(history, request.messages),
                "metadata": metadata,
            }
        )

    async def reconcile(
        self, entry: UnresolvedRequest, adapter: ProviderAdapter, *, allow_resend: bool
    ) -> str:
        stored_request = await self._load_request(entry)
        lookup = getattr(adapter, "lookup_response", None)
        if lookup is not None and stored_request is not None:
            request = await self._with_history(stored_request)
            found: BrowserResponse | None = await lookup(request)
            if found is not None:
                if (
                    found.request_id,
                    found.correlation_id,
                    found.provider,
                ) != (
                    entry.request_id,
                    entry.correlation_id,
                    entry.provider,
                ):
                    raise ResponseInvalid("Looked-up response does not match the request")
                await self._store(found, stored_request)
                return "completed"
        if not allow_resend:
            return "unresolved"

        def release(db: sqlite3.Connection) -> None:
            db.execute(
                "UPDATE requests SET status = ?, response = NULL, updated_at = ? "
                "WHERE request_id = ?",
                (
                    ExecutionStatus.RESEND_AUTHORIZED.value,
                    datetime.now(UTC).isoformat(),
                    entry.request_id,
                ),
            )
            record(db, entry.request_id, ExecutionStatus.RESEND_AUTHORIZED)

        await self._database.run(release)
        return "resend_allowed"

    async def _store(self, response: BrowserResponse, request: BrowserRequest) -> None:
        response = validate_response(request, normalize(response))
        if (
            response.request_id,
            response.correlation_id,
            response.provider,
        ) != (
            request.request_id,
            request.correlation_id,
            request.provider,
        ):
            raise ResponseInvalid("Reconciled response does not match its stored request")

        def work(db: sqlite3.Connection) -> None:
            sealed_response = self._conversations.seal(response.model_dump_json())
            if sealed_response is None:
                raise ResponseInvalid(
                    "Cannot store reconciled response: no encryption key available"
                )
            db.execute(
                "UPDATE requests SET status = ?, response = ?, updated_at = ? WHERE request_id = ?",
                (
                    ExecutionStatus.COMPLETED.value,
                    sealed_response,
                    datetime.now(UTC).isoformat(),
                    response.request_id,
                ),
            )
            record(db, response.request_id, ExecutionStatus.COMPLETED)
            self._conversations.append(db, request, response)

        await self._database.run(work)
