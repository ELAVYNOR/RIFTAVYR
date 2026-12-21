"""Optional offset/cursor pagination adapter for the RIFTAVYR Burp Extension.

Integration: make BurpBackend inherit BurpHistoryPaginationMixin:
    class BurpBackend(BurpHistoryPaginationMixin):
The bridge must implement GET /history?limit=N&offset=N&cursor=TOKEN and
return {"requests": [...], "next_cursor": "...", "has_more": true|false}.
The legacy bridge contract does not currently implement this endpoint contract.
"""
from __future__ import annotations

from typing import Any


class BurpHistoryPaginationMixin:
    async def list_requests_page(
        self, *, limit: int = 50, offset: int = 0, cursor: str | None = None,
    ) -> dict[str, Any]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if type(offset) is not int or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        if cursor is not None and (
            not isinstance(cursor, str) or not cursor or len(cursor) > 512
            or any(ord(ch) < 32 for ch in cursor)
        ):
            raise ValueError("Invalid history cursor")
        params: dict[str, Any] = {"limit": limit}
        if cursor:
            params["cursor"] = cursor
        else:
            params["offset"] = offset
        payload = await __import__("asyncio").to_thread(
            self._call, "GET", "/history", params=params,
        )
        if not isinstance(payload, dict):
            raise ValueError("Paginated Burp bridge response must be an object")
        rows = payload.get("requests")
        if not isinstance(rows, list) or len(rows) > limit:
            raise ValueError("Burp bridge returned an invalid history page")
        next_cursor = payload.get("next_cursor")
        has_more = payload.get("has_more")
        if next_cursor is not None and (
            not isinstance(next_cursor, str) or not next_cursor or len(next_cursor) > 512
        ):
            raise ValueError("Burp bridge returned an invalid next_cursor")
        if type(has_more) is not bool:
            raise ValueError("Burp bridge must return boolean has_more")
        validated = [self._validate_summary(row) for row in rows]
        ids = [row["id"] for row in validated]
        if len(ids) != len(set(ids)):
            raise ValueError("Burp bridge returned duplicate IDs within a page")
        return {"requests": validated, "next_cursor": next_cursor, "has_more": has_more}
