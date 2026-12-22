# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
from __future__ import annotations

import json

from agents import RunContextWrapper, function_tool

from security_analyzer.agent_engine.core.scope_guard import current_scope_engine
from security_analyzer.agent_engine.tools.proxy.tools import _backend
from security_analyzer.integrations.proxy.intelligence import (
    HistoryFilters,
    inspect_exchange,
    search_history,
)


@function_tool(strict_mode=False)
async def search_burp_history(
    ctx: RunContextWrapper,
    host: str | None = None,
    url_contains: str | None = None,
    path_contains: str | None = None,
    method: str | None = None,
    status_code: int | None = None,
    content_type: str | None = None,
    request_contains: str | None = None,
    parameter_contains: str | None = None,
    response_contains: str | None = None,
    header_contains: str | None = None,
    since: str | None = None,
    until: str | None = None,
    page_size: int = 50,
    max_results: int = 200,
) -> str:
    """Search scoped Burp history using structured HTTP filters.

    Pagination is reported explicitly. Existing bridge deployments without
    list_requests_page support return one bounded page, not a false full scan.
    """
    try:
        filters = HistoryFilters(
            host=host, url_contains=url_contains, path_contains=path_contains,
            method=method, status_code=status_code, content_type=content_type,
            request_contains=request_contains, parameter_contains=parameter_contains,
            response_contains=response_contains,
            header_contains=header_contains, since=since, until=until,
        )
        backend = await _backend(ctx)
        result = await search_history(
            backend, current_scope_engine(), filters,
            page_size=page_size, max_results=max_results,
        )
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@function_tool(strict_mode=False)
async def inspect_burp_exchange(
    ctx: RunContextWrapper,
    request_id: str,
    max_body_chars: int = 12000,
) -> str:
    """Inspect a scoped Burp request/response with credential and body redaction."""
    try:
        if type(max_body_chars) is not int or not 256 <= max_body_chars <= 50000:
            raise ValueError("max_body_chars must be between 256 and 50000")
        backend = await _backend(ctx)
        result = await inspect_exchange(
            backend, request_id, current_scope_engine(),
            max_body_chars=max_body_chars,
        )
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
