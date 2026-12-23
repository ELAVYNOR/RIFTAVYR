# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Scope-locked browser automation tool for RIFTAVYR root and specialist agents."""
from __future__ import annotations

import asyncio
import json
import re

from agents import RunContextWrapper, function_tool

from security_analyzer.agent_engine.core.scope_guard import current_scope_engine
from security_analyzer.agent_engine.tools.scanner_gateway import _context, _role_and_agent
from security_analyzer.browser.agent_controller import AgentBrowserController
from security_analyzer.browser.browser_manager import is_playwright_installed
from security_analyzer.browser.network_capture import redact_url_all_query_values
from security_analyzer.utils.redaction import scrub_text

_ALLOWED = {"start", "navigate", "inspect", "interact", "dom_canary", "storage", "network", "screenshot", "console", "close"}

def _controller(ctx: RunContextWrapper) -> AgentBrowserController:
    context = _context(ctx)
    engine = context.get("scope_engine") or current_scope_engine()
    controller = context.get("_riftavyr_agent_browser_controller")
    if controller is None:
        controller = AgentBrowserController(context, engine)
        context["_riftavyr_agent_browser_controller"] = controller
    return controller

@function_tool(timeout=90)
async def browser_control(
    ctx: RunContextWrapper,
    operation: str,
    target: str = "",
    action: str = "",
    selector: str = "",
    value: str = "",
    identity_id: str = "anonymous",
    marker: str = "",
) -> str:
    """Control an isolated Playwright browser in locked scope.

    Operations: start/navigate/inspect/interact/dom_canary/storage/network/screenshot/console/close.
    In assessment.mode=active, form submission and potentially state-changing clicks are
    blocked. In assessment.mode=inactive, constrained form submission and interactive
    controls are available; arbitrary JavaScript and non-web navigation remain unavailable.
    Every network request remains subject to the locked scope and egress policy. Storage
    values and cookie values are never returned.
    """
    operation = str(operation or "").lower()
    if len(str(identity_id or "")) > 100 or any(ch in str(identity_id or "") for ch in "\r\n\x00"):
        return json.dumps({"status": "error", "error": "invalid identity_id"})
    if operation not in _ALLOWED:
        return json.dumps({"status": "error", "error": "unsupported browser operation"})
    if not is_playwright_installed():
        return json.dumps({"status": "unavailable", "error": "Playwright is not installed"})
    context = _context(ctx)
    _role, agent_id = _role_and_agent(ctx)
    try:
        controller = _controller(ctx)
        if operation == "close":
            result = await asyncio.to_thread(controller.close_agent, agent_id, identity_id if identity_id != "anonymous" else None)
            return json.dumps(result, sort_keys=True)
        if operation == "start":
            if not target or len(target) > 4096:
                raise ValueError("start requires the exact in-scope target URL")
            session = await asyncio.to_thread(controller.get_or_start, agent_id, target, identity_id)
            navigation = await asyncio.to_thread(session.navigate, target)
            return json.dumps({"status": "started", "target": redact_url_all_query_values(target),
                               "agent_id": agent_id, "identity_id": identity_id, "navigation": navigation})
        if operation == "navigate":
            if not target or len(target) > 4096:
                raise ValueError("navigate requires a valid target URL")
            session = await asyncio.to_thread(controller.get_or_start, agent_id, target, identity_id)
            result = await asyncio.to_thread(session.navigate, target)
            return json.dumps(result, ensure_ascii=False, sort_keys=True)
        sessions = context.get("_riftavyr_browser_sessions", {})
        session = sessions.get(controller._key(agent_id, identity_id))
        if session is None or session.closed:
            raise RuntimeError("No browser session; call browser_control(operation='start') first")
        if operation == "inspect": result = await asyncio.to_thread(session.inspect)  # noqa: E701
        elif operation == "dom_canary":
            if not marker:
                raise ValueError("dom_canary requires a unique 8-40 character alphanumeric marker")
            result = await asyncio.to_thread(session.dom_canary, marker)
        elif operation == "storage": result = await asyncio.to_thread(session.storage)  # noqa: E701
        elif operation == "network": result = await asyncio.to_thread(session.network)  # noqa: E701
        elif operation == "screenshot": result = await asyncio.to_thread(session.screenshot)  # noqa: E701
        elif operation == "console": result = await asyncio.to_thread(session.console_events)  # noqa: E701
        elif operation == "interact":
            result = await asyncio.to_thread(session.interact, action, selector, value)
        else: raise ValueError("unsupported operation")  # noqa: E701
        return json.dumps(result, ensure_ascii=False, sort_keys=True, default=str)
    except Exception as exc:
        message = scrub_text(str(exc))
        message = re.sub(r"https?://[^\s\"'<>]+", lambda match: redact_url_all_query_values(match.group(0).rstrip(".,);]")), message)
        return json.dumps({"status": "denied" if isinstance(exc, PermissionError) else "error",
                           "operation": operation, "error": f"{type(exc).__name__}: {message[:400]}"}, sort_keys=True)

__all__ = ["browser_control"]
