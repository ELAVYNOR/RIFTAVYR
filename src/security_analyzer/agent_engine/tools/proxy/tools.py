# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Governed agent tools for Burp proxy history, sitemap, and replay."""
from __future__ import annotations

import asyncio
import base64
import json
import logging
from typing import Any, Literal
from urllib.parse import urlsplit

from agents import RunContextWrapper, function_tool

from ai_agent.engine.agent_engine.core.action_approvals import check_action
from security_analyzer.agent_engine.core.limits_guard import acquire, release
from security_analyzer.agent_engine.core.scope_guard import current_scope_engine, require_in_scope
from security_analyzer.agent_engine.runtime.proxy_handle import ProxyBootstrapHandle
from security_analyzer.agent_engine.tools.proxy import burp_api
from security_analyzer.integrations.proxy.http_models import HTTPRequest, HTTPResponse
from security_analyzer.integrations.proxy.request_engine import RequestEngine
from security_analyzer.integrations.proxy.response_analyzer import ResponseAnalyzer

logger = logging.getLogger(__name__)

async def _backend(ctx: RunContextWrapper):
    context = ctx.context if isinstance(ctx.context, dict) else {}
    backend = context.get("proxy_backend")
    if isinstance(backend, ProxyBootstrapHandle):
        return await backend.get()
    if backend is None:
        raise RuntimeError("Burp proxy backend is unavailable")
    return backend


async def _proxy_call(ctx: RunContextWrapper, method: str, *args: Any, **kwargs: Any):
    context = ctx.context if isinstance(ctx.context, dict) else {}
    backend = context.get("proxy_backend")
    if isinstance(backend, ProxyBootstrapHandle):
        return await backend.call(method, *args, **kwargs)
    if backend is None:
        raise RuntimeError("Burp proxy backend is unavailable")
    operation = getattr(backend, method, None)
    if not callable(operation):
        raise AttributeError(f"Burp backend does not implement {method}")
    return await operation(*args, **kwargs)

async def existing_request_ids(ctx: RunContextWrapper, request_ids: list[str]) -> set[str]:
    wanted = {str(item) for item in request_ids if isinstance(item, str) and item}
    if not wanted:
        return set()
    existing: set[str] = set()
    for request_id in wanted:
        try:
            await _proxy_call(ctx, "get_request", request_id)
        except Exception:
            continue
        existing.add(request_id)
    return existing

@function_tool(strict_mode=False)
async def list_requests(ctx: RunContextWrapper, filter_query: str | None = None, limit: int = 50) -> str:
    """List recent scoped HTTP requests captured by Burp or RIFTAVYR's local history."""
    try:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        rows = await _proxy_call(ctx, "list_requests", limit=limit, filter_query=filter_query)
        engine = current_scope_engine()
        safe = []
        for row in rows:
            if not isinstance(row, dict) or not row.get("url"):
                continue
            try:
                engine.enforce_url(str(row["url"]), check_dns=True)
            except Exception:
                continue
            safe.append(row)
        return json.dumps({"requests": safe, "count": len(safe)}, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})

@function_tool(strict_mode=False)
async def view_request(ctx: RunContextWrapper, request_id: str) -> str:
    """View bounded metadata for a captured request after validating its URL against scope."""
    governor = None
    try:
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise ValueError("Invalid request id")
        item = await _proxy_call(ctx, "get_request", request_id)
        url = str(item.get("url") or "")
        require_in_scope(url)
        governor = await acquire(url)
        request_raw = base64.b64decode(item["request_raw_b64"], validate=True)
        request = burp_api.parse_raw_request(request_raw.decode("iso-8859-1"))
        response_raw = item.get("response_raw_b64")
        response = burp_api.parse_raw_response(base64.b64decode(response_raw, validate=True)) if response_raw else None
        return json.dumps({"id": request_id, "url": url, "request": request, "response": response}, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    finally:
        release(governor)

@function_tool(strict_mode=False, timeout=120)
async def repeat_request(
    ctx: RunContextWrapper,
    request_id: str,
    modifications: dict[str, Any] | None = None,
    identity_id: str | None = None,
) -> str:
    """Replay a captured request after approval; optionally refresh and apply one configured identity."""
    args = {"request_id": request_id, "modifications": modifications or {},
            "identity_id": identity_id}
    governor = None
    try:
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise ValueError("Invalid request id")
        mods = modifications or {}
        if not isinstance(mods, dict) or set(mods) - {"method", "url", "headers", "body", "params"}:
            raise ValueError("Unsupported replay modifications")
        backend = await _backend(ctx)
        item = await _proxy_call(ctx, "get_request", request_id)
        captured_url = str(item.get("url") or "")
        require_in_scope(captured_url)
        raw = base64.b64decode(item["request_raw_b64"], validate=True)
        components = burp_api.parse_raw_request(raw.decode("iso-8859-1"))
        final = burp_api.apply_modifications(components, mods, str(mods.get("url", captured_url)))
        final_url = require_in_scope(str(final["url"]))
        parsed = urlsplit(final_url)
        if parsed.username or parsed.password or parsed.fragment:
            raise ValueError("Replay URL cannot contain credentials or a fragment")
        method = str(mods.get("method", components["method"])).upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("Unsupported replay method")
        blocked = await check_action(
            ctx, "repeat_request",
            {**args, "effective_method": method, "url": final_url},
        )
        if blocked:
            return str(blocked)
        headers = dict(final.get("headers") or {})
        if len(headers) > 64:
            raise ValueError("Replay headers exceed 64 entries")
        for name, value in headers.items():
            if any(ch in str(name) + str(value) for ch in "\r\n"):
                raise ValueError("Invalid replay header")
        context = ctx.context if isinstance(ctx.context, dict) else {}
        selected_identity = str(identity_id or context.get("identity_id") or "").strip()
        # Optional authenticated replay uses a configured AuthManager identity.
        # Credentials are never accepted from model arguments and are injected only
        # when the destination origin is explicitly bound to that identity.
        if selected_identity:
            auth_manager = context.get("auth_manager")
            if auth_manager is None:
                raise PermissionError("Authenticated replay requires the configured AuthManager")
            profile = auth_manager.profiles.get(selected_identity)
            if profile is None:
                raise ValueError("Unknown configured identity_id")
            target_parts = urlsplit(final_url)
            target_origin = (target_parts.scheme.lower(), (target_parts.hostname or "").lower(),
                             target_parts.port or (443 if target_parts.scheme.lower() == "https" else 80))
            allowed_origins = list(getattr(profile, "browser_auth_origins", []) or [])
            if not allowed_origins:
                allowed_origins = [getattr(auth_manager, "default_target_url", "")]
            normalized_origins = set()
            for allowed_origin in allowed_origins:
                allowed = urlsplit(str(allowed_origin))
                if allowed.scheme and allowed.hostname:
                    normalized_origins.add((
                        allowed.scheme.lower(), allowed.hostname.lower(),
                        allowed.port or (443 if allowed.scheme.lower() == "https" else 80),
                    ))
            if target_origin not in normalized_origins:
                raise PermissionError("Identity credentials are not authorized for this request origin")
            identity_context = auth_manager.get_context(selected_identity)
            validation = auth_manager.session_manager.validate_session(
                profile, identity_context, stage_id="ai_agent_investigation", auto_refresh=True,
            )
            if not identity_context.session_valid:
                raise PermissionError(
                    f"Identity session is not valid after refresh check ({validation.get('state', 'unknown')})"
                )
            headers = {
                key: value for key, value in headers.items()
                if str(key).lower() not in {
                    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
                }
            }
            for name, value in identity_context.headers.items():
                if str(name).lower() in {
                    "cookie", "set-cookie", "proxy-authorization", "host",
                    "content-length", "transfer-encoding", "connection",
                }:
                    continue
                if any(ch in str(name) + str(value) for ch in "\r\n"):
                    raise ValueError("Configured identity contains an invalid HTTP header")
                headers[str(name)] = str(value)
            host = (target_parts.hostname or "").lower()
            cookie_items = []
            for cookie in identity_context.cookies:
                domain = str(cookie.get("domain") or auth_manager.default_target_url)
                domain_host = (urlsplit(domain).hostname or domain.lstrip(".")).lower()
                if domain_host and (host == domain_host or host.endswith("." + domain_host)):
                    cookie_path = str(cookie.get("path") or "/")
                    target_path = target_parts.path or "/"
                    if not (target_path == cookie_path or target_path.startswith(cookie_path.rstrip("/") + "/")):
                        continue
                    if cookie.get("secure") and target_parts.scheme.lower() != "https":
                        continue
                    cookie_name = str(cookie.get("name") or "")
                    cookie_value = str(cookie.get("value") or "")
                    if cookie_name and not any(ch in cookie_name + cookie_value for ch in ";\r\n"):
                        cookie_items.append(f"{cookie_name}={cookie_value}")
            if cookie_items:
                headers["Cookie"] = "; ".join(cookie_items)

        changed_headers = mods.get("headers", {})
        if not isinstance(changed_headers, dict):
            raise ValueError("headers must be an object")
        if any(str(name).lower() in {"authorization", "cookie", "set-cookie", "proxy-authorization"}
               for name in changed_headers):
            raise ValueError("Credential headers cannot be modified by this interface")
        if any(str(name).lower() in {"host", "content-length", "transfer-encoding", "connection"}
               for name in changed_headers):
            raise ValueError("Replay cannot override host or framing headers")
        if any(str(k).lower() in {"host", "content-length", "transfer-encoding", "connection"} for k in headers):
            headers = {k: v for k, v in headers.items() if str(k).lower() not in {"host", "content-length", "transfer-encoding", "connection"}}
        body = final.get("body", "")
        if not isinstance(body, str) or len(body.encode("utf-8")) > 65536:
            raise ValueError("Replay body exceeds 64 KiB")
        # Shared per-run duplicate suppression and host throttling. The request
        # fingerprint contains hashes of query/body values, never their plaintext.
        context = ctx.context if isinstance(ctx.context, dict) else {}
        request_engine = context.get("_riftavyr_proxy_request_engine")
        if not isinstance(request_engine, RequestEngine):
            request_engine = RequestEngine()
            if isinstance(ctx.context, dict):
                context["_riftavyr_proxy_request_engine"] = request_engine
        request_model = HTTPRequest(
            method=method, url=final_url, headers=headers, body=body.encode("utf-8"),
            source="agent_burp_replay", request_id=request_id,
            identity_id=selected_identity or None,
        )
        scope_engine = current_scope_engine()
        scope_fingerprint = scope_engine.policy.fingerprint()
        request_engine.validate_scope(request_model, scope_engine, scope_fingerprint)
        reservation = request_engine.reserve(request_model)
        if reservation["duplicate"]:
            return json.dumps({
                "status": "suppressed_duplicate",
                "reason": "An identical request was recently replayed in this scan context",
                "reservation": reservation,
                "network_request_sent": False,
            }, ensure_ascii=False)
        if reservation.get("throttle_wait_sec", 0):
            await asyncio.sleep(min(float(reservation["throttle_wait_sec"]), 10.0))

        # Replay must never use the bridge's direct-send endpoint. The bridge
        # is a traffic-history provider, not a scope authority or egress path.
        # Send through RIFTAVYR's trusted scope-enforcing proxy only.
        from security_analyzer.integrations.proxy.replay import ScopeProxyReplayTransport
        request_engine.validate_scope(request_model, scope_engine, scope_fingerprint)
        require_in_scope(final_url)
        try:
            governor = await acquire(final_url)
        except Exception:
            request_engine.forget(request_model)
            raise
        transport = ScopeProxyReplayTransport()
        try:
            response = await __import__("asyncio").to_thread(
                transport.send,
                method=method,
                url=final_url,
                headers=headers,
                body=body.encode("utf-8"),
            )
        except Exception:
            request_engine.forget(request_model)
            raise
        finally:
            release(governor)
            governor = None
        response_body = response.get("body", b"")
        response_analysis = ResponseAnalyzer().analyze(
            request_model,
            HTTPResponse(
                status_code=int(response.get("status_code", 0)),
                headers={str(k): str(v) for k, v in (response.get("headers") or {}).items()},
                body=response_body[:1024 * 1024],
                truncated=bool(response.get("body_truncated")),
            ),
            scope_check=lambda target: scope_engine.enforce_url(target, check_dns=True),
        ).to_dict()
        pacing = request_engine.observe_response(
            request_model.host,
            status_code=int(response.get("status_code", 0)),
            retry_after_seconds=response_analysis["rate_limit"].get("retry_after_seconds"),
        )
        replay_evidence = None
        replay_evidence_error = None
        context = ctx.context if isinstance(ctx.context, dict) else {}
        workspace = context.get("workspace")
        if workspace is not None:
            from security_analyzer.verification.evidence_adapters import record_burp_replay
            from security_analyzer.verification.unified_evidence import UnifiedEvidenceStore

            evidence_store = None
            try:
                evidence_store = UnifiedEvidenceStore(workspace)
                replay_evidence = await record_burp_replay(
                    evidence_store,
                    backend,
                    current_scope_engine(),
                    request_id=request_id,
                    replay_response={
                        **response,
                        "method": method,
                    },
                    replay_request={
                        "method": method,
                        "url": final_url,
                        "headers": headers,
                        "body": body.encode("utf-8"),
                    },
                    stage_id="ai_agent_investigation",
                    agent_id=str(context.get("agent_id") or "") or None,
                    task_id=str(context.get("task_id") or "") or None,
                )
            except Exception as exc:
                # A successful replay remains successful; evidence persistence
                # failure is returned explicitly and must not be hidden.
                replay_evidence_error = type(exc).__name__
            finally:
                if evidence_store is not None:
                    evidence_store.close()
        else:
            replay_evidence_error = "WORKSPACE_UNAVAILABLE"
        return json.dumps({
            "status": response.get("status_code"),
            "evidence": replay_evidence,
            "evidence_error": replay_evidence_error,
            "reservation": reservation,
            "host_pacing": pacing,
            "analysis": response_analysis,
            "response": {
                "status_code": response.get("status_code"),
                "headers": {
                    str(key): ("[REDACTED]" if str(key).lower() in {
                        "authorization", "cookie", "set-cookie", "proxy-authorization"
                    } else str(value)[:2048])
                    for key, value in (response.get("headers") or {}).items()
                },
                "body_bytes": len(response_body),
                "body_sha256": __import__("hashlib").sha256(response_body).hexdigest(),
                "body_truncated": bool(response.get("body_truncated")),
            },
        }, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    finally:
        release(governor)

@function_tool(strict_mode=False)
async def list_sitemap(ctx: RunContextWrapper, prefix: str | None = None) -> str:
    """List Burp sitemap entries restricted to the active scan scope."""
    try:
        rows = await _proxy_call(ctx, "list_sitemap", prefix=prefix)
        engine = current_scope_engine()
        safe = []
        for row in rows:
            url = str(row.get("url") or row.get("path") or "") if isinstance(row, dict) else ""
            if url.startswith(("http://", "https://")):
                try: engine.enforce_url(url, check_dns=True)  # noqa: E701
                except Exception: continue  # noqa: E701
            safe.append(row)
        return json.dumps({"entries": safe}, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})

@function_tool(strict_mode=False)
async def view_sitemap_entry(ctx: RunContextWrapper, entry_id: str) -> str:
    """View one sitemap entry after validating any target URL against scope."""
    governor = None
    try:
        item = await _proxy_call(ctx, "view_sitemap_entry", entry_id)
        url = item.get("url") if isinstance(item, dict) else None
        if url:
            checked_url = require_in_scope(str(url))
            governor = await acquire(checked_url)
        return json.dumps(item, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    finally:
        release(governor)

@function_tool(strict_mode=False)
async def scope_rules(ctx: RunContextWrapper, action: Literal["list"] = "list") -> str:
    """Read the authoritative RIFTAVYR scope policy. Burp scope cannot override it."""
    if action != "list":
        return json.dumps({"error": "Only read-only listing is supported"})
    try:
        return json.dumps(current_scope_engine().policy.to_dict(), ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
