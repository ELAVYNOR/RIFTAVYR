"""Passive OAuth 2.0 / OpenID Connect surface analysis.

This module inspects already-collected API operation metadata only. It does not
initiate authorization flows, follow redirects, exchange tokens, or test account
takeover. Findings are review leads until the authorization server behavior is
independently observed.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

_OAUTH_ROUTE_RE = re.compile(
    r"(?i)(?:^|/)(?:oauth2?|oidc|authorize|authorization|connect/authorize)(?:/|$)"
)
_OAUTH_TAGS = {"oauth", "oauth2", "oidc", "openid", "openid-connect"}
_SENSITIVE_VALUES = {
    "client_secret", "code", "access_token", "refresh_token", "id_token",
    "state", "nonce", "code_verifier", "assertion",
}


def _parameter_names(operation: dict[str, Any], parsed_url) -> set[str]:
    names: set[str] = set()
    try:
        query_pairs = parse_qsl(
            parsed_url.query, keep_blank_values=True, max_num_fields=256
        )
    except ValueError:
        query_pairs = []
    for key, _ in query_pairs:
        if key:
            names.add(key.lower())
    for field in ("query_params", "path_params", "parameters"):
        values = operation.get(field) or []
        if isinstance(values, list):
            for value in values[:256]:
                name = value.get("name", "") if isinstance(value, dict) else value
                if isinstance(name, str) and name.strip():
                    names.add(name.strip().lower())
    return names


def audit_oauth_operations(operations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return bounded OAuth/OIDC review observations without retaining token values."""
    observations: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for operation in operations[:5000] if isinstance(operations, list) else []:
        if not isinstance(operation, dict):
            continue
        raw_url = str(operation.get("url") or "")[:4096]
        try:
            parsed = urlsplit(raw_url)
        except ValueError:
            continue
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            continue
        try:
            port = parsed.port
        except ValueError:
            continue
        host = parsed.hostname.lower().rstrip(".")
        netloc = host if port is None else f"{host}:{port}"

        raw_tags = operation.get("tags") or []
        tags = {
            str(tag).strip().lower()
            for tag in raw_tags[:64]
            if isinstance(tag, str)
        } if isinstance(raw_tags, list) else set()
        names = _parameter_names(operation, parsed)
        path = (parsed.path or "/").lower()
        oauth_like = (
            bool(_OAUTH_ROUTE_RE.search(path))
            or bool(tags & _OAUTH_TAGS)
            or bool(names & {
                "response_type", "redirect_uri", "code_challenge",
                "code_challenge_method", "openid", "client_id",
            })
        )
        if not oauth_like:
            continue

        method = str(operation.get("method") or "GET").upper()[:12]
        operation_id = str(operation.get("operation_id") or "")[:128]
        dedupe_key = (method, f"{host}{path}")
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        # Only low-risk protocol selectors are read. Secret-bearing values are
        # deliberately excluded from both output and logs.
        try:
            safe_query_pairs = parse_qsl(
                parsed.query, keep_blank_values=True, max_num_fields=256
            )
        except ValueError:
            safe_query_pairs = []
        query_values = {
            key.lower(): value[:64]
            for key, value in safe_query_pairs
            if key.lower() not in _SENSITIVE_VALUES
        }
        response_type = query_values.get("response_type", "").lower()
        code_challenge_method = query_values.get("code_challenge_method", "").lower()
        issues: list[dict[str, str]] = []

        if "state" not in names:
            issues.append({
                "category": "oauth_state_not_observed",
                "severity": "MEDIUM",
                "reason": "The observed authorization surface does not expose a state parameter; runtime request capture is required to determine whether CSRF binding is enforced.",
            })
        if response_type == "token":
            issues.append({
                "category": "oauth_implicit_flow_observed",
                "severity": "MEDIUM",
                "reason": "The observed response_type requests the implicit token flow; verify whether a modern authorization-code flow with PKCE is supported.",
            })
        if response_type == "code" and "code_challenge" not in names:
            issues.append({
                "category": "oauth_pkce_not_observed",
                "severity": "MEDIUM",
                "reason": "The observed authorization-code surface does not expose code_challenge; PKCE may be supplied dynamically and requires browser/proxy confirmation.",
            })
        if code_challenge_method == "plain":
            issues.append({
                "category": "oauth_pkce_plain_method_observed",
                "severity": "LOW",
                "reason": "The observed code_challenge_method is plain; verify server policy and client behavior.",
            })
        if "id_token" in response_type and "nonce" not in names:
            issues.append({
                "category": "oidc_nonce_not_observed",
                "severity": "MEDIUM",
                "reason": "The observed OpenID Connect authorization surface does not expose nonce; runtime flow validation is required.",
            })
        if "redirect_uri" in names:
            issues.append({
                "category": "oauth_redirect_uri_validation_review",
                "severity": "INFO",
                "reason": "A redirect_uri parameter is present; its allow-list and exact-match validation cannot be established from endpoint metadata alone.",
            })

        observations.append({
            "operation_id": operation_id,
            "method": method,
            "url": f"{parsed.scheme}://{netloc}{parsed.path or '/'}",
            "protocol": "openid_connect" if ("openid" in tags or "oidc" in tags or "nonce" in names) else "oauth2",
            "parameter_names": sorted(names - _SENSITIVE_VALUES)[:64],
            "issues": issues,
            "evidence_level": "passive_surface_only",
            "request_performed": False,
            "verified": False,
            "requires_human_review": True,
        })
    return observations


__all__ = ["audit_oauth_operations"]
