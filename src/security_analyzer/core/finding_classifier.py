"""Conservative category/severity defaults for inventory-style stage findings."""
from __future__ import annotations

import re
from typing import Any

_SENSITIVE = re.compile(
    r"(\.git|\.env|\.svn|\.DS_Store|backup|\.bak|\.sql|\.zip|\.tar|phpinfo|actuator|swagger|openapi|graphql|server-status|admin|console|debug|wp-config|id_rsa|\.htpasswd)",
    re.I,
)
_PUBLIC_OK = re.compile(r"(\.well-known/|robots\.txt|favicon|manifest\.json|sitemap)", re.I)


def classify(item: dict[str, Any], stage: str) -> dict[str, Any]:
    """Fill absent or generic labels while preserving any stronger existing classification."""
    data = item.get("data", item)
    if not isinstance(data, dict):
        return item
    url = str(data.get("url") or data.get("name") or "")
    status = data.get("status_code", data.get("status"))
    category, severity = "inventory", "INFO"
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    if stage in {"http_probing", "directory_discovery"}:
        if status == 200 and _SENSITIVE.search(url) and not _PUBLIC_OK.search(url):
            category, severity = "sensitive_path_exposed", "MEDIUM"
        elif status in (401, 403) and _SENSITIVE.search(url):
            category, severity = "protected_sensitive_path", "INFO"
        elif status is not None and status >= 500:
            category, severity = "server_error", "LOW"
        server = str(data.get("webserver") or data.get("server") or "")
        if re.search(r"/\d", server):
            category, severity = "server_version_disclosure", "LOW"
    elif stage == "dns_intelligence_validation":
        record_type = str(data.get("record_type", "")).upper()
        value = str(data.get("value", "")).lower()
        if record_type == "TXT" and "dmarc1" in value and "p=none" in value:
            category, severity = "dmarc_policy_none", "MEDIUM"
        elif record_type == "TXT" and "spf1" in value and "+all" in value:
            category, severity = "spf_allows_all", "HIGH"
        elif record_type == "TXT" and "spf1" in value and "~all" in value:
            category, severity = "spf_softfail", "LOW"
        elif data.get("dnssec") == "unsigned":
            category, severity = "dnssec_not_enabled", "LOW"
    elif stage == "redirect_analysis":
        scheme = str(data.get("scheme_change") or data.get("downgrade") or "").lower()
        if data.get("https_downgrade") or scheme == "https->http":
            category, severity = "https_downgrade_redirect", "MEDIUM"
        elif data.get("out_of_scope") or data.get("external"):
            category, severity = "external_redirect", "INFO"
        elif data.get("loop"):
            category, severity = "redirect_loop", "LOW"
        else:
            category, severity = "redirect_chain", "INFO"
    if not item.get("category") or item.get("category") == "inventory":
        item["category"] = category
    if not item.get("severity") or item.get("severity") == "INFO":
        item["severity"] = severity
    return item


def classify_all(items: list[dict[str, Any]], stage: str) -> list[dict[str, Any]]:
    return [classify(item, stage) for item in items if isinstance(item, dict)]
