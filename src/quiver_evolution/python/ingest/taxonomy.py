"""Canonical vulnerability taxonomy, alias normalization and location normalization."""

from __future__ import annotations

import re

# canonical class -> (CWE, OWASP category, critical flag)
CLASSES: dict[str, dict[str, object]] = {
    "sqli": {"cwe": "CWE-89", "owasp": "A03:2021", "critical": True},
    "xss_reflected": {"cwe": "CWE-79", "owasp": "A03:2021", "critical": False},
    "xss_stored": {"cwe": "CWE-79", "owasp": "A03:2021", "critical": False},
    "xss_dom": {"cwe": "CWE-79", "owasp": "A03:2021", "critical": False},
    "broken_auth": {"cwe": "CWE-287", "owasp": "A07:2021", "critical": True},
    "broken_access_control": {"cwe": "CWE-284", "owasp": "A01:2021", "critical": True},
    "ssrf": {"cwe": "CWE-918", "owasp": "A10:2021", "critical": True},
    "command_injection": {"cwe": "CWE-78", "owasp": "A03:2021", "critical": True},
    "path_traversal": {"cwe": "CWE-22", "owasp": "A01:2021", "critical": False},
    "xxe": {"cwe": "CWE-611", "owasp": "A05:2021", "critical": True},
    "insecure_deserialization": {"cwe": "CWE-502", "owasp": "A08:2021", "critical": True},
    "csrf": {"cwe": "CWE-352", "owasp": "A01:2021", "critical": False},
    "open_redirect": {"cwe": "CWE-601", "owasp": "A01:2021", "critical": False},
    "security_misconfiguration": {"cwe": "CWE-16", "owasp": "A05:2021", "critical": False},
    "sensitive_data_exposure": {"cwe": "CWE-200", "owasp": "A02:2021", "critical": False},
    "jwt_flaws": {"cwe": "CWE-347", "owasp": "A07:2021", "critical": True},
    "business_logic": {"cwe": "CWE-840", "owasp": "A04:2021", "critical": False},
    "api_bola": {"cwe": "CWE-639", "owasp": "API1:2023", "critical": True},
    "mass_assignment": {"cwe": "CWE-915", "owasp": "API3:2023", "critical": False},
    "excessive_data_exposure": {"cwe": "CWE-213", "owasp": "API3:2023", "critical": False},
}

CRITICAL_CLASSES = sorted(name for name, meta in CLASSES.items() if meta["critical"])

_ALIAS_SOURCE: dict[str, list[str]] = {
    "sqli": ["sql_injection", "sql_injection_blind", "blind_sql_injection", "sqli_blind"],
    "xss_reflected": ["xss", "reflected_xss", "cross_site_scripting", "cross_site_scripting_reflected"],
    "xss_stored": ["stored_xss", "persistent_xss", "cross_site_scripting_stored"],
    "xss_dom": ["dom_xss", "dom_based_xss", "cross_site_scripting_dom"],
    "broken_auth": ["broken_authentication", "authentication_bypass", "auth_bypass", "weak_authentication"],
    "broken_access_control": ["idor", "insecure_direct_object_reference", "bac", "access_control", "privilege_escalation"],
    "ssrf": ["server_side_request_forgery"],
    "command_injection": ["os_command_injection", "cmd_injection", "cmdi", "shell_injection"],
    "path_traversal": ["directory_traversal", "lfi", "local_file_inclusion", "file_traversal"],
    "xxe": ["xml_external_entity", "xml_external_entities"],
    "insecure_deserialization": ["deserialization", "unsafe_deserialization", "object_deserialization"],
    "csrf": ["cross_site_request_forgery", "xsrf"],
    "open_redirect": ["unvalidated_redirect", "url_redirection", "unvalidated_redirects_and_forwards"],
    "security_misconfiguration": ["misconfiguration", "security_misconfig", "misconfig", "default_configuration"],
    "sensitive_data_exposure": ["information_disclosure", "data_exposure", "info_leak", "sensitive_information_exposure"],
    "jwt_flaws": ["jwt", "jwt_weakness", "weak_jwt", "jwt_misuse", "jwt_none_algorithm"],
    "business_logic": ["logic_flaw", "business_logic_flaw", "rate_limit_bypass", "workflow_bypass"],
    "api_bola": ["bola", "broken_object_level_authorization"],
    "mass_assignment": ["auto_binding", "object_property_injection"],
    "excessive_data_exposure": ["api_excessive_data_exposure", "over_exposure", "excessive_data"],
}

HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}


def slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")


ALIASES: dict[str, str] = {}
for _canonical, _names in _ALIAS_SOURCE.items():
    ALIASES[_canonical] = _canonical
    for _name in _names:
        ALIASES[slug(_name)] = _canonical


def canonical_class(raw: str) -> str:
    """Map any alias to its canonical class; unknown names become 'other'."""
    return ALIASES.get(slug(raw), "other")


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def normalize_endpoint(raw: str) -> str:
    """'GET /Rest/Products/42?q=1' -> 'GET /rest/products/{id}'. Missing method becomes ANY."""
    text = " ".join(raw.strip().split())
    parts = text.split(" ", 1)
    if len(parts) == 2 and parts[0].upper() in HTTP_METHODS:
        method, target = parts[0].upper(), parts[1]
    else:
        method, target = "ANY", text
    target = target.split("#", 1)[0].split("?", 1)[0].lower()
    target = re.sub(r"/{2,}", "/", target)
    segments = []
    for seg in target.split("/"):
        if seg.isdigit() or _UUID.match(seg):
            seg = "{id}"
        elif re.fullmatch(r"\{[a-z0-9_]+\}", seg):
            seg = "{id}"
        segments.append(seg)
    target = "/".join(segments)
    if len(target) > 1 and target.endswith("/"):
        target = target[:-1]
    return f"{method} {target}"


def normalize_parameter(raw: str | None) -> str:
    return (raw or "").strip().lower()