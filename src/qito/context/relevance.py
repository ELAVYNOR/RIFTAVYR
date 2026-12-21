"""Task/focus relevance (spec 2.4)."""
from __future__ import annotations

from ..compression.evidence import extract_protected

_ALWAYS = ("finding", "evidence", "scope", "auth", "target", "task", "instruction",
           "verification", "request", "response", "vulnerab", "session", "identity", "credential",
           "prompt", "content", "input", "tool")

_FOCUS_TERMS: dict[str, tuple[str, ...]] = {
    "xss": ("xss", "cross-site scripting", "<script", "onerror", "reflect", "payload", "dom",
            "innerhtml", "alert("),
    "sqli": ("sql", "sqli", "union select", "syntax error", "database", "sleep(", "' or", "mysql",
             "postgres", "sqlite", "order by"),
    "ssrf": ("ssrf", "169.254", "metadata", "internal", "localhost", "127.0.0.1", "callback",
             "url=", "redirect", "gopher"),
    "idor": ("idor", "bola", "object id", "user_id", "account_id", "/users/", "authorization",
             "role", "tenant", "owner", "forbidden", "403"),
    "auth": ("login", "session", "token", "jwt", "cookie", "oauth", "password", "mfa", "logout",
             "csrf", "bearer", "authenticate"),
}
_TASK_TERMS: dict[str, tuple[str, ...]] = {
    "recon": ("subdomain", "dns", "port", "http", "host", "endpoint", "api", "route", "service",
              "tech", "header", "url", "domain", "scan"),
    "triage": ("finding", "severity", "confidence", "evidence", "cwe", "endpoint", "parameter"),
    "verification": ("request", "response", "payload", "evidence", "verify", "exploit", "poc",
                     "status", "header", "parameter"),
    "business_logic": ("workflow", "state", "price", "role", "order", "checkout", "coupon",
                       "session", "transition", "limit", "permission"),
    "report": ("finding", "severity", "impact", "remediation", "summary", "evidence", "cwe", "cvss"),
    "general": (),
}


def is_always_kept(name: str) -> bool:
    low = name.lower()
    return any(k in low for k in _ALWAYS)


def detect_focus(*texts: str) -> str:
    """Infer the vulnerability focus (needs >= 2 distinct term hits), else ''."""
    blob = " ".join(t for t in texts if t)[:8000].lower()
    best, top = "", 1
    for focus, terms in _FOCUS_TERMS.items():
        hits = sum(1 for t in terms if t in blob)
        if hits > top:
            best, top = focus, hits
    return best


def relevance_score(name: str, text: str, task: str, focus: str = "") -> float:
    terms = (*_FOCUS_TERMS.get(focus, ()), *_TASK_TERMS.get(task, ()))
    if not terms:
        return 1.0
    blob = (name + "\n" + text[:20_000]).lower()
    return min(1.0, sum(1 for t in terms if t in blob) / 4)


def is_relevant(section: str, task: str, focus: str = "", *, name: str = "",
                threshold: float = 0.15) -> bool:
    if threshold <= 0 or is_always_kept(name):
        return True
    if extract_protected(section).ids:  # finding / evidence / CWE ids -> always relevant
        return True
    return relevance_score(name, section, task, focus) >= threshold
