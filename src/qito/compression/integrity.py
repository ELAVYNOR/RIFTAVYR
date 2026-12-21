"""Compression integrity validation and secret redaction (spec 2.7)."""
from __future__ import annotations

import hashlib
import re
from typing import Iterable

from .evidence import extract_protected
from .structured import expand_tables

_COOKIE_ATTRS = {"path", "domain", "expires", "max-age", "samesite", "httponly", "secure"}
_COOKIE = re.compile(r"(?i)(\b(?:set-)?cookie\s*:\s*)([^\r\n]+)")
_GENERIC = (
    re.compile(r"(?i)(\bauthorization\s*:\s*(?:bearer|basic|token)\s+)([^\s\"']{6,})"),
    re.compile(r"(?i)(\b[\w-]*(?:api[_-]?key|token|secret|passwd|password)[\"']?\s*[:=]\s*[\"']?)"
               r"([^\s\"'&,;]{6,})"),
    re.compile(r"()(\bsk-[A-Za-z0-9_-]{16,}\b)"),
    re.compile(r"()(\bAKIA[0-9A-Z]{16}\b)"),
    re.compile(r"()(\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b)"),
    re.compile(r"()(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)"),
)


def _mark(value: str) -> str:
    # Fingerprint keeps different secrets distinguishable (auth-context differences).
    return f"[REDACTED:{hashlib.sha256(value.encode('utf-8')).hexdigest()[:6]}]"


_TYPE_ANNOTATION = re.compile(
    r"(?:typing\.)?(?:(?:Optional|Union|Annotated|Literal|Final|ClassVar|List|Dict|Set|Tuple)\[|SecretStr\b)")


def _is_code_syntax(match: re.Match[str]) -> bool:
    """``name: Optional[str]`` annotations and unquoted ``name == other`` comparisons."""
    prefix, value = match.group(1).rstrip(), match.group(2)
    if prefix.endswith("="):
        return value.startswith("=")
    return prefix.endswith(":") and _TYPE_ANNOTATION.match(value) is not None


_KNOWN_ROOTS = frozenset({"self", "this", "cls", "os", "env", "process", "settings", "config", "cfg",
                          "request", "req", "args", "ctx", "options", "opts"})
_SECRET_WORD = re.compile(r"(?i)key|token|secret|passw|pwd")
_END = r"(?=[ \t]*(?:$|[,;)\]}#]|//))"
_CALL = re.compile(r"([A-Za-z_$][\w.]*)\(([^()\n]*)")
_INDEX = re.compile(r"([A-Za-z_$][\w.]*)\[")
_CHAIN = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+" + _END)
_VARIABLE = re.compile(r"(?:_?[a-z]+(?:_[a-z]+)+|[a-z]+(?:[A-Z][a-z]+)+)" + _END)
_DECLARATION = re.compile(r"[ \t]+|.*[.(,]|[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]")


def _is_code_expression(match: re.Match[str]) -> bool:
    """True when an unquoted value refers to code (call, index, attribute, variable), not a literal secret."""
    prefix, value = match.group(1), match.group(2)
    if prefix.endswith(('"', "'")) or value.startswith(("eyJ", "sk-")):
        return False
    text = match.string
    end = text.find("\n", match.start(2))
    rest = text[match.start(2): len(text) if end < 0 else end]
    if call := _CALL.match(rest):
        name, call_args = call.group(1), call.group(2).replace(" ", "")
        # ``Summer(2026)`` is a password; ``getpass()`` and ``make_token(32)`` are calls.
        return not name[0].isupper() or "." in name or not call_args.isdigit()
    if index := _INDEX.match(rest):
        return not index.group(1)[0].isupper()
    if chain := _CHAIN.match(rest):
        parts = chain.group(0).split(".")
        last = parts[-1]
        return parts[0] in _KNOWN_ROOTS or (
            last.islower() and bool(_SECRET_WORD.search(last)) and not any(c.isdigit() for c in last))
    if variable := _VARIABLE.match(rest):
        # ``self.token = access_token`` / ``f(token=access_token)``; never ``DB_PASSWORD=...`` or YAML.
        key = prefix.rstrip(" \t:=")
        before = text[text.rfind("\n", 0, match.start()) + 1: match.start()]
        return (prefix.rstrip().endswith("=") and not key.isupper()
                and bool(_SECRET_WORD.search(variable.group(0)))
                and _DECLARATION.match(before) is not None)
    return False


def _sub_generic(match: re.Match[str]) -> str:
    value = match.group(2)
    if match.group(1) and (_is_code_syntax(match) or _is_code_expression(match)):
        return match.group(0)
    return match.group(0) if value.startswith("[REDACTED") else match.group(1) + _mark(value)


def _sub_cookie(match: re.Match[str]) -> str:
    parts = []
    for pair in match.group(2).split(";"):
        name, sep, value = pair.partition("=")
        v = value.strip()
        if sep and len(v) >= 6 and not v.startswith("[REDACTED") \
                and name.strip().lower() not in _COOKIE_ATTRS:
            parts.append(f"{name.strip()}={_mark(v)}")
        else:
            parts.append(pair.strip())
    return match.group(1) + "; ".join(parts)


def redact_secrets(text: str) -> str:
    text = _COOKIE.sub(_sub_cookie, text)
    for pattern in _GENERIC:
        text = pattern.sub(_sub_generic, text)
    return text


def has_secrets(text: str) -> bool:
    """True when redaction would still change the text (idempotent redaction)."""
    return redact_secrets(text) != text


def validate(original: str, compressed: str, externalized: Iterable[str] = (), *,
             check_secrets: bool = True) -> list[str]:
    """Return integrity problems ([] = safe).

    IDs/classification, status, severity, confidence, role/scope lines must stay visible.
    Paths and parameter names must stay visible unless deliberately moved to a vault
    reference (``externalized``). No unredacted secret may appear in a changed text.
    """
    if original == compressed:
        return []
    ext = frozenset(externalized)
    want = extract_protected(redact_secrets(original))
    expanded = expand_tables(compressed)
    have = extract_protected(compressed + "\n" + expanded)
    issues: list[str] = []
    issues += [f"identifier lost: {t}" for t in sorted(want.ids - have.ids)]
    issues += [f"endpoint path lost: {t}" for t in sorted(want.paths - have.paths - ext)]
    issues += [f"parameter name lost: {t}" for t in sorted(want.params - have.params - ext)]
    issues += [f"verification/scope status lost: {t}" for t in sorted(want.statuses - have.statuses)]
    issues += [f"attribute lost: {t}" for t in sorted(want.attrs - have.attrs)]
    if check_secrets and (has_secrets(compressed) or has_secrets(expanded)):
        issues.append("secret exposed in compressed text")
    return issues
