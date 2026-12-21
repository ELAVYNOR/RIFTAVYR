"""Deduplication. Never merges security-distinct items (e.g. different auth roles)."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from ..contracts import QitoMode

_MIN_CHARS = 200
_VAR_SEG = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,})$", re.I)
_URL_PARTS = re.compile(r"^(https?://[^/?#]+)?([^?#]*)(?:\?([^#]*))?")
_TS = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_VOLATILE_HDR = re.compile(
    r"(?im)^(?:date|expires|last-modified|age|x-request-id|x-amzn-requestid|x-trace-id|cf-ray)\s*:.*$")

FINDING_KEY_FIELDS = ("id", "type", "vulnerability_type", "endpoint", "url", "method",
                      "parameter", "param", "role", "auth_context", "payload")


def normalize_endpoint(value: str) -> str:
    """Template an endpoint: numeric/UUID/hex segments -> {id}; query params -> sorted names."""
    m = _URL_PARTS.match(value.strip())
    host, path, query = (m.group(1) or ""), (m.group(2) or ""), (m.group(3) or "")
    segs = ["{id}" if _VAR_SEG.match(s) else s for s in path.split("/")]
    params = sorted({p.split("=", 1)[0] for p in query.split("&") if p})
    tail = "?" + "&".join(f"{p}=" for p in params) if params else ""
    return host.lower() + "/".join(segs) + tail


def _volatile_normalize(text: str) -> str:
    # Only timestamps / volatile headers are normalised; object IDs and values are NOT,
    # so results that differ in security-relevant data are never treated as similar.
    return _VOLATILE_HDR.sub("<hdr>", _TS.sub("<ts>", text))


def deduplicate_with_stats(messages: list[dict[str, Any]],
                           mode: QitoMode = QitoMode.BALANCED, *,
                           retrieval_available: bool = False) -> tuple[list[dict[str, Any]], int]:
    """Replace repeated long content by a short marker. Message count, order, roles,
    tool_call ids and tool-call/tool-result pairing are never changed; the newest
    message is never touched. PRECISION only dedupes identical non-tool messages."""
    tools = mode is not QitoMode.PRECISION
    out: list[dict[str, Any]] = []
    replaced = 0
    seen_text: set[tuple[str, str]] = set()
    seen_exact: dict[str, str] = {}
    seen_norm: dict[str, str] = {}
    last = len(messages) - 1
    latest_user = next((i for i in range(last, -1, -1) if messages[i].get("role") == "user"), None)
    for i, msg in enumerate(messages):
        content, role = msg.get("content"), msg.get("role")
        if not isinstance(content, str) or len(content) < _MIN_CHARS:
            out.append(msg)
            continue
        if role in ("tool", "function"):
            if not tools:
                out.append(msg)
                continue
            ident = str(msg.get("tool_call_id") or msg.get("name") or "earlier")
            norm = _volatile_normalize(content)
            if i != last and content in seen_exact:
                text = f"[qito: identical to earlier tool result {seen_exact[content]}; output omitted]"
                out.append({**msg, "content": text})
                replaced += 1
                continue
            if retrieval_available and i != last and norm in seen_norm:
                text = (f"[qito: near-identical to earlier tool result {seen_norm[norm]}; differs only "
                        "in timestamps/request ids; output omitted]")
                out.append({**msg, "content": text})
                replaced += 1
                continue
            seen_exact.setdefault(content, ident)
            seen_norm.setdefault(norm, ident)
            out.append(msg)
            continue
        if (role in ("system", "developer") or msg.get("tool_calls") or msg.get("function_call")
                or i == last or i == latest_user):
            out.append(msg)
            continue
        key = (str(role), content)
        if key in seen_text:
            out.append({**msg, "content": f"[qito: duplicate of an earlier {role} message omitted]"})
            replaced += 1
            continue
        seen_text.add(key)
        out.append(msg)
    return out, replaced


def deduplicate(messages: list[dict[str, Any]],
                mode: QitoMode = QitoMode.BALANCED) -> list[dict[str, Any]]:
    return deduplicate_with_stats(messages, mode)[0]


def dedupe_findings(findings: Iterable[Mapping[str, Any]],
                    key_fields: tuple[str, ...] = FINDING_KEY_FIELDS) -> list[Any]:
    """Merge only findings identical on id, class, exact endpoint, parameter, method, role
    and payload. Different roles/IDs/endpoints are never merged; ``duplicates`` counts repeats."""
    seen: dict[tuple[Any, ...], int] = {}
    out: list[Any] = []
    for item in findings:
        if not isinstance(item, Mapping):
            out.append(item)
            continue
        key = tuple((k, str(item[k]).strip()) for k in key_fields if item.get(k) not in (None, ""))
        if not key:
            out.append(dict(item))
            continue
        idx = seen.get(key)
        if idx is None:
            seen[key] = len(out)
            out.append(dict(item))
        else:
            out[idx]["duplicates"] = out[idx].get("duplicates", 0) + 1
    return out
