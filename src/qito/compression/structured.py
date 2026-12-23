"""Lossless-by-proof structural compaction: JSON / JSONL tables, null stripping, terminal noise.

Every table is round-trip verified before use, and ``expand_tables`` lets the
integrity validator see the original values behind a table.
"""
from __future__ import annotations

import json
import math
import re
from decimal import Decimal
from typing import Any

MARK = "@tbl "
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_START = re.compile(r"(?m)(?:^|(?<=[\s:=(,]))[\[{](?=\s*[\n\"{\[\]}])")
_MIN_SPAN = 300
_MAX_ATTEMPTS = 1500
_MAX_COLS = 48
_dec = json.JSONDecoder()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def _exact_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value) or Decimal(str(value)) != Decimal(raw):
        raise ValueError("JSON number cannot be represented without precision loss")
    return value


def _reject_constant(raw: str) -> Any:
    raise ValueError("non-standard JSON constant")


_strict_dec = json.JSONDecoder(object_pairs_hook=_unique_object,
                               parse_float=_exact_float, parse_constant=_reject_constant)


def strict_loads(text: str) -> Any:
    return _strict_dec.decode(text.strip())


def ambiguous_document(text: str) -> bool:
    """Recognize JSON documents/JSONL records unsafe to round-trip."""
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return False
    try:
        _dec.decode(stripped)
    except (ValueError, RecursionError):
        for line in stripped.splitlines():
            if not line.lstrip().startswith(("{", "[")):
                continue
            try:
                _dec.decode(line.strip())
            except (ValueError, RecursionError):
                continue
            try:
                strict_loads(line)
            except (ValueError, RecursionError):
                return True
        return False
    try:
        strict_loads(stripped)
    except (ValueError, RecursionError):
        return True
    return False


def _empty(v: Any) -> bool:
    return v is None or v == "" or v == [] or v == {}


def strip_empty(v: Any) -> Any:
    """Reference semantics: dict keys with null/empty values are omitted."""
    if isinstance(v, dict):
        out = {k: strip_empty(x) for k, x in v.items()}
        return {k: x for k, x in out.items() if not _empty(x)}
    if isinstance(v, list):
        return [strip_empty(x) for x in v]
    return v


def _tabular(rows: list[Any]) -> bool:
    if len(rows) < 3 or not all(isinstance(r, dict) and r for r in rows):
        return False
    cols: dict[str, int] = {}
    for r in rows:
        for k in r:
            cols[k] = cols.get(k, 0) + 1
    if "$t" in cols or len(cols) > _MAX_COLS:
        return False
    shared = sum(1 for c in cols.values() if c >= len(rows) * 0.5)
    return shared >= max(2, len(cols) // 2)


def compact(v: Any) -> Any:
    if isinstance(v, dict):
        out = {k: compact(x) for k, x in v.items()}
        return {k: x for k, x in out.items() if not _empty(x)}
    if isinstance(v, list):
        rows = [strip_empty(r) if isinstance(r, dict) else r for r in v]
        if _tabular(rows):
            cols: list[str] = []
            for r in rows:
                for k in r:
                    if k not in cols:
                        cols.append(k)
            return {"$t": cols, "rows": [[compact(r[c]) if c in r else None for c in cols] for r in rows]}
        return [compact(x) for x in v]
    return v


def expand(c: Any) -> Any:
    if isinstance(c, dict):
        if set(c) == {"$t", "rows"}:
            columns, packed_rows = c["$t"], c["rows"]
            if (not isinstance(columns, list) or not columns
                    or any(not isinstance(k, str) for k in columns)
                    or len(set(columns)) != len(columns)
                    or not isinstance(packed_rows, list)
                    or any(not isinstance(row, list) or len(row) != len(columns)
                           for row in packed_rows)):
                raise ValueError("invalid compact table shape")
            rows = [{k: expand(x) for k, x in zip(columns, row, strict=False)} for row in packed_rows]
            return [{k: x for k, x in r.items() if not _empty(x)} for r in rows]
        out = {k: expand(x) for k, x in c.items()}
        return {k: x for k, x in out.items() if not _empty(x)}
    if isinstance(c, list):
        return [expand(x) for x in c]
    return c


def _dump(v: Any) -> str:
    text = json.dumps(v, separators=(",", ":"), ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(v, separators=(",", ":"), ensure_ascii=True)
    return text


def _contains_table_key(value: Any) -> bool:
    if isinstance(value, dict):
        return "$t" in value or any(_contains_table_key(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_table_key(v) for v in value)
    return False


def _encode(value: Any, lossless: bool = False) -> str | None:
    if lossless and (strip_empty(value) != value or _contains_table_key(value)):
        return _dump(value)  # preserve explicit null and empty values, not a table
    comp = compact(value)
    try:
        if expand(comp) != (value if lossless else strip_empty(value)):
            return _dump(value) if lossless else None
    except (ValueError, TypeError, RecursionError):
        return _dump(value) if lossless else None
    body = _dump(comp)
    return (MARK + body) if '"$t"' in body else body


def pre_clean(text: str) -> str:
    """Terminal noise: ANSI colours and carriage-return progress redraws."""
    if "\x1b" in text:
        text = _ANSI.sub("", text)
    if "\r" in text:
        text = "\n".join(seg.rsplit("\r", 1)[-1] if "\r" in seg else seg
                         for seg in text.replace("\r\n", "\n").split("\n"))
    return text


def _jsonl(text: str, lossless: bool = False) -> str:
    """Runs of >=3 consecutive one-line JSON objects become one table."""
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        j, objs = i, []
        while j < len(lines):
            s = lines[j].strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    obj = strict_loads(s)
                except (ValueError, RecursionError):
                    break
                if not isinstance(obj, dict):
                    break
                objs.append(obj)
                j += 1
            else:
                break
        if len(objs) >= 3:
            enc = _encode(objs, lossless)
            if enc is not None and (not lossless or enc.startswith(MARK)) and len(enc) < sum(len(x) for x in lines[i:j]):
                out.append(enc)
                i = j
                continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def compact_json(text: str, *, lossless: bool = False) -> str:
    """Compact embedded JSON blocks (>= 300 chars) and JSONL runs."""
    if "{" not in text and "[" not in text:
        return text
    if ambiguous_document(text):
        return text
    if lossless:
        try:
            value = strict_loads(text)
        except (ValueError, RecursionError):
            pass
        else:
            if isinstance(value, (dict, list)):
                enc = _encode(value, True)
                return enc if enc is not None and len(enc) < len(text) and len(text) >= _MIN_SPAN else text
    original = text
    text = _jsonl(text, lossless)
    out, pos, attempts, scanned_to = [], 0, 0, 0
    for m in _START.finditer(text):
        if m.start() < max(pos, scanned_to):
            continue
        attempts += 1
        if attempts > _MAX_ATTEMPTS:
            break
        try:
            value, end = _strict_dec.raw_decode(text, m.start())
        except (ValueError, RecursionError):
            # Do not enter a valid but ambiguous JSON object's child spans.
            try:
                _dec.raw_decode(text, m.start())
            except (ValueError, RecursionError):
                continue
            return original
        scanned_to = end
        if end - m.start() < _MIN_SPAN or not isinstance(value, (dict, list)):
            continue
        enc = _encode(value, lossless)
        if enc is None or len(enc) >= end - m.start():
            continue
        out.append(text[pos:m.start()])
        out.append(enc)
        pos = end
    out.append(text[pos:])
    return "".join(out)


def expand_tables(text: str) -> str:
    """Original JSON for every ``@tbl`` block in *text* (for integrity validation only)."""
    out, idx = [], 0
    while True:
        i = text.find(MARK, idx)
        if i < 0:
            return "\n".join(out)
        try:
            value, end = _strict_dec.raw_decode(text, i + len(MARK))
            expanded = expand(value)
            out.append(_dump(expanded))
        except (ValueError, TypeError, RecursionError):
            idx = i + len(MARK)
            continue
        idx = end
