"""Semantic compression: structured, recoverable, never plain truncation.

Passes (all keep protected security lines verbatim and visible):
  A  whitespace normalisation
  B  repeated-line collapse ("line  [×N]"); protected lines only when adjacent
  D  endpoint/host list grouping (templates + exact examples + vault ref)
  E  oversized non-security runs vaulted with a categorised summary
Every changed section carries a reference to its exact original. Output is validated
(``integrity.validate``); on failure ``compress_checked`` falls back to a safer mode and
finally to the untouched original.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable

from ..context.tokens import estimate_tokens

from ..contracts import QitoMode
from ..policies import ModePolicy, policy_for
from .deduplication import normalize_endpoint
from .evidence import REF_PREFIX, EvidenceVault, _key, extract_protected, is_protected_line
from .integrity import redact_secrets, validate
from .structured import _dump, ambiguous_document, compact_json, pre_clean, strict_loads

_URL_LINE = re.compile(r"^(?:https?://\S+|/[\w.~%{}:/@+-]*(?:\?\S*)?)$")
_HOST_LINE = re.compile(r"^(?:[a-z0-9-]+\.){2,}[a-z]{2,}$|^\d{1,3}(?:\.\d{1,3}){3}$", re.I)
_BULLET = re.compile(r"^(?:[-*\u2022]|\d+[.)])\s+")
_HEADER_LINE = re.compile(r"^[A-Za-z][\w-]*:\s")
_STATUS_CODE = re.compile(r"(?i)(?:status|code|HTTP/\d(?:\.\d)?)\W{0,3}([1-5]\d\d)\b")
_MIN_GAIN = 0.97  # result must be at least 3% smaller than the original


@dataclass(slots=True)
class CompressionResult:
    text: str
    original: str
    changed: bool = False
    techniques: list[str] = field(default_factory=list)
    externalized: set[str] = field(default_factory=set)  # paths/params moved to a vault ref
    fallbacks: int = 0
    issues: list[str] = field(default_factory=list)  # set only if every attempt failed


_FENCE = re.compile(r"(?m)^[ \t]*(?:```|~~~)")
# Give the heuristic a per-line budget; the original text stays untouched.
_MAX_CODE_LINE_CHARS = 256
_ACCESS_MODIFIERS = frozenset({"public", "private", "protected", "internal"})
_DECL_MODIFIERS = frozenset({"static", "final", "abstract", "async", "override"})
_CONTROL_WORDS = frozenset({"if", "elif", "else", "for", "while", "switch", "catch"})
_END_WORDS = frozenset({"end", "fi", "done", "esac"})


def _word_and_rest(text: str) -> tuple[str, str]:
    end = 0
    while end < len(text) and (text[end].isalnum() or text[end] == "_"):
        end += 1
    return text[:end], text[end:].lstrip(" \t")


def _is_code_line(raw: str) -> bool:
    """Recognize source-like lines with bounded, non-backtracking token checks."""
    line = raw.strip(" \t")
    if not line:
        return False
    if line.startswith("#include"):
        return not (line[8:9].isalnum() or line[8:9] == "_")
    if line.startswith("@"):
        head, sep, tail = line[1:].partition("(")
        return (all(part.isidentifier() for part in head.rstrip().split("."))
                and (not sep or tail.endswith(")")))
    if line.startswith("}"):
        word, rest = _word_and_rest(line[1:].lstrip())
        return word == "else" and rest.endswith("{")
    word, rest = _word_and_rest(line)
    if word in {"export", "default", "async"}:
        for modifier in ("export", "default", "async"):
            if word == modifier:
                word, rest = _word_and_rest(rest)
    if word == "def":
        target = rest.split("(", 1)[0].strip().removeprefix("self.").rstrip("!?")
        signature = rest.partition(" #")[0].rstrip()
        return target.isidentifier() and ("(" not in signature or signature.endswith((")", ":")))
    if word == "class":
        return bool(_word_and_rest(rest)[0]) and rest.endswith((":", "{"))
    if word in {"from", "import"}:
        if word == "from":
            parts = rest.split(None, 2)
            if len(parts) != 3 or parts[1] != "import":
                return False
            module, _, rest = parts
            if not all(c.isalnum() or c in "._" for c in module):
                return False
        return bool(rest) and all(c.isalnum() or c in "._*{}, \t\"'();" for c in rest)
    if word == "function":
        return "(" in rest or "{" in rest
    if word in {"const", "let", "var"}:
        target, sep, _ = rest.partition("=")
        return bool(sep and target.strip()) and all(c.isalnum() or c in "_$}{[], \t" for c in target)
    if word == "func":
        if rest.startswith("("):
            _, sep, rest = rest.partition(")")
            if not sep:
                return False
            rest = rest.lstrip()
        name, after = _word_and_rest(rest)
        return bool(name) and after.startswith("(")
    if word == "package":
        name = rest.removesuffix(";").rstrip()
        return bool(name) and all(c.isalnum() or c in "._" for c in name)
    if word == "type":
        name, after = _word_and_rest(rest)
        return bool(name) and _word_and_rest(after)[0] in {"struct", "interface"}
    if word in _ACCESS_MODIFIERS:
        parts = rest.split()
        declaration, _, _ = rest.partition("(")
        return (len(parts) >= 2 and any(c in rest for c in "({;=")
                and any(part not in _DECL_MODIFIERS for part in declaration.split()))
    if word in _CONTROL_WORDS:
        if rest.startswith("(") and rest.rstrip("{").rstrip().endswith(")"):
            return True
        if word == "for":
            before_do, separator, tail = rest.rpartition(";")
            return ("in" in rest.split()
                    and (rest.endswith(":") or bool(separator and before_do and tail.strip() == "do")))
        if word in {"if", "elif", "while"}:
            return rest.endswith(":") and any(c in rest for c in "=()<>!")
    if word in {"except", "else", "try", "finally", "do"}:
        return rest.endswith(":") if word == "except" else rest in {":", "{"}
    if word in _END_WORDS:
        return not rest
    if word in {"return", "raise", "throw", "yield", "await"}:
        return rest.endswith(";")
    return (bool(word) and (line[0].isalpha() or line[0] == "_") and '"' not in line
            and (line.endswith("{") and line[:-1].rstrip().endswith(")")
                 or line.endswith(";") and line[:-1].rstrip().endswith((")", "=", "]"))))


_INDENTED_STMT = re.compile(
    r"^(?:[ \t]{2,}|\t)(?:[\w.]+(?:\[[^\]\n]*\])?[ \t]*[-+*/]?=[ \t]*\S.*|[A-Za-z_][\w.]*\(.*\)|return\b.*)$")
_SHEBANG = re.compile(r"\A\s*#!")


def looks_like_code(text: str) -> bool:
    """True when text holds source code (fenced block or common code structure).

    Plain logs, URL/host lists and JSON data are not code.
    """
    if not text:
        return False
    if _FENCE.search(text) or _SHEBANG.match(text):
        return True
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 3:
        return False
    candidates = [ln for ln in lines if len(ln) <= _MAX_CODE_LINE_CHARS]
    hits = sum(1 for ln in candidates if _is_code_line(ln))
    if hits >= 3 and hits / len(lines) >= 0.05:
        return True
    # A function body pasted without its header: mostly indented statements.
    indented = sum(1 for ln in candidates if _INDENTED_STMT.match(ln))
    return indented >= 3 and indented / len(lines) >= 0.5


def _strip(lines: list[str]) -> list[str]:
    out, blank = [], False
    for line in lines:
        line = line.rstrip()
        if not line:
            if blank:
                continue
            blank = True
        else:
            blank = False
        out.append(line)
    return out


_LOG_LINE = re.compile(
    r"^[ \t]*(?:\[?\d{4}-\d\d-\d\d[T ]\d\d:\d\d|\[?\d\d:\d\d:\d\d|"
    r"\[?(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL)(?:\]|:|[ \t]+(?![=(]))|"
    r"(?:GET|POST|PUT|PATCH|DELETE|HEAD) \S+ [1-5]\d\d\b|[^\n]*\bstatus=[1-5]\d\d\b)")


def _collapse_adjacent(lines: list[str], res: CompressionResult) -> list[str]:
    """Lossless: only identical neighbouring *log* lines become ``line  [×N]``; order is kept."""
    out: list[list[Any]] = []
    for line in lines:
        if out and out[-1][0] == line and _LOG_LINE.match(line):
            out[-1][1] += 1
        else:
            out.append([line, 1])
    if any(n > 1 for _, n in out):
        res.techniques.append("collapse_repeated_lines")
    return [ln if n == 1 else f"{ln}  [×{n}]" for ln, n in out]


def _collapse_exact(lines: list[str], pol: ModePolicy, res: CompressionResult) -> list[str]:
    counts = Counter(ln.strip() for ln in lines if ln.strip())
    out: list[list[Any]] = []
    first: dict[str, int] = {}
    prev: str | None = None
    for line in lines:
        key = line.strip()
        if len(key) < 8:
            out.append([line, 1])
            prev = None
            continue
        if is_protected_line(key):
            if prev == key:
                out[-1][1] += 1
                continue
        else:
            idx = first.get(key)
            header = bool(_HEADER_LINE.match(key))
            if idx is not None and ((pol.global_dedup and (not header or counts[key] >= 3))
                                    or prev == key):
                out[idx][1] += 1
                prev = key
                continue
            if idx is None:
                first[key] = len(out)
        out.append([line, 1])
        prev = key
    if any(n > 1 for _, n in out):
        res.techniques.append("collapse_repeated_lines")
    return [ln if n == 1 else f"{ln}  [×{n}]" for ln, n in out]


def _item(line: str) -> tuple[str, str] | None:
    s = _BULLET.sub("", line.strip())
    if not s or is_protected_line(s):
        return None
    if _URL_LINE.match(s):
        return "url", s
    if _HOST_LINE.match(s):
        return "host", s
    return None


def _render_group(kind: str, items: list[str], pol: ModePolicy, vault: EvidenceVault,
                  res: CompressionResult) -> list[str]:
    ref = vault.put("\n".join(items))
    ext = extract_protected("\n".join(items))
    res.externalized |= set(ext.paths) | set(ext.params)
    uniq = list(dict.fromkeys(items))
    if kind == "host":
        shown = uniq[: max(5, pol.group_examples * 3)]
        return [f"[qito: {len(items)} host lines, {len(uniq)} unique; first {len(shown)} shown; "
                f"full list: {ref}]", *shown]
    groups: dict[str, list[str]] = {}
    for it in uniq:
        groups.setdefault(normalize_endpoint(it), []).append(it)
    out = []
    for tmpl, members in groups.items():
        if len(members) == 1:
            out.append(members[0])
        else:
            examples = ", ".join(members[: pol.group_examples])
            out.append(f"{tmpl}  [{len(members)} variants; e.g. {examples}]")
    out.append(f"[qito: {len(items)} endpoint lines grouped into {len(groups)} patterns; "
               f"full list: {ref}]")
    return out


def _group_lists(lines: list[str], pol: ModePolicy, vault: EvidenceVault,
                 res: CompressionResult, normalize: bool) -> list[str]:
    out: list[str] = []
    i, n = 0, len(lines)
    while i < n:
        first = _item(lines[i])
        if first is None:
            out.append(lines[i])
            i += 1
            continue
        kind, j, run = first[0], i, []
        while j < n:
            cur = _item(lines[j])
            if cur is None or cur[0] != kind:
                break
            run.append(cur[1])
            j += 1
        raw = lines[i:j]
        if len(run) >= pol.list_run_min and (kind == "host" or normalize):
            new = _render_group(kind, run, pol, vault, res)
            if sum(len(x) + 1 for x in new) < sum(len(x) + 1 for x in raw):
                out.extend(new)
                res.techniques.append("group_hosts" if kind == "host" else "group_endpoints")
                i = j
                continue
        out.extend(raw)
        i = j
    return out


def _vault_oversized(lines: list[str], pol: ModePolicy, vault: EvidenceVault,
                     res: CompressionResult, cap: int) -> list[str]:
    out: list[str] = []

    def flush(run: list[str]) -> None:
        if len(run) < 30 or len("\n".join(run)) <= cap:
            out.extend(run)
            return
        head, middle, tail = run[:10], run[10:-5], run[-5:]
        mid = "\n".join(middle)
        ref = vault.put(mid)
        ext = extract_protected(mid)
        res.externalized |= set(ext.paths) | set(ext.params)
        parts = [f"{len(middle)} non-security lines omitted (~{estimate_tokens(mid)} tokens)"]
        codes = Counter(_STATUS_CODE.findall(mid))
        if codes:
            parts.append("status codes: " + ", ".join(f"{c}×{k}" for c, k in sorted(codes.items())[:12]))
        if ext.params:
            parts.append("params: " + ", ".join(sorted(ext.params)[:40]))
        if ext.paths:
            parts.append(f"{len(ext.paths)} distinct paths")
        parts.append(f"full: {ref}")
        out.extend(head)
        out.append("[qito: " + "; ".join(parts) + "]")
        out.extend(tail)
        res.techniques.append("vault_oversized_run")

    run: list[str] = []
    for line in lines:
        if is_protected_line(line):
            flush(run)
            run = []
            out.append(line)
        else:
            run.append(line)
    flush(run)
    return out


def _minify_json(text: str, res: CompressionResult) -> str:
    """Lossless: a whole-text pretty-printed JSON document becomes compact JSON."""
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[" or "\n" not in stripped:
        return text
    try:
        compact = _dump(strict_loads(stripped))
    except (ValueError, RecursionError):
        return text
    if len(compact) >= len(stripped):
        return text
    res.techniques.append("minify_json")
    return compact


def compress_text(text: str, mode: QitoMode = QitoMode.BALANCED, vault: EvidenceVault | None = None,
                  *, normalize_endpoints: bool = True, redact: bool = True,
                  count_tokens: Callable[[str], int] = estimate_tokens) -> CompressionResult:
    """One compression attempt. Lossy passes need a vault (so originals stay retrievable).

    Without a vault only lossless changes are made."""
    res = CompressionResult(text=text, original=text)
    pol = policy_for(mode)
    if len(text) < pol.min_compress_chars or ambiguous_document(text):
        return res
    # Whole JSON/JSONL documents must not pass through line-oriented lossy transforms.
    structured = False
    records: list[dict[str, Any]] = []
    try:
        structured = isinstance(strict_loads(text), (dict, list))
    except (ValueError, RecursionError):
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) > 1:
            try:
                parsed = [strict_loads(line) for line in lines]
                if all(isinstance(record, dict) for record in parsed):
                    records = parsed
                    structured = True
            except (ValueError, RecursionError):
                pass
    source = text if structured or vault is None else pre_clean(text)
    text_c = compact_json(source, lossless=True)
    if text_c != text:
        res.techniques.append("structured")
    body = _minify_json(text_c, res)
    if structured:
        candidate = body
        if records and body == text:
            candidate = "\n".join(_dump(record) for record in records)
            if candidate != text:
                res.techniques.append("minify_jsonl")
    else:
        if body is not text_c:
            lines = [body]
        elif vault is None:
            lines = _collapse_adjacent(text_c.split("\n"), res)
        else:
            lines = _collapse_exact(_strip(text_c.replace("\r\n", "\n").split("\n")), pol, res)
        if vault is not None:
            lines = _group_lists(lines, pol, vault, res, normalize_endpoints)
            cap = pol.section_cap_chars * (1 if normalize_endpoints else 4)
            lines = _vault_oversized(lines, pol, vault, res, cap)
        candidate = "\n".join(lines)
    if redact:
        candidate = redact_secrets(candidate)
    if candidate == text:
        return CompressionResult(text=text, original=text)
    if vault is not None:
        # Count the real reference marker before persisting an accepted candidate.
        ref = REF_PREFIX + _key(text)
        candidate += f"\n[qito: compressed section; original: {ref}]"
    original_count = count_tokens(text)
    candidate_count = count_tokens(candidate)
    if (len(candidate) > len(text) * _MIN_GAIN or original_count <= 0
            or candidate_count >= original_count
            or candidate_count > original_count * _MIN_GAIN):
        return CompressionResult(text=text, original=text)
    if vault is not None:
        vault.put(text)
    res.text, res.changed = candidate, True
    return res


def compress_checked(text: str, mode: QitoMode = QitoMode.BALANCED, vault: EvidenceVault | None = None,
                     *, validate_output: bool = True, normalize: bool = True,
                     redact: bool = True,
                     count_tokens: Callable[[str], int] = estimate_tokens) -> CompressionResult:
    """Compress, validate, and fall back (requested mode -> PRECISION -> original)."""
    if looks_like_code(text):
        return CompressionResult(text=text, original=text)
    chain = [mode] if mode is QitoMode.PRECISION else [mode, QitoMode.PRECISION]
    fallbacks, issues = 0, []
    for m in chain:
        res = compress_text(text, m, vault, normalize_endpoints=normalize, redact=redact,
                            count_tokens=count_tokens)
        if not res.changed:
            res.fallbacks = fallbacks
            return res
        issues = validate(text, res.text, res.externalized, check_secrets=redact) if validate_output else []
        if not issues:
            res.fallbacks = fallbacks
            return res
        fallbacks += 1
    out = CompressionResult(text=text, original=text)
    out.fallbacks, out.issues = fallbacks, issues
    return out


def compress(text: str, mode: QitoMode = QitoMode.BALANCED, vault: EvidenceVault | None = None) -> str:
    """Step 1 compatible entry point."""
    return compress_checked(text, mode, vault).text


def compress_history(messages: list[dict[str, Any]], mode: QitoMode, vault: EvidenceVault | None, *,
                     validate_output: bool = True,
                     normalize: bool = True,
                     count_tokens: Callable[[str], int] = estimate_tokens) -> tuple[list[dict[str, Any]], int, int, int]:
    """Compress older user/assistant/tool message *text* only. The newest
    ``history_keep_messages``, system messages and all tool-call structure are untouched.
    Returns (messages, changed, fallbacks, failures)."""
    pol = policy_for(mode)
    out = list(messages)
    cutoff = max(0, len(messages) - pol.history_keep_messages)
    latest_user = next((i for i in range(len(messages) - 1, -1, -1)
                        if messages[i].get("role") == "user"), None)
    changed = fallbacks = failures = 0
    for i in range(cutoff):
        msg = messages[i]
        content = msg.get("content")
        if (i == latest_user or msg.get("tool_calls") or msg.get("function_call")
                or msg.get("role") not in ("user", "assistant", "tool") or not isinstance(content, str)
                or len(content) < pol.history_min_chars):
            continue
        res = compress_checked(content, mode, vault, validate_output=validate_output,
                               normalize=normalize, count_tokens=count_tokens)
        fallbacks += res.fallbacks
        failures += 1 if res.issues else 0
        if res.changed:
            out[i] = {**msg, "content": res.text}
            changed += 1
    return out, changed, fallbacks, failures
