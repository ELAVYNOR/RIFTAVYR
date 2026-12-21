import logging
import re
from collections.abc import Mapping
from typing import Any

REDACTED = "[REDACTED]"

_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_KEYVALUE = re.compile(
    r"(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret"
    r"|password|passwd|secret|token|cookie|authorization|code[_-]?verifier)\s*[=:]\s*)"
    r"([\"']?)[^\s\"',;&]+"
)
_STANDALONE = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bgsk_[A-Za-z0-9]{16,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\bya29\.[0-9A-Za-z_-]{16,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
)
_SENSITIVE_KEYS = re.compile(
    r"(?i)(key|token|secret|password|passwd|cookie|authorization|verifier|credential)"
)


def redact(text: str) -> str:
    result = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    result = _KEYVALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", result)
    for pattern in _STANDALONE:
        result = pattern.sub(REDACTED, result)
    return result


def redact_exception(exc: BaseException) -> str:
    return redact(f"{type(exc).__name__}: {exc}")


def redact_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        if _SENSITIVE_KEYS.search(key):
            cleaned[key] = REDACTED
        elif isinstance(value, Mapping):
            cleaned[key] = redact_mapping(value)
        elif isinstance(value, str):
            cleaned[key] = redact(value)
        else:
            cleaned[key] = _redact_value(value)
    return cleaned


def _redact_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return redact_mapping(value)
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, (list, tuple)):
        return [_redact_value(item) for item in value]
    return value


def _redact_record(record: logging.LogRecord) -> None:
    record.msg = redact(record.getMessage())
    record.args = None
    if record.exc_info and record.exc_info[0] is not None:
        record.exc_text = redact(logging.Formatter().formatException(record.exc_info))
    if record.stack_info:
        record.stack_info = redact(record.stack_info)


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        _redact_record(record)
        return True


def install_redaction() -> None:
    previous = logging.getLogRecordFactory()
    if getattr(previous, "_browser_redacting", False):
        return

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = previous(*args, **kwargs)
        _redact_record(record)
        return record

    factory._browser_redacting = True  # type: ignore[attr-defined]
    logging.setLogRecordFactory(factory)
