"""Optimization receipts: content-fingerprint based, so they survive message reconstruction."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from typing import Any, Iterator, Sequence

from .adapters.hooks import current_app
from .version import __version__

_EPHEMERAL = secrets.token_bytes(32)  # same-process fallback only
_MIN_KEY = 16
_MAX_TOKEN_LENGTH = 8192
_SIGNATURE_LENGTH = hashlib.sha256().digest_size * 2


def shared_key_configured() -> bool:
    return len((os.environ.get("RIFTAVYR_QITO_RECEIPT_KEY") or "").encode()) >= _MIN_KEY


def require_shared_key() -> None:
    if not shared_key_configured():
        raise RuntimeError(f"RIFTAVYR_QITO_RECEIPT_KEY (>= {_MIN_KEY} bytes) is required for cross-process receipts")


def _key() -> bytes:
    k = (os.environ.get("RIFTAVYR_QITO_RECEIPT_KEY") or "").encode()
    if k:
        if len(k) < _MIN_KEY:
            raise RuntimeError("RIFTAVYR_QITO_RECEIPT_KEY too short")
        return k
    if os.environ.get("RIFTAVYR_QITO_RECEIPT_REQUIRE_SHARED") == "1":
        require_shared_key()
    return _EPHEMERAL
_REQ: ContextVar[str | None] = ContextVar("qito_request_id", default=None)
_FIELDS = ("role", "type", "content", "output", "name", "tool_call_id", "call_id")


def fingerprint(messages: Sequence[Any]) -> str:
    """Hash of message semantics only; private metadata flags are ignored."""
    norm = [{k: m[k] for k in _FIELDS if k in m} if isinstance(m, dict) else repr(m) for m in messages]
    return hashlib.sha256(json.dumps(norm, sort_keys=True, default=str).encode()).hexdigest()


def policy_id(config: Any) -> str:
    return hashlib.sha256(repr(config).encode()).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class OptimizationReceipt:
    request_id: str
    application: str
    qito_version: str
    status: str
    policy_id: str
    input_fingerprint: str
    output_fingerprint: str

    def to_token(self) -> str:
        body = base64.urlsafe_b64encode(
            json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        ).decode()
        signature = hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest()
        return f"{body}.{signature}"

    @classmethod
    def from_token(cls, token: Any) -> "OptimizationReceipt | None":
        """Decode only authenticated serialized tokens; receipt objects are never trusted."""
        try:
            if not isinstance(token, str) or not token or len(token) > _MAX_TOKEN_LENGTH:
                return None

            body, signature = token.rsplit(".", 1)
            if len(signature) != _SIGNATURE_LENGTH:
                return None

            expected = hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(signature, expected):
                return None

            encoded = base64.b64decode(body.encode(), altchars=b"-_", validate=True)
            data = json.loads(encoded)
            if not isinstance(data, dict) or set(data) != set(cls.__dataclass_fields__):
                return None
            if not all(isinstance(value, str) and value for value in data.values()):
                return None
            return cls(**data)
        except Exception:  # noqa: BLE001
            return None


class ReceiptStore:
    def __init__(self, limit: int = 4096) -> None:
        self._d: "OrderedDict[tuple[str, str], OptimizationReceipt]" = OrderedDict()
        self._lock = threading.Lock()
        self._limit = limit

    def add(self, receipt: OptimizationReceipt) -> None:
        key = (receipt.application, receipt.output_fingerprint)
        with self._lock:
            self._d[key] = receipt
            self._d.move_to_end(key)
            while len(self._d) > self._limit:
                self._d.popitem(last=False)

    def find_output(self, fp: str, application: str | None = None) -> OptimizationReceipt | None:
        """Look up by (application, fingerprint); pass application whenever known."""
        app = (application or current_app() or "default").strip()
        with self._lock:
            return self._d.get((app, fp))

    def clear(self) -> None:
        with self._lock:
            self._d.clear()


STORE = ReceiptStore()


@contextmanager
def request_scope(request_id: str | None) -> Iterator[None]:
    token = _REQ.set(request_id)
    try:
        yield
    finally:
        _REQ.reset(token)


def record(inp: Sequence[Any], out: Sequence[Any], *, config: Any, status: str = "optimized",
           request_id: str | None = None, application: str | None = None) -> OptimizationReceipt:
    """Build a receipt; store it only when the content actually changed."""
    fi, fo = fingerprint(inp), fingerprint(out)
    app = (application or current_app() or "default").strip()
    r = OptimizationReceipt(request_id or _REQ.get() or secrets.token_hex(8), app,
                            __version__, status, policy_id(config), fi, fo)
    if fi != fo:
        STORE.add(r)
    return r


def verify_token(token: str, *, application: str,
                 messages: Sequence[Any] | None = None) -> OptimizationReceipt | None:
    """Verify signature, application binding, and optional output-content binding."""
    try:
        if not isinstance(application, str) or not application.strip():
            return None
        receipt = OptimizationReceipt.from_token(token)
        if receipt is None or receipt.application != application.strip():
            return None
        if messages is not None and receipt.output_fingerprint != fingerprint(messages):
            return None
        return receipt
    except Exception:  # noqa: BLE001
        return None
