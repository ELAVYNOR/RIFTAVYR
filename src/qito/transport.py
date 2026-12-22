"""QITO-owned model transport contracts and registry. Never imports AI Agent code."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Iterable, Mapping, Protocol, runtime_checkable

from .task_package.models import TaskPackage


class TransportError(RuntimeError):
    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


@dataclass(frozen=True, slots=True)
class TransportRequest:
    provider: str
    model: str
    messages: tuple[Mapping[str, Any], ...]
    max_tokens: int | None = None
    temperature: float | None = None
    timeout_sec: float | None = None
    json_schema: Mapping[str, Any] | None = None
    tools: tuple[Mapping[str, Any], ...] = ()
    options: Mapping[str, Any] = field(default_factory=dict)
    request_id: str = ""
    correlation_id: str = ""
    task_package: TaskPackage | None = None
    serialized_package: bytes = b""
    task_json_path: str | None = None


def validated_task_package(request: TransportRequest) -> TaskPackage:
    """Load and verify the canonical QITO task package before any provider dispatch."""
    from .task_package.serializer import deserialize_json

    if request.task_package is None or not request.serialized_package:
        raise TransportError("transport request is missing its validated QITO task package")
    try:
        package = deserialize_json(request.serialized_package)
    except (TypeError, ValueError) as exc:
        raise TransportError(f"invalid serialized QITO task package: {exc}") from exc
    if package != request.task_package:
        raise TransportError("serialized QITO task package does not match its in-memory contract")
    if package.execution.provider != request.provider or package.execution.model != request.model:
        raise TransportError("task-package route does not match the QITO transport route")
    if tuple(dict(message) for message in package.messages) != tuple(dict(message) for message in request.messages):
        raise TransportError("transport messages do not match the validated task package")
    if package.request_id != request.request_id:
        raise TransportError("task-package request_id does not match the transport request")
    return package


@dataclass(frozen=True, slots=True)
class TransportReply:
    text: str
    input_tokens: int | None = None   # None = provider did not report; never fabricated
    output_tokens: int | None = None
    cost_usd: float | None = None
    model: str = ""
    finish_reason: str = ""
    raw: Any = None
    delegated: bool = False
    cached_input_tokens: int | None = None


@dataclass(frozen=True, slots=True)
class TransportChunk:
    text: str = ""
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    finish_reason: str = ""
    model: str = ""
    raw: Any = None
    cached_input_tokens: int | None = None


@runtime_checkable
class ModelTransport(Protocol):
    async def generate(self, request: TransportRequest) -> TransportReply: ...


@runtime_checkable
class StreamingTransport(Protocol):
    def stream(self, request: TransportRequest) -> AsyncIterator[TransportChunk]: ...


@dataclass(frozen=True, slots=True)
class RegisteredTransport:
    name: str
    transport: Any
    local: bool = False
    models: frozenset[str] = frozenset()


class RouteDenied(LookupError):
    pass


class TransportRegistry:
    """Held privately by a QITO controller; exposes names and approval, never the transport objects."""

    def __init__(self) -> None:
        self._items: dict[str, RegisteredTransport] = {}
        self._lock = threading.Lock()
        self._closed = False

    def register(self, name: str, transport: Any, *, local: bool = False,
                 models: Iterable[str] = (), replace: bool = False) -> None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("transport name is required")
        if not callable(getattr(transport, "generate", None)) and not callable(getattr(transport, "stream", None)):
            raise TypeError("transport must implement generate() or stream()")
        with self._lock:
            if self._closed:
                raise RuntimeError("QITO transport registry is closed")
            if name in self._items and not replace:
                raise ValueError(f"transport {name!r} already registered")
            self._items[name] = RegisteredTransport(name, transport, bool(local), frozenset(models))

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._items)

    def approve(self, provider: str, model: str) -> RegisteredTransport:
        with self._lock:
            item = self._items.get(provider)
        if item is None:
            raise RouteDenied(f"provider {provider!r} has no QITO transport")
        if item.models and model not in item.models:
            raise RouteDenied(f"model {model!r} is not configured for provider {provider!r}")
        return item

    async def aclose(self) -> list[BaseException]:
        """Close each unique registered transport once and return all cleanup failures."""
        with self._lock:
            if self._closed:
                return []
            self._closed = True
            items = tuple(self._items.values())
            self._items.clear()

        failures: list[BaseException] = []
        seen: set[int] = set()
        for item in items:
            transport = item.transport
            identity = id(transport)
            if identity in seen:
                continue
            seen.add(identity)
            closer = getattr(transport, "aclose", None)
            if not callable(closer):
                closer = getattr(transport, "close", None)
            if not callable(closer):
                continue
            try:
                result = closer()
                if hasattr(result, "__await__"):
                    await result
            except BaseException as exc:  # cleanup must continue for remaining owned transports
                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                    raise
                failures.append(exc)
        return failures
