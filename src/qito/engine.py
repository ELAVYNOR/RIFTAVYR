"""QitoEngine: single entry point; wraps existing compaction/execution."""
from __future__ import annotations

import logging
import os
from contextvars import ContextVar
from dataclasses import replace as dataclass_replace
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterator

from .compression.evidence import EvidenceVault
from .contracts import OptimizedRequest, OptimizeRequest, TaskType
from .optimizer import QitoOptimizer
from .policies import QitoConfig
from .recovery.overflow import is_overflow
from .telemetry import QitoTelemetry

logger = logging.getLogger(__name__)


class QitoEngine:
    def __init__(self, config: QitoConfig | None = None) -> None:
        self.config = config or QitoConfig.from_env()
        self.vault = EvidenceVault(self.config.evidence_dir or None)
        self.optimizer = QitoOptimizer(self.config, self.vault)
        self.telemetry = QitoTelemetry(enabled=self.config.telemetry)

    def optimize(self, *, messages: list[dict[str, Any]], model: str, provider: str = "",
                 task_type: TaskType | str = TaskType.GENERAL, context: dict[str, str] | None = None,
                 evidence: dict[str, str] | None = None, instructions: str = "",
                 tools_text: str = "", focus: str = "",
                 mode: Any = None, retrieval_available: bool = False,
                 accounting_overhead: int = 0, record_telemetry: bool = True) -> OptimizedRequest:
        req = OptimizeRequest(messages=messages, model=model, provider=provider,
                              task_type=TaskType(task_type), context=context or {},
                              evidence=evidence or {}, instructions=instructions,
                              tools_text=tools_text, focus=focus,
                              retrieval_available=retrieval_available, accounting_overhead=accounting_overhead)
        optimizer = self.optimizer
        if mode is not None:
            from .contracts import QitoMode
            selected_mode = QitoMode(mode)
            if selected_mode is not self.config.mode:
                optimizer = QitoOptimizer(dataclass_replace(self.config, mode=selected_mode), self.vault)
        out = optimizer.optimize(req)
        if record_telemetry:
            self.record_optimization(out)
        return out

    def record_optimization(self, out: OptimizedRequest) -> None:
        self.telemetry.record_request(out.task_type.value, out.input_tokens, out.needs_compaction)
        self.telemetry.record_optimization(out.stats, out.original_tokens, out.input_tokens)

    @staticmethod
    def evidence_directory_for(workspace: Any) -> Path:
        """Return a scan-confined QITO evidence directory for a live workspace."""
        if workspace is None or not getattr(workspace, "scan_id", None):
            raise ValueError("QITO evidence requires an initialized scan workspace")
        resolver = getattr(workspace, "resolve_path", None)
        scan_dir = getattr(workspace, "scan_dir", None)
        if not callable(resolver) or scan_dir is None:
            raise TypeError("workspace must expose scan_id, scan_dir and resolve_path()")

        # WorkspaceManager.resolve_path enforces the scan root. Reject symlinked
        # components as an additional boundary for sensitive original evidence.
        root = Path(scan_dir).resolve()
        requested = Path(scan_dir) / "qito" / "evidence"
        current_requested = Path(scan_dir)
        for part in ("qito", "evidence"):
            current_requested = current_requested / part
            if current_requested.is_symlink():
                raise ValueError(f"QITO evidence path contains a symlink: {current_requested}")

        target = Path(resolver("qito/evidence"))
        target_abs = target.absolute()
        try:
            target_abs.relative_to(root)
        except ValueError as exc:
            raise ValueError("QITO evidence directory escapes the active scan") from exc

        current = root
        relative = target_abs.relative_to(root)
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError(f"QITO evidence path contains a symlink: {current}")
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(target, 0o700)
        return target

    @contextmanager
    def workspace_scope(self, workspace: Any) -> Iterator[Path | None]:
        """Persist any evidence externalized in this request under its scan workspace."""
        if workspace is None:
            yield None
            return
        directory = self.evidence_directory_for(workspace)
        with self.vault.use_directory(directory):
            yield directory

    def retrieve_evidence(self, ref: str, *, workspace: Any = None) -> str | None:
        """Retrieve and hash-verify evidence; workspace-bound reads are scan-isolated."""
        if workspace is None:
            return self.vault.get(ref)
        directory = self.evidence_directory_for(workspace)
        return self.vault.get(ref, directory=directory)

    def attach_artifact_store(self, directory: str | os.PathLike[str] | None = None,
                              sink: Callable[[str, str], None] | None = None) -> None:
        """Connect the existing artifact system so vaulted originals are persisted there."""
        self.vault.attach(directory, sink)

    def execute(self, optimized: OptimizedRequest,
                send: Callable[[OptimizedRequest], Any]) -> Any:
        """Run ``send`` with the optimized request; failures are recorded and re-raised."""
        try:
            return send(optimized)
        except Exception as exc:
            self.telemetry.record_failure()
            if is_overflow(exc):
                self.telemetry.record_compaction(False, forced=True)
            raise

    def execute_with_recovery(self, optimized: OptimizedRequest,
                              send: Callable[[OptimizedRequest], Any], *, max_retries: int = 2,
                              workspace: Any = None, retrieval_available: bool = False) -> Any:
        """Retry only context-overflow failures with bounded, integrity-checked compression."""
        from dataclasses import replace as _replace

        from .compression.semantic import compress_checked
        from .contracts import QitoMode
        from .provider_adapter import ProviderAdapter
        from .policies import policy_for

        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or not 0 <= max_retries <= 5:
            raise ValueError("max_retries must be an integer between 0 and 5")

        vault = self.vault if retrieval_available and getattr(workspace, "scan_id", None) else None
        current = optimized
        adapter = ProviderAdapter(current.model, current.provider)

        def variable_count(messages, context):
            return adapter.count_request_tokens(messages) + sum(adapter.count_tokens(v) for v in context.values())

        for attempt in range(max_retries + 1):
            try:
                return send(current)
            except Exception as exc:  # noqa: BLE001 - provider exceptions are heterogeneous
                if not is_overflow(exc) or attempt >= max_retries:
                    self.telemetry.record_failure()
                    raise

                self.telemetry.record_recovery()
                with self.workspace_scope(workspace):
                    changed_messages: list[dict[str, Any]] = []
                    latest = next((i for i in range(len(current.messages) - 1, -1, -1)
                                   if str(current.messages[i].get("role", "")).lower() == "user"), None)
                    for index, message in enumerate(current.messages):
                        role = str(message.get("role", "user")).lower()
                        content = message.get("content")
                        # Never rewrite system instructions, tool output, function
                        # calls, or multimodal payloads during overflow recovery.
                        if ((latest is not None and index >= latest) or role in {"system", "developer", "tool", "function"}
                                or message.get("tool_calls") or message.get("function_call")
                                or not isinstance(content, str)):
                            changed_messages.append(message)
                            continue
                        result = compress_checked(
                            content, QitoMode.AGGRESSIVE, vault,
                            validate_output=self.config.quality_checks,
                            count_tokens=adapter.count_tokens,
                        )
                        changed_messages.append(
                            {**message, "content": result.text} if not result.issues else message
                        )

                    changed_context: dict[str, str] = {}
                    for key, value in current.context.items():
                        result = compress_checked(
                            value, QitoMode.AGGRESSIVE, vault,
                            validate_output=self.config.quality_checks,
                            count_tokens=adapter.count_tokens,
                        )
                        changed_context[key] = result.text if not result.issues else value

                before = variable_count(current.messages, current.context)
                after = variable_count(changed_messages, changed_context)
                changed = changed_messages != current.messages or changed_context != current.context
                current = _replace(
                    current,
                    messages=changed_messages,
                    context=changed_context,
                    fallbacks=current.fallbacks + 1,
                    notes=[*current.notes, f"overflow recovery attempt {attempt + 1}"],
                )
                current.reconcile_counts(current.original_tokens, max(0, current.input_tokens - before + after),
                                         trigger_ratio=policy_for(current.mode).trigger_ratio)
                self.telemetry.record_compaction(changed, forced=True)
        raise RuntimeError("QITO overflow recovery exhausted without a provider result")

    async def compact_session(self, session: Any, *, model: str, instructions: str = "",
                              tools_text: str = "", force: bool = False,
                              compactor: Callable[..., Awaitable[bool]] | None = None) -> bool:
        """Central compaction path; delegates to existing ``maybe_compact``."""
        if compactor is None:
            from .adapters import get_compactor
            compactor = get_compactor()
            if compactor is None:
                raise RuntimeError("no session compactor registered with QITO adapters")
        from .governance import compaction_usage_scope

        try:
            with compaction_usage_scope():
                applied = bool(await compactor(session, model=model, instructions=instructions,
                                               tools_text=tools_text, force=force))
        except Exception:
            self.telemetry.record_failure()
            raise
        self.telemetry.record_compaction(applied, forced=force)
        return applied


_ENGINE: QitoEngine | None = None
_CTX_ENGINE: ContextVar[QitoEngine | None] = ContextVar("qito_engine", default=None)


def get_engine() -> QitoEngine:
    scoped = _CTX_ENGINE.get()
    if scoped is not None:
        return scoped
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = QitoEngine()
    return _ENGINE


@contextmanager
def use_engine(engine: QitoEngine) -> Iterator[QitoEngine]:
    """Bind an engine to the current thread/async context (per-application isolation)."""
    token = _CTX_ENGINE.set(engine)
    try:
        yield engine
    finally:
        _CTX_ENGINE.reset(token)


def reset_engine() -> None:
    global _ENGINE
    _ENGINE = None
