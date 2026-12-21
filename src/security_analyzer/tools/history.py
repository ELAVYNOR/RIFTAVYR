"""Privacy-minimized, append-only tool execution history."""

from __future__ import annotations
import logging

from datetime import UTC, datetime
from urllib.parse import urlsplit


class ToolExecutionHistory:
    def __init__(self, workspace=None, *, relative_path: str = "agent_runtime/tool_history.jsonl") -> None:
        self.workspace = workspace
        self.relative_path = relative_path
        self._memory: list[dict] = []

    @staticmethod
    def _origin(target: str) -> str:
        try:
            parsed = urlsplit(target)
            if parsed.scheme and parsed.hostname:
                host = parsed.hostname.lower()
                port = parsed.port
                default = (parsed.scheme == "https" and port in (None, 443)) or (
                    parsed.scheme == "http" and port in (None, 80)
                )
                return f"{parsed.scheme.lower()}://{host}" + ("" if default else f":{port}")
        except ValueError:
            pass
        return "[invalid-target]"

    def record(
        self, *, scan_id: str, agent_id: str, role: str, tool_name: str,
        invocation_id: str, target: str, risk: str, status: str,
        duration_sec: float, error_code: str | None = None,
        argument_names: tuple[str, ...] = (), attempts: int = 1,
    ) -> None:
        event = {
            "timestamp": datetime.now(UTC).isoformat(),
            "scan_id": scan_id,
            "agent_id": agent_id,
            "role": role,
            "tool_name": tool_name,
            "invocation_id": invocation_id,
            "target_origin": self._origin(target),
            "risk": risk,
            "status": status,
            "duration_sec": round(max(0.0, duration_sec), 6),
            "attempts": max(1, int(attempts)),
            "error_code": error_code,
            "argument_names": sorted(argument_names),
        }
        self._memory.append(event)
        if len(self._memory) > 2_000:
            del self._memory[: len(self._memory) - 2_000]
        if self.workspace is not None:
            try:
                self.workspace.append_jsonl(self.relative_path, event)
            except Exception:
                # History persistence is best-effort and must never alter tool outcome.
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)

    def snapshot(self) -> tuple[dict, ...]:
        return tuple(dict(item) for item in self._memory)
