"""Canonical artifact bus (Step 3.1): raw tool output under artifacts/<tool>.json."""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BUS_DIR = "artifacts"
_NAME_RE = re.compile(r"[^a-z0-9._-]+")
_LOCK = threading.RLock()
_ALLOWED_UPSTREAM_STATUS = {"SUCCESS", "PARTIAL", "SKIPPED"}


class MissingUpstreamArtifactError(RuntimeError):
    def __init__(self, stage_id: str, reason: str) -> None:
        super().__init__(f"upstream stage {stage_id!r} contract not satisfied: {reason}")
        self.stage_id = stage_id


def canonical_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8", errors="replace")).hexdigest()


def safe_tool_name(name: str) -> str:
    cleaned = _NAME_RE.sub("_", str(name).lower()).strip("._-")
    return cleaned[:64] or "unknown"


class ArtifactBus:
    """One JSON file per tool/stage; each run or source file is one hashed entry."""

    def __init__(self, workspace) -> None:
        if workspace is None or not getattr(workspace, "scan_id", None):
            raise ValueError("an initialized scan workspace is required")
        self.workspace = workspace
        self.root = Path(workspace.scan_dir)

    def relative_path(self, tool: str) -> str:
        return f"{BUS_DIR}/{safe_tool_name(tool)}.json"

    def load(self, tool: str) -> dict[str, Any]:
        path = self.root / self.relative_path(tool)
        empty = {"schema_version": "1.0", "scan_id": self.workspace.scan_id,
                 "tool": safe_tool_name(tool), "entries": []}
        if path.is_symlink() or not path.is_file():
            return empty
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            os.replace(path, path.with_suffix(".corrupt"))
            return empty
        if not isinstance(data, dict) or data.get("scan_id") != self.workspace.scan_id:
            return empty
        if not isinstance(data.get("entries"), list):
            return empty
        return data

    def publish(self, tool: str, data: Any, *, kind: str, entry_id: str,
                **meta: Any) -> str:
        """Insert or replace one entry and return the bus file's relative path."""
        data = json.loads(json.dumps(data, default=str))
        relative = self.relative_path(tool)
        entry = {**meta, "entry_id": entry_id, "kind": kind,
                 "created_at": datetime.now(UTC).isoformat(),
                 "sha256": canonical_hash(data), "data": data}
        with _LOCK:
            payload = self.load(tool)
            payload["entries"] = [
                row for row in payload["entries"]
                if not isinstance(row, dict) or row.get("entry_id") != entry_id
            ] + [entry]
            target = self.workspace.write_json_atomic(relative, payload)
            os.chmod(target, 0o600)
        return relative

    def publish_stage_tool(
        self, stage_id: str, tool: str, envelope: dict[str, Any], *,
        invocation_id: str | None = None,
    ) -> str:
        """Persist an invocation envelope under its owning stage."""
        if not isinstance(envelope, dict):
            raise ValueError("tool envelope must be an object")
        path_fn = getattr(self.workspace, "stage_tool_path", None)
        relative = (
            path_fn(stage_id, tool)
            if callable(path_fn)
            else f"stages/{stage_id}/{safe_tool_name(tool)}.json"
        )
        payload = dict(envelope)
        for key, expected in (("scan_id", self.workspace.scan_id), ("stage_id", stage_id)):
            if key in payload and payload[key] != expected:
                raise ValueError(f"tool envelope {key} does not match its destination")
        payload.setdefault("schema_version", "1.0")
        payload["scan_id"] = self.workspace.scan_id
        payload["stage_id"] = stage_id
        payload["tool"] = safe_tool_name(tool)
        payload.setdefault("invocation_id", invocation_id or uuid.uuid4().hex)
        if payload.get("status") not in {"SUCCESS", "PARTIAL", "FAILED", "SKIPPED"}:
            raise ValueError("envelope status must be SUCCESS, PARTIAL, FAILED or SKIPPED")
        target = self.workspace.write_json_atomic(relative, payload)
        os.chmod(target, 0o600)
        return relative

    def write_stage_final_output(self, stage_id: str, final_output: dict[str, Any]) -> str:
        """Persist the validated summary for a completed stage."""
        if not isinstance(final_output, dict):
            raise ValueError("final_output must be an object")
        path_fn = getattr(self.workspace, "stage_final_output_path", None)
        relative = (
            path_fn(stage_id)
            if callable(path_fn)
            else f"stages/{stage_id}/final_output.json"
        )
        payload = dict(final_output)
        for key, expected in (("scan_id", self.workspace.scan_id), ("stage_id", stage_id)):
            if key in payload and payload[key] != expected:
                raise ValueError(f"final_output {key} does not match its destination")
        payload.setdefault("schema_version", "1.0")
        payload["scan_id"] = self.workspace.scan_id
        payload["stage_id"] = stage_id
        if payload.get("status") not in {"SUCCESS", "PARTIAL", "FAILED", "SKIPPED"}:
            raise ValueError("final_output status must be SUCCESS, PARTIAL, FAILED or SKIPPED")
        target = self.workspace.write_json_atomic(relative, payload)
        os.chmod(target, 0o600)
        return relative

    def read_stage_final_output(
        self, stage_id: str, *, required: bool = True,
    ) -> dict[str, Any] | None:
        """Read a validated numbered stage summary for this active scan."""
        relative = self.workspace.stage_final_output_path(stage_id)
        try:
            path = self.workspace.resolve_path(relative)
            if path.is_symlink() or not path.is_file():
                if required:
                    raise MissingUpstreamArtifactError(stage_id, "final_output.json not found")
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
        except MissingUpstreamArtifactError:
            raise
        except (OSError, ValueError) as exc:
            if required:
                raise MissingUpstreamArtifactError(stage_id, f"unreadable: {type(exc).__name__}") from None
            return None
        from security_analyzer.core.stage_registry import STAGE_DEFINITIONS

        definition_ids = {
            item.stage_id for item in STAGE_DEFINITIONS
            if item.final_output_dir and item.final_output_dir == relative.rsplit("/", 1)[0]
        }
        if (
            not isinstance(data, dict)
            or data.get("scan_id") != self.workspace.scan_id
            or data.get("stage_id") not in definition_ids
            or data.get("schema_version") != "1.0"
            or data.get("status") not in _ALLOWED_UPSTREAM_STATUS
        ):
            if required:
                raise MissingUpstreamArtifactError(stage_id, "invalid schema, identity, or status")
            return None
        return data

    def read_declared_upstream_outputs(self, stage_def) -> dict[str, dict[str, Any] | None]:
        """Read only the upstream contracts explicitly declared by this stage."""
        from security_analyzer.core.stage_registry import cross_stage_deps

        outputs = {
            dependency: self.read_stage_final_output(dependency, required=True)
            for dependency in cross_stage_deps(stage_def)
        }
        for dependency in cross_stage_deps(stage_def, optional=True):
            outputs[dependency] = self.read_stage_final_output(dependency, required=False)
        return outputs

    def lookup(self, tool: str, cache_key: str) -> dict[str, Any] | None:
        """Newest successful, integrity-checked entry for this cache key."""
        for entry in reversed(self.load(tool)["entries"]):
            if (isinstance(entry, dict) and entry.get("cache_key") == cache_key
                    and entry.get("status") == "succeeded"
                    and entry.get("sha256") == canonical_hash(entry.get("data"))):
                return entry
        return None

    def tools(self) -> list[str]:
        directory = self.root / BUS_DIR
        if not directory.is_dir():
            return []
        return sorted(p.stem for p in directory.glob("*.json")
                      if p.is_file() and not p.is_symlink() and not p.name.startswith("."))

    def dependency_edges(self) -> dict[str, list[str]]:
        """Tool -> declared upstream tools, read from entries' `depends_on` metadata."""
        edges: dict[str, list[str]] = {}
        for tool in self.tools():
            deps: set[str] = set()
            for entry in self.load(tool)["entries"]:
                if isinstance(entry, dict) and isinstance(entry.get("depends_on"), list):
                    deps.update(str(item) for item in entry["depends_on"])
            edges[tool] = sorted(deps)
        return edges

    def record_process(self, command: Any, result: Any) -> str | None:
        """Persist a redacted governed-process result and return its artifact reference."""
        from security_analyzer.runtime.tool_executor import redact_output

        argv = [str(part) for part in command]
        if not argv:
            return None
        argv_hash = canonical_hash(argv)
        if Path(argv[0]).name.lower() in {"john", "hashcat", "hydra"}:
            stdout = stderr = "[suppressed: credential-tool output is never persisted]"
        else:
            stdout = redact_output(str(result.stdout or ""))
            stderr = redact_output(str(result.stderr or ""))
        return self.publish(
            Path(argv[0]).name,
            {"stdout": stdout, "stderr": stderr},
            kind="process",
            entry_id=f"process-{argv_hash[:24]}-{canonical_hash(stdout)[:12]}",
            args_hash=argv_hash,
            status="succeeded" if result.returncode == 0 else "failed",
            exit_code=result.returncode,
            truncated=bool(result.output_truncated),
        )

    def sync_from_scan_state(self) -> list[str]:
        """Publish declared artifacts of every finished stage (idempotent)."""
        try:
            state = json.loads((self.root / "scan_state.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        stages = state.get("stages") if isinstance(state, dict) else None
        if not isinstance(stages, dict):
            return []
        published: list[str] = []
        for stage_id, row in stages.items():
            if not isinstance(row, dict) or row.get("status") not in {"SUCCESS", "PARTIAL"}:
                continue
            known = {e.get("entry_id"): e.get("sha256")
                     for e in self.load(stage_id)["entries"] if isinstance(e, dict)}
            sources = list(row.get("artifacts") or [])
            if stage_id == "api_js_intelligence":
                sources += ["intel/openapi.json", "intel/graphql.json", "intel/js_bundles.json"]
            for source in dict.fromkeys(map(str, sources)):
                candidate = self.root / source
                try:
                    path = candidate.resolve(strict=True)
                    path.relative_to(self.root.resolve())
                except (OSError, ValueError):
                    continue
                if not path.is_file():
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                try:
                    data: Any = json.loads(text)
                except ValueError:
                    data = text
                entry_id = f"stage:{source}"
                digest = canonical_hash(data)
                if known.get(entry_id) == digest:
                    continue
                published.append(self.publish(stage_id, data, kind="stage_artifact",
                                              entry_id=entry_id, source_path=source,
                                              status="succeeded"))
        return published


__all__ = ["ArtifactBus", "BUS_DIR", "canonical_hash", "safe_tool_name"]
