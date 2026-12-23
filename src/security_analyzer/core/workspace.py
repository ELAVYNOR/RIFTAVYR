from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from security_analyzer.core.exceptions import WorkspaceBoundaryError

# Human-readable, output-only per-stage TXT reports live here. Pipeline code must
# never read this directory: it is not a stage input, evidence source or contract.
FINAL_TXT_DIRNAME = "final_outputtxt"


class WorkspaceManager:
    """Enforces a single root ./output/<scan_id>/ boundary for all scan inputs and outputs."""

    SUBDIRS = (
        "inventory",
        "discovery",
        "browser",
        "browser/screenshots",
        "analysis",
        "verification",
        "reports",
        "logs",
        "stages",
    )

    def __init__(self, project_root: Path | None = None, output_root_name: str = "output") -> None:
        self.project_root = (project_root or Path.cwd()).resolve()
        configured_output = Path(output_root_name)
        if configured_output.is_absolute() or ".." in configured_output.parts:
            raise WorkspaceBoundaryError("output_root must be a relative path inside the project root")
        unresolved_output = self.project_root / configured_output
        probe = self.project_root
        for part in configured_output.parts:
            probe = probe / part
            if probe.is_symlink():
                raise WorkspaceBoundaryError("output_root path cannot contain symlinks")
        self.output_root = unresolved_output.resolve()
        try:
            self.output_root.relative_to(self.project_root)
        except ValueError as exc:
            raise WorkspaceBoundaryError("output_root must resolve inside the project root") from exc
        if self.output_root == self.project_root:
            raise WorkspaceBoundaryError("output_root must be a child of the project root")
        self.output_root.mkdir(parents=True, exist_ok=True)
        if self.output_root.is_symlink():
            raise WorkspaceBoundaryError("output_root cannot be a symlink")
        self.scan_id: str | None = None
        self.scan_dir: Path | None = None

    @staticmethod
    def generate_scan_id(target: str) -> str:
        cleaned = re.sub(r"^https?://", "", target.strip().lower())
        cleaned = re.sub(r"[^a-z0-9.-]+", "_", cleaned).strip("._-") or "target"
        cleaned = cleaned[:48]
        ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        suffix = uuid.uuid4().hex[:6]
        return f"{cleaned}_{ts}_{suffix}"

    def init_scan(self, target: str, scan_id: str | None = None) -> Path:
        chosen_id = scan_id or self.generate_scan_id(target)
        if not re.match(r"^[a-zA-Z0-9._-]+$", chosen_id):
            raise WorkspaceBoundaryError(f"Invalid scan_id format: {chosen_id!r}")

        requested_candidate = self.output_root / chosen_id
        if requested_candidate.is_symlink():
            raise WorkspaceBoundaryError("Scan workspace cannot be a symlink")
        candidate = requested_candidate.resolve()
        if candidate.parent != self.output_root:
            raise WorkspaceBoundaryError(f"Scan directory escapes output root: {candidate}")

        self.scan_id = chosen_id
        self.scan_dir = candidate
        self.scan_dir.mkdir(parents=True, exist_ok=True)
        for rel in self.SUBDIRS:
            (self.scan_dir / rel).mkdir(parents=True, exist_ok=True)
        self.init_scan_stage_dirs()
        return self.scan_dir

    def load_scan(self, scan_id: str) -> Path:
        if not re.match(r"^[a-zA-Z0-9._-]+$", scan_id):
            raise WorkspaceBoundaryError(f"Invalid scan_id format: {scan_id!r}")

        requested_candidate = self.output_root / scan_id
        if requested_candidate.is_symlink():
            raise WorkspaceBoundaryError("Scan workspace cannot be a symlink")
        candidate = requested_candidate.resolve()
        if candidate.parent != self.output_root or not candidate.is_dir():
            raise WorkspaceBoundaryError(f"Scan workspace does not exist inside {self.output_root}: {scan_id}")

        self.scan_id = scan_id
        self.scan_dir = candidate
        for rel in self.SUBDIRS:
            (self.scan_dir / rel).mkdir(parents=True, exist_ok=True)
        self.init_scan_stage_dirs()
        return self.scan_dir

    def resolve_path(self, relative_path: str | Path) -> Path:
        """Resolve a path strictly inside ./output/<scan_id>/."""
        if self.scan_dir is None:
            raise WorkspaceBoundaryError("WorkspaceManager has no active scan_dir initialized.")

        rel = Path(relative_path)
        if rel.is_absolute():
            resolved = rel.resolve()
        else:
            resolved = (self.scan_dir / rel).resolve()

        try:
            resolved.relative_to(self.scan_dir)
        except ValueError as exc:
            raise WorkspaceBoundaryError(
                f"Blocked access outside active scan workspace ({self.scan_dir}): {resolved}"
            ) from exc

        return resolved

    _STAGE_DIR_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

    def stage_dir(self, stage_id: str) -> Path:
        """Create and return a validated stage-owned output directory."""
        if not isinstance(stage_id, str) or not self._STAGE_DIR_RE.fullmatch(stage_id):
            raise WorkspaceBoundaryError(f"Invalid stage_id for stage directory: {stage_id!r}")
        if self.scan_dir is None:
            raise WorkspaceBoundaryError("WorkspaceManager has no active scan_dir initialized.")
        stages_root = self.scan_dir / "stages"
        if stages_root.is_symlink():
            raise WorkspaceBoundaryError("Stage output root cannot be a symlink")
        requested = stages_root / stage_id
        if requested.is_symlink():
            raise WorkspaceBoundaryError("Stage output directory cannot be a symlink")
        path = self.resolve_path(f"stages/{stage_id}")
        path.mkdir(parents=True, exist_ok=True)
        return path

    def stage_output_dir(self, stage_id: str) -> Path:
        """Resolve the numbered Step 3 stage directory, retaining legacy fallback."""
        if not self._STAGE_DIR_RE.fullmatch(stage_id):
            raise WorkspaceBoundaryError(f"Invalid stage_id for stage output: {stage_id!r}")
        if self.scan_dir is None:
            raise WorkspaceBoundaryError("WorkspaceManager has no active scan_dir initialized.")
        from security_analyzer.core.stage_registry import STAGE_DEFINITIONS

        definition = next((item for item in STAGE_DEFINITIONS if item.stage_id == stage_id), None)
        relative = definition.final_output_dir if definition and definition.final_output_dir else f"stages/{stage_id}"
        stages_root = self.scan_dir / "stages"
        if stages_root.is_symlink():
            raise WorkspaceBoundaryError("Stage output root cannot be a symlink")
        candidate = self.scan_dir / relative
        if candidate.is_symlink():
            raise WorkspaceBoundaryError("Numbered stage output directory cannot be a symlink")
        path = self.resolve_path(relative)
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path, 0o700)
        return path

    def init_scan_stage_dirs(self) -> None:
        """Pre-create the authoritative numbered stage directories for this scan."""
        from security_analyzer.core.stage_registry import STAGE_DEFINITIONS

        stage_ids = sorted({item.stage_id for item in STAGE_DEFINITIONS if item.final_output_dir})
        for stage_id in stage_ids:
            self.stage_output_dir(stage_id)

    def stage_tool_path(self, stage_id: str, tool: str) -> str:
        scan_dir = cast(Path, self.scan_dir)
        from security_analyzer.runtime.artifact_bus import safe_tool_name

        directory = self.stage_output_dir(stage_id)
        relative = f"{directory.relative_to(scan_dir).as_posix()}/{safe_tool_name(tool)}.json"
        if (scan_dir / relative).is_symlink():
            raise WorkspaceBoundaryError("Stage tool output cannot be a symlink")
        return relative

    def stage_final_output_path(self, stage_id: str) -> str:
        scan_dir = cast(Path, self.scan_dir)
        directory = self.stage_output_dir(stage_id)
        relative = f"{directory.relative_to(scan_dir).as_posix()}/final_output.json"
        if (scan_dir / relative).is_symlink():
            raise WorkspaceBoundaryError("Stage final output cannot be a symlink")
        return relative

    @property
    def state_file(self) -> Path:
        return self.resolve_path("scan_state.json")

    @property
    def target_snapshot_file(self) -> Path:
        return self.resolve_path("target_snapshot.json")

    @property
    def coverage_file(self) -> Path:
        return self.resolve_path("coverage_summary.json")

    @property
    def execution_log_file(self) -> Path:
        return self.resolve_path("logs/execution.jsonl")

    def write_json_atomic(self, relative_path: str | Path, payload: dict[str, Any]) -> Path:
        target = self.resolve_path(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        encoder = json.JSONEncoder(indent=2, sort_keys=True)

        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                for chunk in encoder.iterencode(payload):
                    handle.write(chunk)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
        return target

    def write_text_atomic(self, relative_path: str | Path, content: str) -> Path:
        target = self.resolve_path(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)

        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
        return target

    def is_final_txt_path(self, relative_path: str | Path) -> bool:
        """True when the path points inside the output-only TXT report directory."""
        scan_dir = cast(Path, self.scan_dir)
        target = self.resolve_path(relative_path)
        try:
            return target.relative_to(scan_dir / FINAL_TXT_DIRNAME) is not None
        except ValueError:
            return False

    def read_json(self, relative_path: str | Path) -> dict[str, Any]:
        if self.is_final_txt_path(relative_path):
            raise WorkspaceBoundaryError(
                f"{FINAL_TXT_DIRNAME}/ is an output-only report directory and cannot be read as pipeline input"
            )
        target = self.resolve_path(relative_path)
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise WorkspaceBoundaryError(f"Expected JSON object in {target}, got {type(data).__name__}")
        return data


    _DISPOSABLE_PREFIXES = (("tmp",), ("agent_runtime", "tmp"))

    def _validate_disposable_relative(self, relative_path: str | Path) -> str:
        """Validate a scan-local disposable path without following its final component."""
        scan_dir = cast(Path, self.scan_dir)
        raw = str(relative_path).replace("\\", "/")
        parts = tuple(part for part in raw.split("/") if part)
        if not raw or raw.startswith("/") or any(part in {".", ".."} for part in parts):
            raise WorkspaceBoundaryError("Disposable path must be a normalized scan-relative path")
        normalized = "/".join(parts)
        if not any(len(parts) > len(prefix) and parts[:len(prefix)] == prefix
                   for prefix in self._DISPOSABLE_PREFIXES):
            raise WorkspaceBoundaryError("Disposable path must be below tmp/ or agent_runtime/tmp/")
        current = scan_dir
        for part in parts[:-1]:
            current = current / part
            if current.is_symlink():
                raise WorkspaceBoundaryError("Disposable path cannot contain symlinked parents")
        candidate = scan_dir.joinpath(*parts)
        try:
            candidate.parent.resolve(strict=False).relative_to(scan_dir.resolve(strict=True))
        except ValueError as exc:
            raise WorkspaceBoundaryError("Disposable path escapes the scan workspace") from exc
        if candidate.is_symlink():
            raise WorkspaceBoundaryError("Disposable path cannot be a symlink")
        return normalized

    def register_disposable_path(self, stage_id: str, relative_path: str | Path) -> None:
        """Persist explicit ownership of one disposable path for a single stage."""
        if not stage_id or not re.fullmatch(r"[a-zA-Z0-9._-]+", stage_id):
            raise WorkspaceBoundaryError("Invalid stage_id for disposable path registration")
        normalized = self._validate_disposable_relative(relative_path)
        manifest_path = "meta/disposable_paths.json"
        try:
            manifest = self.read_json(manifest_path)
        except FileNotFoundError:
            manifest = {"schema_version": 1, "scan_id": self.scan_id, "stages": {}}
        if manifest.get("scan_id") != self.scan_id or not isinstance(manifest.get("stages"), dict):
            raise WorkspaceBoundaryError("Disposable path manifest is invalid or belongs to another scan")
        stage_paths = manifest["stages"].setdefault(stage_id, [])
        if not isinstance(stage_paths, list):
            raise WorkspaceBoundaryError("Disposable path stage entry is invalid")
        if normalized not in stage_paths:
            stage_paths.append(normalized)
            stage_paths.sort()
            self.write_json_atomic(manifest_path, manifest)

    def disposable_paths(self, stage_id: str) -> list[str]:
        """Return the validated disposable paths registered to this stage."""
        try:
            manifest = self.read_json("meta/disposable_paths.json")
        except FileNotFoundError:
            return []
        if manifest.get("scan_id") != self.scan_id or not isinstance(manifest.get("stages"), dict):
            raise WorkspaceBoundaryError("Disposable path manifest is invalid or belongs to another scan")
        paths = manifest["stages"].get(stage_id, [])
        if not isinstance(paths, list):
            raise WorkspaceBoundaryError("Disposable path stage entry is invalid")
        return [self._validate_disposable_relative(value) for value in paths]

    def clear_disposable_paths(self, stage_id: str) -> None:
        """Clear ownership only after the final commit has been verified."""
        try:
            manifest = self.read_json("meta/disposable_paths.json")
        except FileNotFoundError:
            return
        if manifest.get("scan_id") != self.scan_id or not isinstance(manifest.get("stages"), dict):
            raise WorkspaceBoundaryError("Disposable path manifest is invalid or belongs to another scan")
        manifest["stages"].pop(stage_id, None)
        self.write_json_atomic("meta/disposable_paths.json", manifest)

    def append_jsonl(self, relative_path: str | Path, record: dict[str, Any]) -> None:
        target = self.resolve_path(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, sort_keys=True) + "\n"
        with target.open("a", encoding="utf-8") as handle:
            handle.write(line)

    def verify_artifact_hashes(self, expected: dict[str, str]) -> list[dict[str, str]]:
        """Report missing or SHA-256-mismatched artifacts (path -> expected digest)."""
        problems = []
        for rel, digest in sorted(expected.items()):
            path = self.resolve_path(rel)
            if path.is_symlink() or not path.is_file():
                problems.append({"path": str(rel), "problem": "missing"})
            elif digest and self.file_sha256(rel) != digest:
                problems.append({"path": str(rel), "problem": "sha256_mismatch"})
        return problems

    def file_sha256(self, relative_path: str | Path) -> str:
        target = self.resolve_path(relative_path)
        digest = hashlib.sha256()
        with target.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
