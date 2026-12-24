"""Narrow bridge from a finished scan to RIFTAVYR Evolution.

The scan process only starts a worker and tells it when the scan ended. The worker
reads finalized artifacts from the scan directory and writes only under
``<project root>/QR upgradation``. It never contacts the target.

One-time operator step (snapshots the engine, builds raee-loop, locks protected files):
    python -m security_analyzer.integrations.riftavyr_evolution setup
"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

import yaml

from security_analyzer import __version__
from security_analyzer.core.config_paths import config_dir
from security_analyzer.core.exceptions import ConfigurationError
from security_analyzer.core.workspace import WorkspaceManager
from security_analyzer.runtime.final_commit import verify_stage_commit
from security_analyzer.utils.native_lock import lock_fd

LOG = logging.getLogger("riftavyr.evolution")
ARTIFACT_DIR = "QR upgradation"
SECTION = "riftavyr_evolution"
MODULE = "security_analyzer.integrations.riftavyr_evolution"
START_STAGE = "http_probing"  # first stage that has fetched the target
VERIFY_STAGE = "evidence_verification"
VERIFIED_ARTIFACT = "verification/verified_findings.json"
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_INBOX_BYTES = 1 << 20  # python/loop_worker.py rejects larger inbox files
READY_TIMEOUT_SEC = 30
SAFE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,96}$")
SNAPSHOT_DIRS = ("python", "contracts", "benchmarks", "internal", "knowledge", "cmd")


def snapshot_files(source: Path) -> list[str]:
    names = ["go.mod", "go.sum"]
    names += sorted(p.name for p in source.glob("*.go") if not p.name.endswith("_test.go"))
    names += ["config/ai.json"]
    return [name for name in names if (source / name).is_file()]

STATE_DIRS = ("artifacts", "logs", "proposals", "reports", "state/inbox/truth", "candidates",
              "approvals", "releases", "workspaces", "provenance", "queue", "bin", "config")

# key: (default, minimum, maximum)
LIMITS = {
    "shutdown_wait_sec": (120, 5, 900),
    "max_cycles_per_day": (24, 1, 1000),
    "max_candidates_per_cycle": (4, 1, 32),
    "max_disk_mb": (512, 16, 1 << 20),
    "max_cpu_seconds": (120, 1, 3600),
    "max_memory_mb": (1024, 128, 1 << 16),
}


class Disabled(Exception):
    """Evolution must not run; the message is the operator-facing reason."""


class _StrictLoader(yaml.SafeLoader):
    pass


_StrictLoader.yaml_constructors = yaml.SafeLoader.yaml_constructors.copy()


def _no_duplicates(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    loader.flatten_mapping(node)
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            if key in seen:
                raise yaml.YAMLError(f"duplicate key {key!r}")
            seen.add(key)
        except TypeError as exc:
            raise yaml.YAMLError("unhashable mapping key") from exc
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def project_root(preferred: Path | None = None) -> Path:
    override = os.environ.get("RIFTAVYR_PROJECT_ROOT", "").strip()
    if override:
        candidates = [Path(override)]
    elif preferred is not None:
        candidates = [preferred]
    else:
        candidates = [Path(__file__).resolve().parents[3], config_dir().parent]
    for candidate in candidates:
        root = candidate.resolve()
        if (root / "src/riftavyr_evolution/python/loop_worker.py").is_file() and (root / "config/settings.yaml").is_file():
            return root
    raise Disabled("project root with config/settings.yaml and src/riftavyr_evolution not found")


def load_config(root: Path) -> dict[str, Any]:
    """Read only <root>/config/settings.yaml. Anything invalid disables Evolution."""
    try:
        document = yaml.load((root / "config/settings.yaml").read_text(encoding="utf-8"), Loader=_StrictLoader)  # noqa: S506
        section = document.get(SECTION)
    except (OSError, yaml.YAMLError, AttributeError, TypeError) as exc:
        raise Disabled(f"config/settings.yaml unreadable ({type(exc).__name__})") from exc
    if section is None:
        raise Disabled(f"no '{SECTION}' section in config/settings.yaml")
    if not isinstance(section, dict):
        raise Disabled(f"'{SECTION}' must be a mapping")
    required = section.get("required", False) is True
    cfg: dict[str, Any] = {"required": required}
    try:
        unknown = set(section) - set(LIMITS) - {"enabled", "required", "autonomy_mode", "artifact_dir"}
        if unknown:
            raise Disabled(f"unknown setting(s): {', '.join(sorted(map(str, unknown)))}")
        for key in ("enabled", "required"):
            if not isinstance(section.get(key, False), bool):
                raise Disabled(f"{key} must be true or false")
        if not section.get("enabled", False):
            raise Disabled("disabled in config/settings.yaml")
        # YAML 1.1 reads a bare `off` as False.
        mode = section.get("autonomy_mode", "review")
        mode = "off" if mode is False else mode
        if mode not in ("off", "review"):
            raise Disabled("autonomy_mode must be off or review")
        if section.get("artifact_dir", ARTIFACT_DIR) != ARTIFACT_DIR:
            raise Disabled(f"artifact_dir must be '{ARTIFACT_DIR}'")
        cfg["autonomy_mode"] = mode
        for key, (default, low, high) in LIMITS.items():
            value = section.get(key, default)
            if type(value) is not int or not low <= value <= high:
                raise Disabled(f"{key} must be an integer in [{low}, {high}]")
            cfg[key] = value
    except Disabled as exc:
        exc.required = required
        raise
    return cfg


def generated_configs(source: Path, root: Path, cfg: dict[str, Any]) -> dict[str, str]:
    """Derive safe engine configs while preserving the explicit target allowlist."""
    continuous = json.loads((source / "config/continuous.json").read_text(encoding="utf-8"))
    continuous["max_cycles_per_day"] = cfg["max_cycles_per_day"]
    continuous["scan_targets"] = False
    bridge = json.loads((source / "config/bridge.json").read_text(encoding="utf-8"))
    allowed = bridge.get("allowed_targets", [])
    if not isinstance(allowed, list) or any(not isinstance(item, str) or not item for item in allowed):
        raise ValueError("bridge allowed_targets must be a list of non-empty strings")
    bridge["analyzer_dir"] = str(root)
    bridge["scan_command"] = ["python3", "-m", "security_analyzer", "scan", "--ui", "off", "--target"]
    return {
        "config/continuous.json": json.dumps(continuous, indent=2, sort_keys=True) + "\n",
        "config/bridge.json": json.dumps(bridge, indent=2, sort_keys=True) + "\n",
    }


def effective_config(root: Path) -> dict[str, Any]:
    cfg = load_config(root)
    art = artifact_root(root)
    return {"settings": cfg, "snapshot_problem": snapshot_problem(root, art, cfg)}


def render_engine_settings(cfg: dict[str, Any]) -> str:
    """Derive the engine's settings.yml from the root section. Gate floors are fixed."""
    lines = [
        "# Generated from config/settings.yaml (riftavyr_evolution). Do not edit.",
        f"autonomy_mode: {cfg['autonomy_mode']}",
        "executable_code_promotion: false",
        "allowed_directories: [artifacts, benchmarks, contracts, knowledge, logs, proposals, python, reports, state]",
        "allowed_tools: [python3]",
        *[f"{key}: {cfg[key]}" for key in LIMITS if key != "shutdown_wait_sec"],
        "min_recall_gain: 0.02",
        "precision_floor: 0.90",
        "max_false_positive_rate: 0.05",
        "regression_window: 40",
        "cooldown_cycles: 10",
        "interval_seconds: 3600",
        "kill_switch_file: state/KILL",
    ]
    return "\n".join(lines) + "\n"


def artifact_root(root: Path) -> Path:
    art = root / ARTIFACT_DIR
    try:
        art.mkdir(mode=0o700, exist_ok=True)
        if art.is_symlink() or art.resolve().parent != root.resolve():
            raise Disabled(f"'{ARTIFACT_DIR}' must be a real directory inside the project root")
        for name in STATE_DIRS:
            current = art
            for part in Path(name).parts:
                current = current / part
                if current.is_symlink():
                    raise Disabled(f"'{current.relative_to(root)}' must not be a symlink")
                current.mkdir(mode=0o700, exist_ok=True)
                if not current.is_dir() or not current.resolve().is_relative_to(art.resolve()):
                    raise Disabled(f"'{current.relative_to(root)}' must remain inside '{ARTIFACT_DIR}'")
        if not os.access(art / "queue", os.W_OK):
            raise PermissionError
    except Disabled:
        raise
    except OSError as exc:
        raise Disabled(f"'{ARTIFACT_DIR}' is not writable") from exc
    return art


def _files(base: Path) -> dict[str, Path]:
    return {
        str(path.relative_to(base)): path
        for path in base.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }


def snapshot_problem(root: Path, art: Path, cfg: dict[str, Any]) -> str:
    """Return why the engine snapshot cannot be used, or '' when it matches the sources."""
    source = root / "src/riftavyr_evolution"
    if not (art / "state/protected.json").is_file():
        return "setup has not been run"
    for name in SNAPSHOT_DIRS:
        expected, actual = _files(source / name), _files(art / name)
        if expected.keys() != actual.keys() or any(
            expected[key].read_bytes() != actual[key].read_bytes() for key in expected
        ):
            return f"engine snapshot '{name}' is stale; run setup again"
    for name in snapshot_files(source):
        target = art / name
        if not target.is_file() or target.read_bytes() != (source / name).read_bytes():
            return f"engine snapshot '{name}' is stale; run setup again"
    for name, text in generated_configs(source, root, cfg).items():
        target = art / name
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            return f"generated '{name}' differs from config/settings.yaml; run setup again"
    if (source / "config/settings.py").read_bytes() != (art / "config/settings.py").read_bytes():
        return "engine snapshot 'config/settings.py' is stale; run setup again"
    settings = art / "config/settings.yml"
    if not settings.is_file() or settings.read_text(encoding="utf-8") != render_engine_settings(cfg):
        return "Evolution settings changed; run setup again"
    return ""


def unified_binary(art: Path) -> str | None:
    built = art / "bin/riftavyr-evolution"
    if built.is_symlink():
        return None
    return str(built) if built.is_file() else shutil.which("riftavyr-evolution")


def run_lifecycle(binary: str, art: Path, inbox: Path, timeout: int) -> list[dict[str, Any]]:
    steps = [
        ["dataset-import", "-src", str(inbox)],
        ["run"],
        ["evolve"],
        ["continuous", "-src", str(inbox), "-no-scan-targets"],
    ]
    results = []
    for step in steps:
        proc = subprocess.run([binary, step[0], "-root", str(art), *step[1:]], capture_output=True, text=True, timeout=timeout)
        results.append({"command": step[0], "exit_code": proc.returncode, "tail": (proc.stderr or proc.stdout)[-500:]})
        if proc.returncode != 0:
            break
    return results


def loop_binary(art: Path) -> str | None:
    built = art / "bin/raee-loop"
    if built.is_symlink():
        return None
    return str(built) if built.is_file() else shutil.which("raee-loop")


def setup() -> int:
    root = project_root()
    cfg = load_config(root)
    art = artifact_root(root)
    source = root / "src/riftavyr_evolution"
    for name in SNAPSHOT_DIRS:
        shutil.rmtree(art / name, ignore_errors=True)
        shutil.copytree(source / name, art / name, ignore=shutil.ignore_patterns("__pycache__"))
    (art / "config").mkdir(exist_ok=True)
    for name, text in generated_configs(source, root, cfg).items():
        (art / name).write_text(text, encoding="utf-8")
    shutil.copyfile(source / "config/settings.py", art / "config/settings.py")
    (art / "config/settings.yml").write_text(render_engine_settings(cfg), encoding="utf-8")
    for name in snapshot_files(source):
        target = art / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, target)
    if shutil.which("go"):
        subprocess.run(["go", "build", "-o", str(art / "bin/riftavyr-evolution"), "."], cwd=source, check=True)
        subprocess.run(["go", "build", "-o", str(art / "bin/raee-guard"), "./cmd/raee-guard"], cwd=source, check=True)
        subprocess.run(["go", "build", "-o", str(art / "bin/raee-loop"), "./cmd/raee-loop"], cwd=source, check=True)
    binary = loop_binary(art)
    if not binary:
        print("raee-loop is unavailable (install Go and run setup again); evidence collection only.")
        return 1
    subprocess.run([binary, "-root", str(art), "lock"], check=True)
    print(f"RIFTAVYR Evolution is set up in {art}")
    return 0


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def _read_artifact(workspace: WorkspaceManager, relative: str) -> dict[str, Any]:
    scan_dir = workspace.scan_dir
    candidate = Path(relative)
    if scan_dir is None or candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError(f"{relative} is not a scan-relative path")
    root = scan_dir.resolve()
    path = root / candidate
    current = root
    for part in candidate.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"{relative} is a symlink")
    if not path.resolve().is_relative_to(root):
        raise ValueError(f"{relative} escapes the scan directory")
    if path.stat().st_size > MAX_ARTIFACT_BYTES:
        raise ValueError(f"{relative} is too large")
    return workspace.read_json(relative)


def _timestamp(value: Any) -> str:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        parsed = datetime.now(UTC)
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def to_scan_result(root: Path, workspace: WorkspaceManager, state: dict[str, Any],
                   verified: dict[str, Any], target_id: str) -> dict[str, Any]:
    """Map analyzer artifacts onto Evolution's existing scan-result-v1 contract."""
    engine_python = str(root / "src/riftavyr_evolution/python")
    if engine_python not in sys.path:
        sys.path.append(engine_python)
    from ingest.result_ingestor import normalize_scan_result
    from ingest.taxonomy import CLASSES, canonical_class

    try:
        inventory = _read_artifact(workspace, "inventory/unified_endpoints.json").get("endpoints") or []
    except (OSError, ValueError):
        inventory = []
    endpoints = {e.get("endpoint_id"): e for e in inventory if isinstance(e, dict)}
    statuses = {"SUCCESS": "ok", "SKIPPED": "skipped"}
    stages = [
        {"stage_id": stage_id, "status": statuses.get(str(entry.get("status")), "error"),
         "duration_ms": min(3_600_000.0, max(0.0, float(entry.get("duration_sec") or 0) * 1000))}
        for stage_id, entry in (state.get("stages") or {}).items()
    ]
    findings = []
    for item in verified.get("findings") or []:
        if item.get("verdict") not in ("CONFIRMED", "LIKELY"):
            continue
        meta = item.get("metadata") or {}
        endpoint = endpoints.get(item.get("endpoint_id")) or {}
        url = str(meta.get("url") or endpoint.get("url") or "")
        location = (urlsplit(url).path or "/") if url else str(item.get("endpoint_id") or "unknown")
        method = str(endpoint.get("method") or "").upper()
        category = str(item.get("category") or "other")[:96]
        known = CLASSES.get(canonical_class(category), {})
        cwe = str(meta.get("cwe") or "")
        confidence = float(item.get("confidence") or 0)
        finding = {
            "finding_id": str(item.get("finding_id")),
            "vuln_class": category,
            "cwe": cwe if re.fullmatch(r"CWE-\d{1,5}", cwe) else str(known.get("cwe", "CWE-0")),
            "owasp": str(known.get("owasp", "unmapped")),
            "severity": str(item.get("severity") or "info").lower(),
            "confidence": min(1.0, max(0.0, confidence / 100 if confidence > 1 else confidence)),
            "location": {"endpoint": f"{method} {location}".strip()[:512]},
            # References only: raw target content never enters Evolution.
            "evidence": ("verdict=" + item["verdict"] + " evidence_ids="
                         + ",".join(map(str, item.get("evidence_ids") or [])))[:2000],
            "stage_id": str(item.get("stage_id") or VERIFY_STAGE),
            "duration_ms": 0,
        }
        if meta.get("parameter"):
            finding["location"]["parameter"] = str(meta["parameter"])[:128]
        findings.append(finding)
    document = {
        "schema_version": "scan-result-v1",
        "run_id": workspace.scan_id,
        "timestamp": _timestamp(state.get("updated_at")),
        "target_id": target_id,
        "analyzer_version": __version__,
        "stages": stages,
        "findings": findings,
    }
    normalize_scan_result(document)  # raises on any contract violation
    return document


def ingest(root: Path, art: Path, job: dict[str, Any]) -> dict[str, Any]:
    """Validate one finished scan, record provenance, and queue it for learning if verified."""
    requested = Path(job["scan_dir"])
    if requested.is_symlink() or not SAFE_ID.match(requested.name):
        raise ValueError("unsafe scan directory")
    workspace = WorkspaceManager(project_root=requested.parent.parent, output_root_name=requested.parent.name)
    workspace.load_scan(requested.name)
    state = _read_artifact(workspace, "scan_state.json")
    if state.get("scan_id") != workspace.scan_id:
        raise ValueError("scan_state.json belongs to another scan")
    target = urlsplit(str(state.get("target") or ""))
    if not target.hostname:
        raise ValueError("scan target is missing")
    netloc = target.hostname + (f":{target.port}" if target.port else "")
    target_id = re.sub(r"[^A-Za-z0-9_.-]", "_", netloc)[:96]

    reasons = []
    if job.get("event") != "completed":
        reasons.append("scan was interrupted")
    if state.get("cancelled"):
        reasons.append("scan was cancelled")
    if state.get("overall_status") != "SUCCESS":
        reasons.append(f"overall_status is {state.get('overall_status')}")
    verified: dict[str, Any] = {}
    artifacts = []
    receipt = None
    if (state.get("stages") or {}).get(VERIFY_STAGE, {}).get("status") == "SUCCESS":
        verified = _read_artifact(workspace, VERIFIED_ARTIFACT)
        receipt = verify_stage_commit(workspace, VERIFY_STAGE)
    if receipt and VERIFIED_ARTIFACT in receipt.get("artifact_hashes", {}):
        artifacts.append({"path": VERIFIED_ARTIFACT, "sha256": receipt["artifact_hashes"][VERIFIED_ARTIFACT]})
    else:
        reasons.append("no verified evidence_verification commit")

    record = {
        "scan_id": workspace.scan_id,
        "scan_dir": str(workspace.scan_dir),
        "target": f"{target.scheme}://{netloc}",
        "target_id": target_id,
        "overall_status": state.get("overall_status"),
        "exit_code": job.get("exit_code"),
        "scan_updated_at": state.get("updated_at"),
        "ingested_at": datetime.now(UTC).isoformat(),
        "artifacts": artifacts,
        "evidence_ids": sorted({str(e) for f in verified.get("findings") or [] for e in f.get("evidence_ids") or []}),
        "verified": not reasons,
        "reasons": reasons,
    }
    if not reasons:
        document = to_scan_result(root, workspace, state, verified, target_id)
        if len(json.dumps(document, indent=2).encode()) >= MAX_INBOX_BYTES:
            record.update(verified=False, reasons=["result exceeds the 1 MiB inbox limit"])
        else:
            _write_json(art / "state/inbox" / f"{workspace.scan_id}.json", document)
    _write_json(art / "provenance" / f"{workspace.scan_id}.json", record)
    return record


def _lock(path: Path, *, blocking: bool = False) -> Any:
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    handle = os.fdopen(descriptor, "a+")
    try:
        lock_fd(handle.fileno(), blocking=blocking)
    except OSError:
        handle.close()
        return None
    return handle


def _process(root: Path, art: Path, cfg: dict[str, Any], job_path: Path) -> None:
    try:
        job = json.loads(job_path.read_text(encoding="utf-8"))
        record = ingest(root, art, job)
        LOG.info("ingested %s verified=%s %s", record["scan_id"], record["verified"], record["reasons"])
        problem = snapshot_problem(root, art, cfg) if record["verified"] else ""
        binary = unified_binary(art)
        if record["verified"] and (problem or not binary):
            LOG.warning("evolution cycle skipped: %s", problem or "riftavyr-evolution not found")
        elif record["verified"]:
            steps = run_lifecycle(binary, art, art / "state" / "inbox", cfg["max_cpu_seconds"] * 3)
            LOG.info("lifecycle %s", json.dumps(steps))
    except Exception:  # noqa: BLE001 - one bad scan must not block the queue
        LOG.exception("job %s rejected", job_path.name)
        os.replace(job_path, job_path.with_suffix(".failed"))
        return
    job_path.unlink(missing_ok=True)


def worker(scan_dir: str) -> int:
    try:
        root = project_root()
        cfg = load_config(root)
        art = artifact_root(root)
        scan_id = Path(scan_dir).name
        if not SAFE_ID.match(scan_id):
            raise Disabled("invalid scan id")
        own_lock = _lock(art / "queue" / f"{scan_id}.lock")
        if own_lock is None:
            raise Disabled("a worker is already handling this scan")
        if (art / "logs/worker.log").is_symlink():
            raise Disabled("worker log must not be a symlink")
        logging.basicConfig(filename=art / "logs/worker.log", level=logging.INFO,
                            format="%(asctime)s %(process)d %(levelname)s %(message)s")
        job_path = art / "queue" / f"{scan_id}.json"
        job = {"scan_dir": scan_dir, "event": "pending"}
        _write_json(job_path, job)
    except (Disabled, OSError) as exc:
        print(f"ERROR {exc}", flush=True)
        return 1
    problem = snapshot_problem(root, art, cfg) or ("" if unified_binary(art) else "riftavyr-evolution not found")
    print(f"READY {problem}".rstrip(), flush=True)

    line = sys.stdin.readline()  # EOF means the scan process died
    try:
        event = json.loads(line)
    except ValueError:
        event = {"event": "interrupted"}
    _write_json(job_path, {**job, **event})
    ingest_lock = _lock(art / "state/ingest.lock", blocking=True)
    if ingest_lock is None:
        raise RuntimeError("could not acquire ingestion lock")
    with ingest_lock:
        _process(root, art, cfg, job_path)
        # Finish jobs left behind by workers that were killed or timed out.
        for leftover in sorted((art / "queue").glob("*.json"))[:20]:
            handle = _lock(leftover.with_suffix(".lock"))
            if handle is None:
                continue
            with handle:
                _process(root, art, cfg, leftover)
            leftover.with_suffix(".lock").unlink(missing_ok=True)
    (art / "queue" / f"{scan_id}.lock").unlink(missing_ok=True)
    own_lock.close()
    return 0


def _say(message: str) -> None:
    # stderr keeps machine-readable stdout (--ui off) unchanged.
    print(f"[RIFTAVYR EVOLUTION] {message}", file=sys.stderr, flush=True)


def worker_environment(
    root: Path,
    source: Mapping[str, str] | None = None,
    *,
    scan_id: str | None = None,
    budget_db_path: Path | None = None,
) -> dict[str, str]:
    source = os.environ if source is None else source
    env = {key: value for key, value in source.items()
           if key in ("PATH", "HOME", "LANG", "PYTHONPATH", "TMPDIR")}
    env["RIFTAVYR_PROJECT_ROOT"] = str(root)
    if scan_id:
        env["RIFTAVYR_SCAN_ID"] = scan_id
    if budget_db_path is not None:
        env["RIFTAVYR_AI_BUDGET_DB"] = str(budget_db_path.resolve())
    try:
        from security_analyzer.core.easy_config import PROVIDERS, load, resolve_ai

        config: dict[str, Any] = load(root)
        connection: dict[str, Any] | None
        connection, _ = resolve_ai(config)
        if connection is not None:
            provider = str(connection["provider"])
            provider_key_env = PROVIDERS.get(provider, ("", "", None, None))[3]
            key_names = ("RIFTAVYR_LLM_API_KEY", provider_key_env) if provider_key_env else ("RIFTAVYR_LLM_API_KEY",)
            selected_key = str(connection.get("key") or "")
            for name in key_names:
                if selected_key and source.get(name) == selected_key:
                    env[name] = selected_key
                    break
            else:
                if selected_key:
                    env["RIFTAVYR_LLM_API_KEY"] = selected_key
    except (ImportError, OSError, TypeError, ValueError) as exc:
        LOG.warning("Could not resolve configured AI credential for Evolution worker (%s)", type(exc).__name__)
    return env


class EvolutionLink:
    """Scan-side handle. After attach() it never raises into the scan."""

    def __init__(self) -> None:
        self._cfg: dict[str, Any] | None = None
        self._root: Path | None = None
        self._process: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._orchestrator: Any = None
        self._event: dict[str, Any] = {"event": "interrupted"}
        self._started = False

    def attach(self, orchestrator: Any) -> None:
        try:
            workspace = getattr(orchestrator, "workspace", None)
            preferred_root = getattr(workspace, "project_root", None)
            self._root = project_root(preferred_root if isinstance(preferred_root, Path) else None)
            self._cfg = load_config(self._root)
            if os.environ.get("RIFTAVYR_EVOLUTION", "").lower() == "off":
                exc = Disabled("RIFTAVYR_EVOLUTION=off")
                exc.required = self._cfg["required"]
                raise exc
            artifact_root(self._root)
        except Disabled as exc:
            if getattr(exc, "required", False) or (self._cfg or {}).get("required"):
                raise ConfigurationError(f"RIFTAVYR Evolution is required but cannot start: {exc}") from exc
            _say(f"Not started — {exc}.")
            return
        except Exception as exc:  # noqa: BLE001 - optional component
            if (self._cfg or {}).get("required"):
                raise ConfigurationError(
                    f"RIFTAVYR Evolution is required but cannot start: {type(exc).__name__}"
                ) from exc
            _say(f"Not started — {type(exc).__name__}.")
            return
        self._orchestrator = orchestrator
        orchestrator.add_listener(self._on_event)

    def _on_event(self, event: dict[str, Any]) -> None:
        if (not self._started and event.get("type") == "stage" and event.get("stage_id") == START_STAGE
                and event.get("status") in ("SUCCESS", "PARTIAL")):
            self._start()

    def _start(self) -> None:
        self._started = True
        root = self._root
        if root is None:
            _say("Not started — project root unavailable.")
            return
        workspace = getattr(self._orchestrator, "workspace", None)
        scan_id = getattr(workspace, "scan_id", None)
        resolver = getattr(workspace, "resolve_path", None)
        budget_db_path = (
            Path(resolver("ai_budget.sqlite3"))
            if callable(resolver)
            else None
        )
        env = worker_environment(
            root,
            scan_id=scan_id if isinstance(scan_id, str) else None,
            budget_db_path=budget_db_path,
        )
        env["RIFTAVYR_INHERITED_ENV"] = "1"
        try:
            self._process = subprocess.Popen(
                [sys.executable, "-m", MODULE, "worker", str(self._orchestrator.workspace.scan_dir)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, env=env, start_new_session=True,
            )
        except OSError as exc:
            _say(f"Not started — {type(exc).__name__}.")
            return
        self._reader = threading.Thread(target=self._await_ready, args=(self._process,), daemon=True)
        self._reader.start()

    def _await_ready(self, process: subprocess.Popen[str]) -> None:
        reply = process.stdout.readline().strip()
        if reply == "READY":
            _say("Connected — running in background.")
        elif reply.startswith("READY "):
            _say(f"Connected — running in background (evidence collection only: {reply[6:]}).")
        else:
            _say(f"Not started — {reply.removeprefix('ERROR ') or 'worker exited'}.")

    def complete(self, exit_code: int) -> None:
        self._event = {"event": "completed", "exit_code": exit_code}

    def close(self) -> None:
        """Hand over the final event and supervise the worker until it exits."""
        if self._orchestrator is not None and not self._started:
            _say(f"Not started — scan did not complete {START_STAGE}.")
        process = self._process
        if process is None:
            return
        try:
            if self._reader is not None:
                self._reader.join(READY_TIMEOUT_SEC)
            with contextlib.suppress(OSError):
                process.stdin.write(json.dumps(self._event) + "\n")
                process.stdin.close()
            process.wait(timeout=self._cfg["shutdown_wait_sec"])
        except subprocess.TimeoutExpired:
            _say("Worker timed out; the job stays queued for the next run.")
        except Exception as exc:  # optional worker failures must not alter scan results  # noqa: BLE001
            _say(f"Worker shutdown failed — {type(exc).__name__}.")
        finally:
            self._process = None
            if process.poll() is None:
                with contextlib.suppress(OSError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()


def main(argv: list[str]) -> int:
    if argv == ["setup"]:
        try:
            return setup()
        except (Disabled, OSError, subprocess.CalledProcessError) as exc:
            print(f"setup failed: {exc}", file=sys.stderr)
            return 1
    if len(argv) == 2 and argv[0] == "worker":
        return worker(argv[1])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
