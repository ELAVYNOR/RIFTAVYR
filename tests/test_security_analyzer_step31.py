"""Security Analyzer step 31: RIFTAVYR Evolution integration boundary.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_riftavyr_evolution_integration.py
- tests/security_analyzer/test_project_registration_isolation.py
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
for _entry in (str(_SRC), str(_SRC / "riftavyr_evolution" / "python")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from security_analyzer.core import env_loader  # noqa: E402

_SCRUB_PREFIXES = ("RIFTAVYR_", "ACTION_APPROVAL_", "DEDUPE_LLM_", "SECURITY_ANALYZER_")
_SCRUB_SUFFIXES = ("_API_KEY", "_API_BASE")


@pytest.fixture(autouse=True)
def _hermetic_environment() -> Iterator[None]:
    """Scrub RIFTAVYR/provider variables and block fallback .env discovery for every test."""
    saved = dict(os.environ)
    original_fallback_env_files = env_loader._fallback_env_files
    env_loader._fallback_env_files = lambda: []
    for key in list(os.environ):
        if key.startswith(_SCRUB_PREFIXES) or key.endswith(_SCRUB_SUFFIXES):
            del os.environ[key]
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)
        env_loader._fallback_env_files = original_fallback_env_files


import json  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from security_analyzer.ai.gateway import build_capabilities  # noqa: E402

from security_analyzer import main  # noqa: E402
from security_analyzer.core import preflight_checks  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.integrations import riftavyr_evolution as evo  # noqa: E402
from security_analyzer.integrations.memory_adapter import ScanMemoryStore  # noqa: E402
from security_analyzer.runtime.final_commit import commit_stage_artifacts  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_riftavyr_evolution_integration.py
# ============================================================================
REPO = Path(__file__).resolve().parents[1]
SCAN_ID = "scan_contract_1"
ENABLED = "riftavyr_evolution:\n  enabled: true\n"


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "src/riftavyr_evolution").symlink_to(REPO / "src/riftavyr_evolution")
    (tmp_path / "config/settings.yaml").write_text(ENABLED, encoding="utf-8")
    (tmp_path / "output" / SCAN_ID).mkdir(parents=True)
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(REPO / "src"))
    monkeypatch.delenv("RIFTAVYR_EVOLUTION", raising=False)
    monkeypatch.setattr(preflight_checks, "check_environment", lambda **_: [])
    return tmp_path


class FakeOrchestrator:
    def __init__(self, root: Path, overall: StageStatus, tamper: bool = False) -> None:
        self.workspace = WorkspaceManager(project_root=root)
        self.workspace.load_scan(SCAN_ID)
        self.scope_engine = SimpleNamespace(policy=SimpleNamespace(allowed_domains=["app.example.test"]))
        self.overall, self.tamper, self.state, self.listeners = overall, tamper, {}, []

    def add_listener(self, listener):
        self.listeners.append(listener)

    def run(self, resume=False, only_stages=None):
        for listener in self.listeners:
            listener({"type": "stage", "stage_id": "http_probing", "status": "SUCCESS"})
        self.state = {
            "scan_id": SCAN_ID, "target": "https://app.example.test/?token=secret",
            "overall_status": self.overall.value, "updated_at": "2026-01-01T00:00:00+00:00",
            "stages": {"evidence_verification": {"status": "SUCCESS", "duration_sec": 1.5}},
        }
        finding = {"finding_id": "find_1", "category": "sql_injection", "severity": "HIGH", "verdict": "CONFIRMED",
                   "confidence": 0.9, "endpoint_id": "ep_1", "evidence_ids": ["ev_1"],
                   "metadata": {"url": "https://app.example.test/items/7?id=1"}}
        stage = next(s for s in STAGE_DEFINITIONS if s.stage_id == "evidence_verification")
        for spec in stage.artifacts:
            payload = {key: [] for key in spec.required_keys}
            payload.update(schema_version="1", scan_id=SCAN_ID, stage_id=stage.stage_id, findings=[finding])
            self.workspace.write_json_atomic(spec.relative_path, payload)
        commit_stage_artifacts(self.workspace, stage.artifacts, stage_id=stage.stage_id, execution_status="SUCCESS")
        self.workspace.write_json_atomic("scan_state.json", self.state)
        if self.tamper:
            path = self.workspace.scan_dir / evo.VERIFIED_ARTIFACT
            path.write_text(path.read_text().replace("0.9", "1.0"))
        return self.overall


def scan(project, monkeypatch, overall=StageStatus.SUCCESS, tamper=False):
    fake = FakeOrchestrator(project, overall, tamper)
    monkeypatch.setattr(main, "build_orchestrator", lambda **_: fake)
    code, _ = main.execute_scan(target="https://app.example.test", project_root=project)
    return code, project / "QR upgradation"


def test_verified_scan_reaches_inbox(project, monkeypatch, capfd):
    code, art = scan(project, monkeypatch)
    assert code == 0
    assert "[RIFTAVYR EVOLUTION] Connected" in capfd.readouterr().err
    document = json.loads((art / "state/inbox" / f"{SCAN_ID}.json").read_text())
    assert document["findings"][0]["location"]["endpoint"] == "/items/7"
    assert "secret" not in json.dumps(document)
    record = json.loads((art / "provenance" / f"{SCAN_ID}.json").read_text())
    assert record["verified"] and record["artifacts"][0]["sha256"] and record["evidence_ids"] == ["ev_1"]
    assert "secret" not in record["target"]
    assert not list((art / "queue").iterdir())


def test_lifecycle_uses_existing_evidence_without_scanning_targets(project, monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(returncode=0, stderr="", stdout="ok")

    monkeypatch.setattr(evo.subprocess, "run", fake_run)
    results = evo.run_lifecycle("riftavyr-evolution", project, project / "inbox", 10)
    assert len(results) == 4
    assert calls[-1] == [
        "riftavyr-evolution", "continuous", "-root", str(project), "-src", str(project / "inbox"), "-no-scan-targets",
    ]


@pytest.mark.parametrize(("overall", "tamper", "code"), [
    (StageStatus.PARTIAL, False, 2), (StageStatus.FAILED, False, 1), (StageStatus.SUCCESS, True, 0),
])
def test_unverified_scan_is_not_training_input(project, monkeypatch, overall, tamper, code):
    actual, art = scan(project, monkeypatch, overall, tamper)
    assert actual == code
    assert not list((art / "state/inbox").glob("*.json"))
    assert json.loads((art / "provenance" / f"{SCAN_ID}.json").read_text())["verified"] is False


@pytest.mark.parametrize("settings", [
    "{}\n", "riftavyr_evolution:\n  enabled: yes please\n",
    "riftavyr_evolution:\n  enabled: true\n  autonomy_mode: auto_full\n",
])
def test_invalid_settings_fail_closed_without_breaking_scan(project, monkeypatch, capfd, settings):
    (project / "config/settings.yaml").write_text(settings, encoding="utf-8")
    code, art = scan(project, monkeypatch)
    err = capfd.readouterr().err
    assert code == 0 and "Not started" in err and "Connected" not in err
    assert not art.exists()


def test_required_with_invalid_settings_stops_the_scan(project, monkeypatch):
    (project / "config/settings.yaml").write_text(ENABLED + "  required: true\n  max_disk_mb: 1\n", encoding="utf-8")
    code, _ = scan(project, monkeypatch)
    assert code == 1


def test_required_mode_cannot_be_overridden_by_environment(project, monkeypatch):
    (project / "config/settings.yaml").write_text(ENABLED + "  required: true\n", encoding="utf-8")
    monkeypatch.setenv("RIFTAVYR_EVOLUTION", "off")
    code, _ = scan(project, monkeypatch)
    assert code == 1


@pytest.mark.parametrize("linked_directory", ["state", "config"])
def test_artifact_root_rejects_symlinked_directory(project, tmp_path, linked_directory):
    art = project / evo.ARTIFACT_DIR
    art.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (art / linked_directory).symlink_to(outside, target_is_directory=True)
    with pytest.raises(evo.Disabled, match="must not be a symlink"):
        evo.artifact_root(project)


def test_scan_workspace_without_engine_does_not_fall_back_to_package_root(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/settings.yaml").write_text(ENABLED, encoding="utf-8")
    monkeypatch.delenv("RIFTAVYR_PROJECT_ROOT", raising=False)
    orchestrator = SimpleNamespace(
        workspace=SimpleNamespace(project_root=tmp_path),
        add_listener=lambda listener: pytest.fail("listener registered without an Evolution engine"),
    )
    evo.EvolutionLink().attach(orchestrator)
    assert not (tmp_path / evo.ARTIFACT_DIR).exists()


# ============================================================================
# Merged from legacy tests/security_analyzer/test_project_registration_isolation.py
# ============================================================================
class ProjectRegistrationIsolationTests(unittest.TestCase):
    def test_each_workspace_gets_its_own_memory_adapter(self):
        first = SimpleNamespace(scan_id="scan-one", append_jsonl=lambda *a: None)
        second = SimpleNamespace(scan_id="scan-two", append_jsonl=lambda *a: None)

        first_caps = build_capabilities(first)
        second_caps = build_capabilities(second)

        self.assertIsNot(first_caps.memory, second_caps.memory)
        self.assertIsInstance(first_caps.memory, ScanMemoryStore)
        self.assertIsInstance(second_caps.memory, ScanMemoryStore)
        self.assertEqual(first_caps.memory.workspace.scan_id, "scan-one")
        self.assertEqual(second_caps.memory.workspace.scan_id, "scan-two")

    def test_scan_memory_adapter_rejects_another_scan_scope(self):
        workspace = SimpleNamespace(scan_id="scan-one", append_jsonl=lambda *a: None)
        store = ScanMemoryStore(workspace)

        with self.assertRaises(Exception):  # noqa: B017
            store._memory(
                SimpleNamespace(
                    project="security_analyzer",
                    run_id="scan-two",
                    agent_id="agent",
                )
            )


if __name__ == "__main__":
    unittest.main()
