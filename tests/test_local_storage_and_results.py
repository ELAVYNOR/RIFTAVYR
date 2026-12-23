import importlib.util
import io
import json
import os
import subprocess
from pathlib import Path
from urllib.request import urlopen

import pytest

from frontend.recorded import serve_recorded
from frontend.stage_results import catalog
from riftavyr_local import browser_dir, read_env, run_directory
from scripts.retire_runtime import migrate
from security_analyzer.ui.plain import PlainProgress

ROOT = Path(__file__).resolve().parents[1]


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def demo(root, name):
    folder = root / "output" / name
    save(folder / "scan_state.json", {"scan_id": name, "stages": {
        "review": {"status": "SUCCESS", "summary": name + " review complete",
                   "artifacts": ["private/final.json"]}}})
    stage = folder / "stages/01_review"
    ident = {"scan_id": name, "stage_id": "review"}
    save(stage/"final_output.json", {**ident, "input_artifacts": ["files/start.csv"],
         "tools": {"reader": {"status": "SUCCESS"}},
         "normalized_output": {"summary": name + " review complete", "artifacts": ["final.json"]}})
    save(stage/"first.json", {**ident, "tool": "reader", "status": "SUCCESS", "result": {
         "record_count": 7, "summary": name + " parsed", "api_key": "hidden-value",
         "normalized_artifact": "out/final.json"}})
    save(stage/"other.json", {**ident, "stage_id": "different", "tool": "wrong-stage"})
    save(stage/"foreign.json", {**ident, "scan_id": "different", "tool": "wrong-folder"})
    save(folder/"logs/execution.jsonl", {**ident, "summary": "cookie=hidden-value"})
    progress = PlainProgress(stream=io.StringIO())
    try:
        for line in [name + " progress", "Authorization: Bearer hidden-value"]:
            progress.on_event({"type": "stage_progress", "stage_id": "review",
                               "scan_dir": str(folder), "message": line, "progress_percent": 25})
    finally:
        progress.close()
    return folder


def test_catalog_and_loopback(tmp_path):
    a, b = demo(tmp_path, "Alpha"), demo(tmp_path, "Beta")
    service = serve_recorded(tmp_path/"output", port=0)
    try:
        def get(params):
            with urlopen(service.url.rstrip("/") + "/api/live/stage-results?" + params, timeout=10) as response:  # noqa: S310
                return json.load(response)

        assert get("")["stages"] == ["review"]
        result = get("stage=review")
        assert result["detail"] is None
        ids = {r["label"]: r["id"] for r in result["runs"]}
        assert set(ids) == {"Alpha", "Beta"}
        for selected, other in (("Alpha", "Beta"), ("Beta", "Alpha")):
            data = get("stage=review&run=" + ids[selected])["detail"]
            content = json.dumps(data)
            assert all(word not in content for word in ("hidden-value", other, "wrong-folder", "wrong-stage"))
            assert selected + " progress" in content and selected + " parsed" in content
            assert data["outputs"] == ["final.json"] and data["inputs"] == ["start.csv"]
            assert data["tools"][0]["metrics"]["record count"] == 7
            assert len(data["summary"]) == 2
        assert get("stage=review&run=../Alpha")["detail"] is None
        assert get("stage=../review")["runs"] == []
        assert "hidden-value" not in (a/"logs/stage-display.jsonl").read_text()
        assert b.exists()
    finally:
        service.stop(0)


@pytest.mark.skipif(os.name != "posix", reason="POSIX links")
def test_no_linked_files_or_folders(tmp_path):
    a = demo(tmp_path, "Alpha")
    b = demo(tmp_path/"external", "Beta")
    (a.parent/"Beta").symlink_to(b, target_is_directory=True)
    record = a/"stages/01_review/first.json"
    record.unlink()
    record.symlink_to(b/"stages/01_review/first.json")
    (a/"stages/01_review/hard.json").hardlink_to(b/"stages/01_review/first.json")
    result = catalog(a, "review")
    assert len(result["runs"]) == 1
    assert "Beta" not in json.dumps(catalog(a, "review", result["runs"][0]["id"]))


def test_root_only(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from ai_agent.config.loader import resolve_secret
    from browser.config.settings import BrowserSettings
    from qito.credentials import CredentialResolver
    from qito.runtime_config import AIExecutionSettings
    from security_analyzer.core.env_loader import load_env_file
    nested = tmp_path/"src/browser"
    nested.mkdir(parents=True)
    (tmp_path/".env").write_text("BROWSER_ACCOUNT_ID=primary\nDEMO_UNIT_API_KEY=example\n")
    (nested/".env").write_text("BROWSER_ACCOUNT_ID=wrong\nDEMO_UNIT_API_KEY=wrong\n")
    monkeypatch.chdir(nested)
    for name in ("BROWSER_ACCOUNT_ID", "DEMO_UNIT_API_KEY", "RIFTAVYR_INHERITED_ENV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("RIFTAVYR_PROJECT_ROOT", str(tmp_path))
    monkeypatch.setenv("BROWSER_ENV_FILE", str(nested/".env"))
    monkeypatch.setenv("RIFTAVYR_ENV_FILE", str(nested/".env"))
    assert BrowserSettings().browser_account_id == "primary"
    assert read_env()["DEMO_UNIT_API_KEY"] == "example"
    assert CredentialResolver(AIExecutionSettings()).environ["DEMO_UNIT_API_KEY"] == "example"
    assert resolve_secret(SimpleNamespace(api_key_env="DEMO_UNIT_API_KEY")) == "example"
    added = load_env_file(tmp_path)
    try:
        assert "DEMO_UNIT_API_KEY" in added
    finally:
        for key in added:
            os.environ.pop(key, None)
    monkeypatch.setenv("RIFTAVYR_INHERITED_ENV", "1")
    assert read_env() == {}


def test_encrypted_sessions_and_browser(tmp_path, monkeypatch):
    from cryptography.fernet import Fernet
    from pydantic import SecretStr

    from browser.config.settings import BrowserSettings
    from browser.security.secret_manager import EncryptedFileBackend
    from security_analyzer.authentication.storage_state_store import StorageStateStore
    checkout = tmp_path/"project"
    run = checkout/"output/Alpha"
    run.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path/"user"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path/"user"))
    monkeypatch.delenv("RIFTAVYR_STORAGE_KEY", raising=False)
    store = StorageStateStore(checkout, "Alpha")
    state = {"cookies": [{"name": "demo", "value": "private-example"}], "origins": []}
    file = store.save_storage_state("demo", state)
    assert b"private-example" not in file.read_bytes()
    assert StorageStateStore(checkout, "Alpha").load_storage_state(file) == state
    assert not (checkout/"secrets").exists()
    with run_directory(run):
        settings = BrowserSettings()
        assert settings.browser_data_dir == run/"runtime_data"
        assert browser_dir("custom") == run/"runtime_data/custom"
        backend = EncryptedFileBackend(settings.state_dir/"secrets.enc", SecretStr(Fernet.generate_key().decode()))
        backend.set("app", "user", "private-example")
        assert backend.get("app", "user") == "private-example"
        assert b"private-example" not in backend.path.read_bytes()
        if os.name == "posix":
            assert (run/"runtime_data/state/secrets.enc.lock").exists()
    with run_directory(checkout/"output/Beta"):
        assert browser_dir() != settings.browser_data_dir
        with pytest.raises(ValueError):
            browser_dir("..")


def test_cleanup_preserves_data(tmp_path):
    source = tmp_path/"src/riftavyr_evolution"
    dest = tmp_path/"QR upgradation"
    save(tmp_path/"pyproject.toml", {})
    save(source/"go.mod", {})
    save(source/"state/history.json", {"v": 1})
    save(dest/"state/history.json", {"v": 2})
    save(source/"logs/sample.json", {})
    save(source/"python/keep.json", {})
    (tmp_path/"secrets/nested").mkdir(parents=True)
    for name in ("src/riftavyr_scanner.egg-info", "src/browser/riftavyr_browser.egg-info"):
        save(tmp_path/name/"PKG-INFO", {})
    migrate(tmp_path)
    assert (source/"logs/sample.json").exists()
    migrate(tmp_path, True)
    migrate(tmp_path, True)
    assert not (tmp_path/"secrets").exists() and not list(tmp_path.rglob("*.egg-info"))
    assert (dest/"logs/sample.json").exists() and not (source/"logs").exists()
    assert (source/"python/keep.json").exists()
    assert json.loads((dest/"state/history.json").read_text())["v"] == 2
    assert json.loads(next(dest.glob("previous-*/state/history.json")).read_text())["v"] == 1
    spec = importlib.util.spec_from_file_location("runtime_paths", ROOT/"src/riftavyr_evolution/python/runtime_paths.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.runtime_root(source) == dest
    assert module.runtime_root(dest) == dest
    paths = module.project_paths(source)
    assert paths/"config" == source/"config"
    assert paths/"state" == dest/"state"
    assert str(paths) == str(source)
    assert module.source_root(dest) == source


def test_tracked_credentials_rejected(tmp_path):
    from scripts import check_private_files as checker
    monkey = pytest.MonkeyPatch()
    try:
        monkey.setattr(checker, "ROOT", tmp_path)
        subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
        (tmp_path/".env").write_text("DEMO_KEY=example\n")
        (tmp_path/"config.yaml").write_text("api_key: " + "z"*29)
        checker.git("add", "-f", ".env", "config.yaml")
        assert set(checker.violations()) == {".env", "config.yaml"}
    finally:
        monkey.undo()


def test_browser_folder_navigation(tmp_path):
    playwright = pytest.importorskip("playwright.sync_api")
    a, b = demo(tmp_path, "Alpha"), demo(tmp_path, "Beta")
    service = serve_recorded(a, port=0)
    try:
        with playwright.sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(headless=True)
            except playwright.Error as error:
                if "Executable doesn't exist" in str(error):
                    pytest.skip("Playwright Chromium is not installed")
                raise
            page = browser.new_page(viewport={"width": 390, "height": 850})
            page.set_default_timeout(12000)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            try:
                page.goto(service.url)
                page.locator("#page-title").wait_for()
                page.goto(service.url.rstrip("/") + "/stages")
                page.locator(".stage-link").first.click()
                page.get_by_role("link", name="Beta", exact=True).click()
                panel = page.locator(".stage-results")
                panel.get_by_text("Beta parsed", exact=True).wait_for()
                assert "Alpha" not in panel.inner_text()
                assert "hidden-value" not in panel.inner_text()
                assert "Beta progress" in panel.inner_text()
                file = b/"stages/01_review/first.json"
                doc = json.loads(file.read_text())
                doc["result"]["summary"] = "Updated Beta"
                save(file, doc)
                panel.get_by_text("Updated Beta", exact=True).wait_for()
                page.get_by_role("link", name="Back to output folders").click()
                page.get_by_role("link", name="Alpha", exact=True).click()
                panel.get_by_text("Alpha parsed", exact=True).wait_for()
                assert "Beta" not in panel.inner_text()
                assert not errors
            finally:
                browser.close()
    finally:
        service.stop(0)
