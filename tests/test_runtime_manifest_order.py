"""Dependency update tools preserve the order in the project manifest."""
import runpy
from pathlib import Path


def test_runtime_constraints_keep_manifest_order(tmp_path):
    script = Path(__file__).resolve().parents[1] / "scripts" / "runtime_requirements.py"
    render = runpy.run_path(str(script))["render"]
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["demo>=1,<3", "other!=4,>=2"]\n'
        '[project.optional-dependencies]\nextras = ["demo>=1,<3"]\n'
        'dev = ["local-only"]\n',
        encoding="utf-8",
    )
    assert render(tmp_path).splitlines()[4:] == ["demo>=1,<3", "other!=4,>=2"]
