"""Regression tests for package names, terminal output and repository links."""
import re
import tomllib
from pathlib import Path

from security_analyzer.ui import events

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/ELAVYNOR/RIFTAVYR"


def test_distribution_and_commands():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["name"] == "riftavyr-scanner"
    assert project["urls"]["Source"] == REPO + ".git"
    assert project["urls"]["Issues"] == REPO + "/issues"
    assert project["scripts"]["riftavyr"] == "security_analyzer.cli:main"
    assert {"riftavyr-frontend", "riftavyr-browser-worker", "riftavyr-audit", "riftavyr-agent"} <= project["scripts"].keys()
    for entry in project["scripts"].values():
        location = Path(*entry.split(":")[0].split("."))
        assert any(
            (base / candidate).is_file()
            for base in (ROOT, ROOT / "src")
            for candidate in (location.with_suffix(".py"), location / "__init__.py")
        ), entry


def test_docs_and_assets():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"git clone {REPO}.git\ncd RIFTAVYR" in readme
    assert 'src="assets/banner.svg"' in readme
    for name in ("assets/banner.svg", "src/frontend/static/img/mark.svg"):
        assert "RIFTAVYR" in (ROOT / name).read_text(encoding="utf-8")


def test_console_gradient_and_plain_fallback():
    for width in range(24, 161):
        for enabled in (True, False):
            output = events.render_banner(width=width, color_ok=enabled)
            assert ("\x1b[" in output) == enabled
            plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
            assert max(map(len, plain.splitlines())) <= width
            assert "ELAVYNOR" in plain
            if width >= events.LARGE_BANNER_WIDTH:
                assert events.RIFTAVYR_BANNER_LARGE in plain
            else:
                assert "RIFTAVYR" in plain
    fallback = events.render_banner(width=90, unicode_ok=False, color_ok=False)
    assert fallback.isascii() and "RIFTAVYR" in fallback
