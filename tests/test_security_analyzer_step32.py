"""Security Analyzer step 32: centralized test-suite layout and architecture contract.

New tests written against the current implementation (no legacy source).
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

import ast  # noqa: E402
import re  # noqa: E402
from pathlib import Path  # noqa: E402

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
NAME = re.compile(r"^test_(riftavyr_evolution|security_analyzer|qito|ai_agent|browser)_step([1-9][0-9]*)\.py$")
COMPONENTS = ("riftavyr_evolution", "security_analyzer", "qito", "ai_agent", "browser")
SUPPLEMENTAL = frozenset({
    "test_ai_agent_stage4.py",
    "test_qito_benchmark_step4.py",
    "test_qito_compression_step2.py",
    "test_qito_token_accounting_step1.py",
    "test_qito_usage_step3.py",
    "test_step04_hygiene.py",
    "test_step05_cleanup.py",
    "test_dns_scope_passive_and_amass_v5.py",
    "test_docker_installation.py",
    "test_metasploit_automatic_discovery.py",
    "test_local_storage_and_results.py",
    "test_native_install_portability.py",
    "test_native_offline_demo.py",
    "test_native_runtime_compat.py",
    "test_qito_api_streaming_step5.py",
    "test_qito_browser_transport.py",
    "test_qito_configured_transport.py",
    "test_qito_credentials.py",
    "test_qito_json_browser_roundtrip.py",
    "test_qito_lifecycle_step4.py",
    "test_qito_normalized_output.py",
    "test_qito_runtime_config.py",
    "test_qito_step5_agent_boundary.py",
    "test_qito_step6_gateway.py",
    "test_qito_task_package.py",
    "test_qito_task_package_transport.py",
    "test_riftavyr_branding.py",
    "test_runtime_manifest_order.py",
    "test_security_analyzer_stage13_14.py",
    "test_stage15_18_coverage.py",
    "test_stage22_23_29_30_inventory_regressions.py",
    "test_target_context.py",
})


def test_files():
    return sorted(p for p in TESTS.glob("test_*.py") if p.is_file())


class TestCentralizedLayout:
    def test_tests_directory_is_flat(self):
        subdirs = [p.name for p in TESTS.iterdir() if p.is_dir() and p.name != "__pycache__"]
        assert set(subdirs) == {"frontend"}

    def test_shared_conftest_and_no_root_package_file(self):
        python_files = {p.name for p in TESTS.glob("*.py")}
        assert "__init__.py" not in python_files
        assert python_files - {p.name for p in test_files()} == {"conftest.py", "qito_benchmark.py"}

    def test_every_file_follows_naming_convention(self):
        bad = [p.name for p in test_files() if not NAME.match(p.name) and p.name not in SUPPLEMENTAL]
        assert bad == []

    def test_step_numbers_are_sequential_per_component(self):
        steps = {c: [] for c in COMPONENTS}
        for p in test_files():
            m = NAME.match(p.name)
            if m:
                steps[m.group(1)].append(int(m.group(2)))
            else:
                assert p.name in SUPPLEMENTAL
        assert sorted(steps["browser"]) == list(range(1, 11))
        for comp, nums in steps.items():
            assert nums, f"no tests for {comp}"
            assert sorted(nums) == list(range(1, len(nums) + 1)), comp

    def test_every_file_parses_and_defines_real_tests(self):
        for p in test_files():
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            n = sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test")
                    for node in ast.walk(tree))
            assert n > 0, f"{p.name} has no test functions"

    def test_every_source_component_exists(self):
        for comp in COMPONENTS:
            assert (ROOT / "src" / comp).is_dir(), comp

    def test_no_stale_test_locations_remain(self):
        for stale in ("tests_step3", "test", "test_step1", "test_step2"):
            assert not (ROOT / stale / "__init__.py").exists()
        assert not list((ROOT / "src" / "ai_agent" / "tests").glob("*.py")) if (ROOT / "src" / "ai_agent" / "tests").is_dir() else True

    def test_go_test_files_are_not_inside_python_tests_dir(self):
        assert not list(TESTS.rglob("*_test.go"))

    def test_component_packages_are_importable(self):
        import importlib
        for mod in ("security_analyzer", "ai_agent", "qito"):
            assert importlib.import_module(mod)
