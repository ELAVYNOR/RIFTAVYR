"""Offline deployment contract checks, including a deny-only local proxy demo."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import tomllib
import types
import unittest
from http.client import HTTPConnection
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def load_source(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def package(name, path):
    # Isolate the deployment-only modules from unrelated optional application
    # startup imports; all tested classes are the repository's actual code.
    if name not in sys.modules:
        module = types.ModuleType(name)
        module.__path__ = [str(path)]
        sys.modules[name] = module


class DeploymentTests(unittest.TestCase):
    def test_build_helpers_shared(self):
        for path in ("deploy/Dockerfile", "deploy/sandbox/Dockerfile"):
            recipe = read(path)
            for name in ("rv-retry", "rv-fetch", "rv-clone", "80-riftavyr-network"):
                self.assertEqual(recipe.count(f"deploy/build-support/{name} "), 1)
                self.assertTrue((ROOT / "deploy/build-support" / name).is_file())
            self.assertNotIn("COPY <<", recipe)

    def test_manifest_dependency_groups(self):
        helper = load_source("_docker_app_manifest", ROOT / "deploy/build-support/install-application.py")
        groups = tomllib.loads(read("pyproject.toml"))["project"]["optional-dependencies"]
        selected = helper.runtime_target(ROOT, browser=True)
        self.assertEqual(set(selected[2:-1].split(",")), set(groups) - {"dev"})
        self.assertNotIn("browser", helper.runtime_target(ROOT, browser=False))

    def test_compose_single_image_and_isolation(self):
        config = yaml.safe_load(read("docker-compose.yml"))
        services = config["services"]
        scanner = services["security-analyzer"]
        for name in ("egress-proxy", "intel-egress-proxy"):
            self.assertEqual(scanner["image"], services[name]["image"])
            self.assertEqual(scanner["build"], services[name]["build"])
        self.assertEqual(scanner["networks"], ["scanner_internal"])
        self.assertTrue(config["networks"]["scanner_internal"]["internal"])
        for name in ("security-analyzer", "egress-proxy", "intel-egress-proxy"):
            service = services[name]
            self.assertTrue(service["read_only"])
            self.assertIn("ALL", service["cap_drop"])
            self.assertNotIn("docker.sock", str(service))
        self.assertEqual(scanner["build"]["args"]["INSTALL_BROWSER"], "${INSTALL_BROWSER:-true}")

    def test_release_sources(self):
        release = read(".github/workflows/release.yml")
        self.assertEqual(release.count("file: deploy/Dockerfile"), 4)
        self.assertLess(release.index("trivy-action"), release.index("push: true"))
        self.assertEqual(release.count("skip-dirs: /opt/nuclei-templates"), 2)
        self.assertEqual(release.count("trivyignores: .trivyignore"), 2)
        self.assertIn("GHSA-r277-6w6q-xmqw", read(".trivyignore"))
        self.assertIn("CVE-2026-73501", read(".trivyignore"))
        self.assertIn("riftavyr.yaml", release)
        self.assertNotIn("riftavyr_evolution", read("docker-compose.yml"))
        self.assertIn("COPY src/riftavyr_evolution/ /app/src/riftavyr_evolution/", read("deploy/Dockerfile"))
        dockerfile = read("deploy/Dockerfile")
        self.assertNotIn("github.com/getkin/kin-openapi@v0.144.0", dockerfile)
        self.assertIn("FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS tools-patched", dockerfile)
        for tool in ("nuclei", "subfinder", "httpx", "ffuf", "gau", "amass", "assetfinder", "waybackurls"):
            self.assertIn(f"COPY --from=tools-patched /out/bin/{tool} /usr/local/bin/{tool}", dockerfile)
        for name in ("scripts/install.sh", "scripts/bootstrap.sh", "scripts/docker-common.sh", ".env.example"):
            self.assertIn(name, release)
            self.assertTrue((ROOT / name).is_file())
        for old in ("scripts/split_example.py", "scripts/prepare_docker_storage.sh"):
            self.assertNotIn(old, release)
        self.assertNotIn("RIFTAVYR_EMBEDDED_INSTALL_RELEASE", read("scripts/bootstrap.sh"))

    def test_shell_syntax(self):
        for name in ("scripts/bootstrap.sh", "scripts/docker-common.sh", "scripts/install.sh",
                     "scripts/riftavyr-docker.sh", "deploy/build-support/rv-retry",
                     "deploy/build-support/rv-fetch", "deploy/build-support/rv-clone"):
            subprocess.run(["sh", "-n", str(ROOT / name)], check=True)

    def test_retry_returns_failure_and_retries(self):
        helper = ROOT / "deploy/build-support/rv-retry"
        failed = subprocess.run(["sh", str(helper), "2", "0", "sh", "-c", "exit 7"], capture_output=True)
        self.assertEqual(failed.returncode, 7)
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "marker"
            completed = subprocess.run(["sh", str(helper), "2", "0", "sh", "-c",
                                        'if [ -f "$1" ]; then exit 0; fi; touch "$1"; exit 1',
                                        "sh", str(marker)], capture_output=True)
            self.assertEqual(completed.returncode, 0)

    def test_configuration_idempotence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "config").mkdir()
            (root / "config/intel-scope.yaml").write_text("allowed_domains: []\n")
            command = f'. "{ROOT}/scripts/docker-common.sh"; docker_prepare_config'
            subprocess.run(["sh", "-ec", command], cwd=root, check=True)
            self.assertFalse((root / "config/scope.yaml").exists())
            (root / ".env").write_text("# preserved\n")
            (root / "riftavyr.yaml").write_text("# preserved config\n")
            subprocess.run(["sh", "-ec", command], cwd=root, check=True)
            self.assertEqual((root / ".env").read_text(), "# preserved\n")
            self.assertEqual((root / "riftavyr.yaml").read_text(), "# preserved config\n")
            self.assertEqual((root / ".env").stat().st_mode & 0o777, 0o600)

    def test_startup_failure_is_not_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            docker = root / "docker"
            docker.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_LOG"\n'
                              'case "$*" in *"up -d"*) exit 8;; esac\nexit 0\n')
            docker.chmod(0o755)
            log = root / "commands"
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", DOCKER_LOG=str(log))
            result = subprocess.run(["sh", "-ec", f'. "{ROOT}/scripts/docker-common.sh"; docker_start'],
                                    env=env, cwd=root, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--wait", log.read_text())
            self.assertIn("--no-build", log.read_text())

    def test_deny_only_proxy_demo(self):
        package("security_analyzer", ROOT / "src/security_analyzer")
        package("security_analyzer.core", ROOT / "src/security_analyzer/core")
        from security_analyzer.core.docker_proxy_scope import load_docker_proxy_scope
        from security_analyzer.egress_proxy import ScopedProxyHandler, ScopedProxyServer
        with tempfile.TemporaryDirectory() as temporary:
            scope = Path(temporary) / "scope.yaml"
            scope.write_text("allowed_domains: []\n")
            engine = load_docker_proxy_scope(scope)
            self.assertFalse(engine.evaluate_url("https://example.invalid/").allowed)
            handler = type("DenyTestHandler", (ScopedProxyHandler,), {"scope_engine": engine})
            server = ScopedProxyServer(("127.0.0.1", 0), handler)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                try:
                    connection.request("GET", "http://example.invalid/")
                    response = connection.getresponse()
                    self.assertEqual(response.status, 403)
                    response.read()
                finally:
                    connection.close()
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=3)
            scope.write_text("allowed_domains: [example.invalid]\ninclude_subdomains: 'false'\n")
            with self.assertRaises(ValueError):
                load_docker_proxy_scope(scope)


if __name__ == "__main__":
    unittest.main(verbosity=2)
