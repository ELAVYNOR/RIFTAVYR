"""Security Analyzer step 23: SAST, supply chain, resume pinning and stage I/O display.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_45_sast_and_supply_chain.py
- tests/test_51_resume_pinning_and_stage_io_display.py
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


# ==========================================================================
# Source section 1/5: test_agentic_sast.py
# ==========================================================================
import argparse  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import json as json__51_resume_pinning_and_stag  # noqa: E402
from pathlib import Path as Path__51_resume_pinning_and_stag  # noqa: E402

from security_analyzer import cli  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.integrations.sast.agentic import run_agentic_analysis  # noqa: E402
from security_analyzer.integrations.sast.agentic.validation import import_sarif  # noqa: E402
from security_analyzer.ui.plain import PlainProgress  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_45_sast_and_supply_chain.py
# ============================================================================
APP = '''
from flask import Flask, request
from auth import login_required
app = Flask(__name__)

def find_user(name):
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)

@app.route("/search")
def search():
    q = request.args.get("q")
    cur.execute(f"SELECT * FROM items WHERE n = '{q}'")
    return "ok"

@app.route("/safe")
def safe():
    uid = int(request.args.get("id"))
    cur.execute(f"SELECT * FROM items WHERE id = {uid}")
    return "ok"

@app.route("/param")
def param():
    cur.execute("SELECT * FROM items WHERE id = %s", (request.args.get("id"),))
    return "ok"

@app.route("/chain")
def chain():
    find_user(request.args.get("n"))
    return "ok"

@app.route("/admin/delete", methods=["POST"])
@login_required
def delete():
    return "x"

@app.route("/open")
def open_route():
    return "x"
'''


def _setup(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(APP)
    (repo / "broken.py").write_text("def (:\n")
    (tmp_path / "proj").mkdir(exist_ok=True)
    ws = WorkspaceManager(project_root=tmp_path / "proj")
    ws.init_scan("https://a.test", scan_id="s1")
    return repo, ws


def test_sast_end_to_end(tmp_path):
    repo, ws = _setup(tmp_path)
    before = {p.name: p.read_bytes() for p in repo.iterdir()}
    res = run_agentic_analysis(ws, repo, runtime_routes=[{"path": "/admin/delete", "method": "POST", "anonymous_status": 200}],
                               reconcile=False)
    rev = res["reviewed"]
    acc = [h for h in rev if h["status"] == "accepted"]
    lines = {h["line"] for h in acc if h["origin"] == "source_to_sink"}
    assert 12 in lines                      # direct f-string SQL from request
    assert 7 in lines                       # chained route->find_user->execute
    assert not any(h["line"] == 18 for h in rev if h["origin"] == "source_to_sink" and h["status"] == "accepted")  # int() sanitized
    assert not any(h["line"] == 23 for h in rev if h["origin"] == "source_to_sink")  # parameterized
    assert any(h["origin"] == "runtime_correlation" for h in rev)
    assert any(h["origin"] == "authorization_review" for h in rev)
    assert res["counts"]["parse_errors"] == 1
    assert before == {p.name: p.read_bytes() for p in repo.iterdir()}  # read-only
    assert ws.resolve_path("sast/sast_manifest.json").exists()


def test_fabricated_line_rejected(tmp_path):
    repo, ws = _setup(tmp_path)
    from security_analyzer.integrations.sast.agentic.reviewer import review
    fake = [{"hypothesis_id": "h", "origin": "scanner", "file": "app.py", "line": 9999, "flow": None,
             "source_location": {"sha256": ""}}]
    assert review(repo, fake, {})[0]["status"] == "rejected"


def test_sarif_outside_repo_rejected_and_inside_imported(tmp_path):
    repo, _ = _setup(tmp_path)
    def doc(uri):
        return {"runs": [{"tool": {"driver": {"name": "x", "rules": [{"id": "r1", "properties": {"tags": ["external/cwe/cwe-89"]}}]}},
                          "results": [{"ruleId": "r1", "level": "error", "message": {"text": "m"},
                                       "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 12}}}]}]}]}
    ok, bad = import_sarif(repo, doc("app.py"))
    assert ok[0]["cwe"] == "CWE-89" and not bad
    ok, bad = import_sarif(repo, doc("../../etc/passwd"))
    assert not ok and bad


def test_reconciliation_receives_source_findings(tmp_path):
    repo, ws = _setup(tmp_path)
    res = run_agentic_analysis(ws, repo)
    assert res["reconciliation"]["reconciled_findings"] >= 2
    rec = json.loads(ws.resolve_path("reconciliation/reconciled_findings.json").read_text())["data"]
    assert all(f["verdict"] != "CONFIRMED" for f in rec)


# ==========================================================================
# Source section 2/5: test_step2_sast_interprocedural.py
# ==========================================================================
from security_analyzer.integrations.sast.agentic.call_graph import build_call_graph  # noqa: E402
from security_analyzer.integrations.sast.agentic.source_sink import analyze_python, trace_flows  # noqa: E402


def test_cross_file_multi_hop_source_to_sink_is_traced():
    app = """
from flask import Flask, request
from .helpers import first
app = Flask(__name__)
@app.route('/lookup')
def lookup():
    value = request.args.get('q')
    first(value)
    return 'ok'
"""
    helpers = """
def first(value):
    second(value)

def second(value):
    cursor.execute(f"SELECT * FROM records WHERE name = '{value}'")
"""
    analyses = {
        "pkg/app.py": analyze_python("pkg/app.py", app),
        "pkg/helpers.py": analyze_python("pkg/helpers.py", helpers),
    }
    flows = trace_flows(analyses)
    assert len(flows) == 1
    assert flows[0]["file"] == "pkg/helpers.py"
    assert flows[0]["call_chain"] == ["lookup", "first", "second"]
    graph = build_call_graph(analyses)
    assert any(edge["resolved_to"] == "pkg/helpers.py:first" for edge in graph["edges"])
    assert any(edge["resolved_to"] == "pkg/helpers.py:second" for edge in graph["edges"])


def test_sanitizer_is_sink_specific_not_a_global_taint_kill():
    source = """
from flask import Flask, request
from markupsafe import escape
app = Flask(__name__)
@app.route('/query')
def query():
    value = escape(request.args.get('q'))
    cursor.execute(f"SELECT * FROM records WHERE name = '{value}'")
    return 'ok'
"""
    analysis = analyze_python("app.py", source)
    flows = trace_flows({"app.py": analysis})
    assert flows
    assert flows[0]["status"] == "unsanitized"


def test_numeric_conversion_remains_valid_for_sql_numeric_input():
    source = """
from flask import Flask, request
app = Flask(__name__)
@app.route('/query')
def query():
    value = int(request.args.get('id'))
    cursor.execute(f"SELECT * FROM records WHERE id = {value}")
    return 'ok'
"""
    analysis = analyze_python("app.py", source)
    flows = trace_flows({"app.py": analysis})
    assert flows
    assert flows[0]["status"] == "sanitized"



def test_django_urlpatterns_and_request_user_auth_context_are_detected():
    source = """
from django.urls import path
from django.contrib.auth.decorators import login_required
urlpatterns = []
@login_required
def account_view(request):
    if request.user.is_authenticated and request.user.has_perm("accounts.view_account"):
        return "ok"
    return "denied"
urlpatterns = [path("accounts/<int:pk>/", account_view, name="account")]
"""
    analysis = analyze_python("project/views.py", source)
    route = next(item for item in analysis["routes"] if item["path"].startswith("accounts/"))
    assert route["framework_route_source"] == "django_urlpatterns"
    assert route["auth_required"] is True
    assert route["authz_checked"] is True


# ==========================================================================
# Source section 3/5: test_step3_sast_workflow.py
# ==========================================================================
from security_analyzer.integrations.sast.agentic.workflow import PHASES, correlate_runtime, dedupe_and_calibrate  # noqa: E402

H = {"hypothesis_id": "h1", "file": "app.py", "line": 10, "category": "sql_injection",
     "status": "accepted", "confidence": 0.6, "flow": {"sink_type": "sql", "reachable": True}}


def test_nine_phases_in_order():
    assert len(PHASES) == 9 and PHASES[0] == "repository_reconnaissance"
    assert PHASES[-1] == "deduplication_and_risk_calibration"


def test_phase9_dedupes_root_cause_and_calibrates():
    out = dedupe_and_calibrate([H, {**H, "hypothesis_id": "h2"}, {**H, "hypothesis_id": "h3", "line": 99}])
    assert len(out) == 2 and out[0]["duplicate_ids"] == ["h2"]  # same root cause merged, IDs kept
    assert out[0]["confidence"] > 0.6  # accepted + reachable calibrated up


def test_unaccepted_hypothesis_confidence_capped():
    out = dedupe_and_calibrate([{**H, "status": "needs_human_review", "confidence": 0.9}])
    assert out[0]["confidence"] <= 0.5


def test_source_only_never_runtime_confirmed():
    out = correlate_runtime([H], runtime_routes=None)
    assert out[0]["runtime_status"] == "source_only" and not out[0]["runtime_correlated"]
    matched = correlate_runtime([{**H, "route": "/x", "method": "GET"}], [{"method": "GET", "path": "/x"}])
    assert matched[0]["runtime_correlated"]


# ==========================================================================
# Source section 4/5: test_step5_supply_chain__step6_adaptive_intelligence.py
# ==========================================================================
# ============================================================================
# merged from test_step5_supply_chain.py
# ============================================================================
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

from security_analyzer.integrations.sast.supply_chain import (  # noqa: E402
    build_dependency_graph,
    normalize_sbom,
)


def _cyclonedx():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:example",
        "metadata": {"timestamp": "2026-11-30T00:00:00Z"},
        "components": [
            {"type": "library", "bom-ref": "pkg:pypi/alpha@1.0",
             "name": "alpha", "version": "1.0", "purl": "pkg:pypi/alpha@1.0"},
            {"type": "library", "bom-ref": "pkg:pypi/beta@2.0",
             "name": "beta", "version": "2.0", "purl": "pkg:pypi/beta@2.0"},
        ],
        "dependencies": [
            {"ref": "pkg:pypi/alpha@1.0", "dependsOn": ["pkg:pypi/beta@2.0"]},
        ],
        "vulnerabilities": [
            {"id": "CVE-2026-1234", "ratings": [{"severity": "high"}],
             "affects": [{"ref": "pkg:pypi/beta@2.0"}],
             "description": "Example advisory"},
        ],
    }


def test_cyclonedx_normalization_and_dependency_graph_are_deterministic():
    normalized = normalize_sbom(_cyclonedx())
    graph = build_dependency_graph(normalized)
    assert normalized["component_count"] == 2
    assert normalized["dependency_count"] == 1
    assert normalized["vulnerability_count"] == 1
    assert graph["node_count"] == 2
    assert graph["edge_count"] == 1
    assert graph["status"] == "inventory_only"
    assert "do not prove runtime reachability" in graph["warning"]


def test_sbom_parser_never_copies_arbitrary_component_properties():
    payload = _cyclonedx()
    payload["components"][0]["properties"] = [{"name": "secret", "value": "SHOULD_NOT_PERSIST"}]
    normalized = normalize_sbom(payload)
    assert "SHOULD_NOT_PERSIST" not in json.dumps(normalized)


def test_sbom_rejects_unknown_format_and_processes_component_lists_beyond_old_cap():
    with pytest.raises(ValueError, match="Unsupported SBOM"):
        normalize_sbom({"components": []})
    components = [
        {"name": f"component-{index}", "version": "1.0", "bom-ref": f"ref-{index}"}
        for index in range(50001)
    ]
    normalized = normalize_sbom({"bomFormat": "CycloneDX", "components": components})
    assert normalized["component_count"] == 50001


def test_spdx_ingestion_creates_dependency_edges():
    normalized = normalize_sbom({
        "spdxVersion": "SPDX-2.3",
        "documentNamespace": "https://example.test/spdx",
        "packages": [
            {"SPDXID": "SPDXRef-A", "name": "alpha", "versionInfo": "1.0"},
            {"SPDXID": "SPDXRef-B", "name": "beta", "versionInfo": "2.0"},
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-A", "relationshipType": "DEPENDS_ON",
             "relatedSpdxElement": "SPDXRef-B"},
        ],
    })
    graph = build_dependency_graph(normalized)
    assert normalized["source_format"] == "SPDX"
    assert graph["node_count"] == 2
    assert graph["edge_count"] == 1


def test_source_runtime_correlation_uses_single_canonical_artifact(tmp_path):
    from security_analyzer.correlation.source_runtime import correlate_source_runtime

    class Workspace:
        def __init__(self):
            self.paths = []

        def write_json_atomic(self, path, payload):
            self.paths.append(path)

    workspace = Workspace()
    result = correlate_source_runtime(
        [{"fingerprint": "src-1", "path": "src/app.py"}],
        [{"observation_id": "run-1", "source_path": "src/app.py", "route": "/api/items"}],
        workspace=workspace,
    )
    assert workspace.paths == ["analysis/source_runtime_correlation.json"]
    assert result["stage_id"] == "source_runtime_correlation"
    assert result["scan_id"] == ""


def test_diff_dependency_scan_skips_when_no_manifest_changed(tmp_path):
    from security_analyzer.integrations.sast.engine import SourceAnalysisEngine

    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("print('hello')", encoding="utf-8")
    workspace = type("Workspace", (), {"scan_id": "scan-test",
                                      "write_json_atomic": lambda *args: None})()
    engine = SourceAnalysisEngine(workspace, source)
    result = engine.run_dependency_audit(paths=[source / "app.py"])
    assert result.status == "skipped"
    assert result.error_code == "no_dependency_manifests_changed"


def test_history_secret_scan_is_skipped_for_non_git_source(tmp_path):
    from security_analyzer.integrations.sast.engine import SourceAnalysisEngine

    source = tmp_path / "source"
    source.mkdir()
    workspace = type("Workspace", (), {"scan_id": "scan-test",
                                      "write_json_atomic": lambda *args: None})()
    result = SourceAnalysisEngine(workspace, source).run_secret_history_scan()
    assert result.status == "skipped"
    assert result.error_code == "source_is_not_git_repository"


def test_sbom_scan_persists_bom_and_graph_as_stage_artifacts(tmp_path):
    from security_analyzer.integrations.sast.engine import SourceAnalysisEngine

    source = tmp_path / "source"
    source.mkdir()
    (source / "requirements.txt").write_text("alpha==1.0\n", encoding="utf-8")

    class Workspace:
        scan_id = "scan-sbom"

        def __init__(self):
            self.artifacts = {}

        def write_json_atomic(self, path, payload):
            self.artifacts[path] = payload

    class Runner:
        timeout_sec = 60

        def run(self, executable, args, *, cwd):
            assert executable == "trivy"
            assert "--format" in args and "cyclonedx" in args
            return 0, json.dumps(_cyclonedx()), ""

    workspace = Workspace()
    engine = SourceAnalysisEngine(workspace, source, runner=Runner())
    result = engine.run_sbom()
    assert result.status == "findings"
    assert result.findings[0].verified is False
    assert "analysis/source/sbom.cyclonedx.json" in workspace.artifacts
    assert "analysis/source/dependency_graph.json" in workspace.artifacts
    assert workspace.artifacts["analysis/source/sbom.cyclonedx.json"]["scan_id"] == "scan-sbom"
    assert workspace.artifacts["analysis/source/dependency_graph.json"]["stage_id"] == "source_intake_analysis"


def test_container_image_scan_uses_only_explicit_local_archive(tmp_path):
    from security_analyzer.integrations.cloud.stage import _scan_container_image_archives

    source = tmp_path / "source"
    source.mkdir()
    archive = source / "image.tar"
    archive.write_bytes(b"local image archive")

    class Workspace:
        scan_id = "scan-image"

        def write_json_atomic(self, path, payload):
            raise AssertionError("normalization should not write an artifact here")

    class FakeCli:
        def __init__(self):
            self.argv = None

        def json(self, argv):
            self.argv = list(argv)
            return {
                "Results": [{
                    "Target": "image.tar",
                    "Vulnerabilities": [{
                        "VulnerabilityID": "CVE-2026-9999",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.0",
                        "FixedVersion": "1.1",
                        "Severity": "HIGH",
                    }],
                }]
            }, {"status": "SUCCESS", "duration_sec": 0.2}

    cli = FakeCli()
    ctx = type("Context", (), {"workspace": Workspace()})()
    assets, findings, statuses = _scan_container_image_archives(
        ctx, source, cli, {"container_image_archives": ["image.tar"]},
    )
    assert cli.argv[:4] == ["trivy", "image", "--input", str(archive)]
    assert "registry" not in " ".join(cli.argv).lower()
    assert len(assets) == 1 and len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["verdict"] == "LIKELY"
    assert statuses[0]["status"] == "SUCCESS"


def test_container_image_scan_rejects_symlinked_archives(tmp_path):
    from security_analyzer.integrations.cloud.stage import _scan_container_image_archives

    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "outside.tar"
    outside.write_bytes(b"outside")
    (source / "image.tar").symlink_to(outside)

    class Workspace:
        scan_id = "scan-image"

    class FakeCli:
        def json(self, argv):
            raise AssertionError("must not execute Trivy for a symlink")

    ctx = type("Context", (), {"workspace": Workspace()})()
    assets, findings, statuses = _scan_container_image_archives(
        ctx, source, FakeCli(), {"container_image_archives": ["image.tar"]},
    )
    assert not assets and not findings
    assert statuses[0]["reason"] == "symlink_not_allowed"


def test_cloud_image_archive_settings_are_bounded_and_relative():
    from security_analyzer.core.config_validation import validate_settings
    from security_analyzer.core.exceptions import ConfigurationError

    valid = validate_settings({
        "cloud_assessment": {"container_image_archives": ["artifacts/image.tar"]}
    })
    assert valid["cloud_assessment"]["container_image_archives"] == ["artifacts/image.tar"]
    with pytest.raises(ConfigurationError):
        validate_settings({"cloud_assessment": {"container_image_archives": ["../outside.tar"]}})
    with pytest.raises(ConfigurationError):
        validate_settings({"cloud_assessment": {"container_image_archives": ["registry/image:latest"]}})


# ============================================================================
# merged from test_step6_adaptive_intelligence.py
# ============================================================================
from security_analyzer.intelligence.attack_graph import build_attack_surface_graph  # noqa: E402
from security_analyzer.intelligence.coverage_engine import CoverageEngine  # noqa: E402
from security_analyzer.intelligence.coverage_registry import EndpointCoverageRegistry  # noqa: E402
from security_analyzer.intelligence.investigation_memory import InvestigationMemory  # noqa: E402
from security_analyzer.intelligence.priority_engine import PriorityEngine  # noqa: E402


class Workspace:
    def __init__(self, root: Path, scan_id: str = "scan-step6"):
        self.root = root
        self.scan_id = scan_id
        self.root.mkdir(parents=True, exist_ok=True)

    def resolve_path(self, relative: str) -> Path:
        path = (self.root / relative).resolve()
        if self.root.resolve() not in path.parents and path != self.root.resolve():
            raise ValueError("path escape")
        return path

    def read_json(self, relative: str):
        return json.loads(self.resolve_path(relative).read_text(encoding="utf-8"))

    def write_json_atomic(self, relative: str, payload):
        path = self.resolve_path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(path.suffix + ".tmp")
        temp.write_text(json.dumps(payload), encoding="utf-8")
        temp.replace(path)

    def append_jsonl(self, relative: str, payload):
        path = self.resolve_path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(payload) + "\n")


def endpoint(endpoint_id="ep-1", url="https://app.example.test/api/orders?order_id=123", **extra):
    from urllib.parse import urlsplit
    parsed = urlsplit(url)
    return {
        "endpoint_id": endpoint_id, "url": url, "canonical_url": url,
        "hostname": parsed.hostname, "path": parsed.path, "method": "GET",
        "scope_status": "in_scope", "excluded": False, "discovered": True,
        "reachable": True, "authenticated": True, "auth_contexts": ["worker"],
        "discovery_sources": ["browser_capture"], "sample_query_params": {"order_id": "REDACTED"},
        **extra,
    }


def test_attack_graph_filters_out_of_scope_and_redacts_query_values():
    graph = build_attack_surface_graph(
        scan_id="scan-step6",
        assets=[{"hostname": "app.example.test", "root_domain": "example.test",
                 "in_scope": True, "technologies": ["React", "FastAPI"]}],
        endpoints=[endpoint(), endpoint("ep-out", "https://outside.invalid/admin", scope_status="out_of_scope")],
        coverage={"hypotheses": [{"hypothesis_id": "h1", "endpoint_id": "ep-1",
                                  "vulnerability_class": "idor", "verification_status": "UNVERIFIED"}],
                  "tests": []},
    )
    assert graph["summary"]["node_types"]["endpoint"] == 1
    assert graph["summary"]["hypothesis_nodes"] == 1
    assert all("outside.invalid" not in json.dumps(node) for node in graph["nodes"])
    assert "order_id=123" not in json.dumps(graph)
    assert any(edge["relation"] == "accepts_parameter" for edge in graph["edges"])
    assert graph["candidate_paths"][0]["status"] == "hypothesis_only"


def test_coverage_engine_counts_attempted_failed_blocked_skipped_and_verified(tmp_path):
    ws = Workspace(tmp_path)
    registry = EndpointCoverageRegistry(ws)
    registry.register_endpoints([endpoint()])
    registry.register_identity("worker", authenticated=True, role="worker")
    registry.record_test(endpoint_id="ep-1", vulnerability_class="idor", identity_id="worker",
                         status="COMPLETED", outcome="reported", evidence="candidate",
                         verification_status="VERIFIED", finding_id="finding-1", evidence_ids=["ev-1"],
                         source="stage19_verification", stage_id="evidence_verification")
    registry.record_test(endpoint_id="ep-1", vulnerability_class="xss", identity_id="worker",
                         status="FAILED", reason="browser timeout")
    registry.record_test(endpoint_id="ep-1", vulnerability_class="ssrf", identity_id="worker",
                         status="BLOCKED", reason="approval required")
    registry.record_test(endpoint_id="ep-1", vulnerability_class="csrf", identity_id="worker",
                         status="SKIPPED", reason="not selected")
    registry.flush()
    result = CoverageEngine(ws).analyze()
    assert result["counts"]["attempted"] == 4
    assert result["counts"]["verified"] == 1
    assert result["counts"]["failed"] == 1
    assert result["counts"]["blocked"] == 1
    assert result["counts"]["skipped"] == 1


def test_priority_engine_ranks_sensitive_unresolved_endpoint_first():
    graph = {
        "scan_id": "scan-step6",
        "nodes": [{"node_id": "n1", "type": "endpoint", "key": "ep-1",
                   "label": "POST https://app.example.test/admin/payment",
                   "attributes": {"url": "https://app.example.test/admin/payment", "method": "POST", "authenticated": True}},
                  {"node_id": "n2", "type": "endpoint", "key": "ep-2",
                   "label": "GET https://app.example.test/help", "attributes": {"url": "https://app.example.test/help", "method": "GET"}}]
    }
    coverage = {"gaps": [
        {"kind": "endpoint_never_tested", "endpoint_id": "ep-1"},
        {"kind": "test_incomplete", "endpoint_id": "ep-1", "vulnerability_class": "idor"},
        {"kind": "endpoint_never_tested", "endpoint_id": "ep-2"},
    ]}
    result = PriorityEngine().rank(graph=graph, coverage=coverage, max_tasks=10, budget_units=10)
    assert result["priorities"][0]["endpoint_id"] == "ep-1"
    assert result["status"] == "priority_recommendations_only"
    assert result["priorities"][0]["score"] <= 100


def test_structured_memory_is_unverified_and_search_excludes_invalidated(tmp_path):
    ws = Workspace(tmp_path)
    memory = InvestigationMemory(ws)
    record = memory.record(agent_id="agent-1", kind="hypothesis",
                           content="Potential IDOR on order endpoint",
                           endpoint_id="ep-1", vulnerability_class="idor",
                           technology_fingerprint="fp-a")
    assert record["verification_state"] == "UNVERIFIED"
    assert memory.search(endpoint_id="ep-1")
    assert memory.invalidate_endpoint("ep-1", current_fingerprint="fp-b", reason="technology changed") == 1
    assert memory.search(endpoint_id="ep-1") == []
    assert memory.search(endpoint_id="ep-1", include_history=True)[0]["state"] == "invalidated"


def test_agents_cannot_write_verified_fact(tmp_path):
    ws = Workspace(tmp_path)
    memory = InvestigationMemory(ws)
    with pytest.raises(PermissionError):
        memory.record(agent_id="agent-1", kind="verified_fact", content="confirmed", source="agent")


def test_verified_fact_requires_matching_stage19_registry_record(tmp_path):
    ws = Workspace(tmp_path)
    registry = EndpointCoverageRegistry(ws)
    registry.register_endpoints([endpoint()])
    registry.record_test(endpoint_id="ep-1", vulnerability_class="idor", identity_id="anonymous",
                         status="COMPLETED", outcome="reported", evidence="Stage 19 confirmation",
                         evidence_ids=["ev-1"], verification_status="VERIFIED", finding_id="finding-1",
                         source="stage19_verification", stage_id="evidence_verification")
    registry.flush()
    memory = InvestigationMemory(ws)
    fact = memory.record_verified_fact(endpoint_id="ep-1", vulnerability_class="idor",
                                       finding_id="finding-1", content="Stage 19 confirmed IDOR",
                                       evidence_refs=("ev-1",))
    assert fact["verification_state"] == "VERIFIED"
    with pytest.raises(PermissionError):
        memory.record_verified_fact(endpoint_id="ep-1", vulnerability_class="idor",
                                    finding_id="wrong-id", content="fake verified fact")


def test_memory_ttl_expiration(tmp_path):
    ws = Workspace(tmp_path)
    memory = InvestigationMemory(ws)
    row = memory.record(agent_id="agent-1", kind="historical_observation",
                        content="Old observation", ttl_days=1)
    with memory._lock:
        memory._records[row["memory_id"]]["expires_at"] = "2000-01-01T00:00:00+00:00"
    assert memory.expire() == 1
    assert memory.search() == []


def test_graph_does_not_treat_memory_or_hypothesis_as_verified_finding():
    graph = build_attack_surface_graph(
        scan_id="scan-step6", assets=[{"hostname": "app.example.test", "in_scope": True}],
        endpoints=[endpoint()],
        coverage={"hypotheses": [{"hypothesis_id": "h-1", "endpoint_id": "ep-1",
                                  "vulnerability_class": "ssrf", "verification_status": "UNVERIFIED"}],
                  "tests": []},
    )
    assert graph["summary"]["verified_finding_nodes"] == 0
    assert graph["summary"]["hypothesis_nodes"] == 1


def test_orchestrator_hydrates_browser_api_source_and_proxy_artifacts(tmp_path):
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
    from security_analyzer.intelligence.orchestrator import refresh_scan_intelligence
    from security_analyzer.models.endpoint import EndpointRecord

    manager = WorkspaceManager(project_root=tmp_path)
    manager.init_scan("https://app.example.test", scan_id="scan-step6")
    inventory = UnifiedEndpointInventory(manager)
    inventory.upsert_asset("app.example.test", root_domain="example.test",
                           source="domain_enumeration", technologies=["React", "FastAPI"])
    inventory.upsert_endpoint(EndpointRecord(
        endpoint_id="ep-1", url="https://app.example.test/api/orders",
        canonical_url="https://app.example.test/api/orders", method="GET",
        scheme="https", hostname="app.example.test", port=443, path="/api/orders",
        query_param_names=["order_id"], sample_query_params={"order_id": "REDACTED"},
        discovery_sources=["browser_capture", "api_js_intelligence"],
        auth_contexts=["worker"], scope_status="in_scope", authenticated=True,
        reachable=True,
    ))
    inventory.save(stage_id="test_inventory")
    artifacts = {
        "analysis/api_catalog.json": {"operations": [{
            "operation_id": "getOrders", "method": "GET",
            "url": "https://app.example.test/api/orders", "query_params": ["order_id"],
            "source": "openapi",
        }]},
        "browser/crawl_routes.json": {"endpoints": [{
            "url": "https://app.example.test/api/orders", "method": "GET",
        }], "network_exchanges": [{
            "exchange_id": "browser-ex-1", "sanitized_url": "https://app.example.test/api/orders",
            "method": "GET", "status_code": 200,
        }]},
        "analysis/source_intake.json": {"findings": [{
            "fingerprint": "source-fp-1", "path": "app/routes/orders.py",
            "rule_id": "taint-flow", "severity": "medium",
        }]},
        "analysis/source_runtime_correlations.json": {"correlations": [{
            "source_fingerprint": "source-fp-1", "route": "https://app.example.test/api/orders",
            "verified": False,
        }]},
    }
    manager.append_jsonl("logs/proxy_history.jsonl", {
        "event": "browser_capture", "request_id_hash": "hashed-id",
        "host": "app.example.test", "status": "200",
        "url": "https://app.example.test/api/orders", "method": "GET",
    })
    result = refresh_scan_intelligence(manager, artifacts=artifacts)
    assert result["summary"]["scope_expansion"] is False
    assert result["summary"]["findings_confirmed"] == 0
    node_types = result["graph"]["summary"]["node_types"]
    assert node_types["endpoint"] == 1
    assert node_types["api_operation"] == 1
    assert node_types["source_component"] == 1
    assert node_types["traffic_observation"] >= 1
    assert (manager.resolve_path("analysis/investigation_priorities.json")).is_file()


# ==========================================================================
# Source section 5/5: test_source_diff_scope__inspection.py
# ==========================================================================
# ============================================================================
# merged from test_source_diff_scope.py
# ============================================================================
import subprocess  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402

from security_analyzer.core.stage_registry import StageDefinition, StageStatus  # noqa: E402
from security_analyzer.integrations.sast.engine import SourceAnalysisEngine  # noqa: E402
from security_analyzer.integrations.sast.source_diff import changed_source_files  # noqa: E402
from security_analyzer.integrations.sast.stage import run_source_intake_analysis  # noqa: E402


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "source"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.email", "riftavyr-test@example.invalid")
    _git(root, "config", "user.name", "RIFTAVYR test")
    (root / "changed.py").write_text("print('base')\n", encoding="utf-8")
    (root / "untouched.py").write_text("print('safe')\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "base")
    return root


def test_diff_scope_returns_only_changed_existing_files(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _git(root, "switch", "-qc", "feature")
    (root / "changed.py").write_text("print('updated')\n", encoding="utf-8")
    (root / "new.py").write_text("print('new')\n", encoding="utf-8")
    (root / "deleted.py").write_text("print('deleted')\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "change source")
    (root / "deleted.py").unlink()
    _git(root, "add", "-u")
    _git(root, "commit", "-qm", "delete source")

    paths = changed_source_files(root, "main")
    assert {path.relative_to(root).as_posix() for path in paths} == {"changed.py", "new.py"}


def test_diff_scope_ignores_legacy_changed_file_cap_and_returns_all_changed_files(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _git(root, "switch", "-qc", "feature")
    (root / "changed.py").write_text("print('updated')\\n", encoding="utf-8")
    (root / "new.py").write_text("print('new')\\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "change source")

    paths = changed_source_files(root, "main", max_changed_files=1)
    assert {path.name for path in paths} == {"changed.py", "new.py"}


def test_diff_scope_uses_configured_git_timeout(tmp_path: Path, monkeypatch) -> None:
    import security_analyzer.integrations.sast.source_diff as source_diff

    root = _repo(tmp_path)
    original_run = source_diff.subprocess.run
    observed: list[float] = []

    def capture_run(*args, **kwargs):
        observed.append(kwargs["timeout"])
        return original_run(*args, **kwargs)

    monkeypatch.setattr(source_diff.subprocess, "run", capture_run)
    changed_source_files(root, "main", git_timeout_sec=240)

    assert observed == [10, 240]


def test_empty_diff_is_successful_and_records_zero_files(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", scan_id="empty-source-diff")
    ctx = SimpleNamespace(
        config={"source": {"path": str(root)},
                "source_scope": {"mode": "diff", "base_ref": "main"}},
        workspace=workspace,
        resource_governor=None,
    )

    result = run_source_intake_analysis(
        ctx, StageDefinition("source_intake_analysis", "Source intake", "test")
    )

    assert result.status is StageStatus.SUCCESS
    assert "Diff scope: 0 files" in result.summary
    assert result.metrics["source_files_total"] == 0
    artifact = workspace.read_json("analysis/source_intake.json")
    assert artifact["source_scope"] == {"mode": "diff", "base_ref": "main", "files_total": 0}


def test_diff_scope_rejects_option_like_or_invalid_refs(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    for ref in ("--help", "main;touch-bad", "../main"):
        with pytest.raises(ValueError, match="ref"):
            changed_source_files(root, ref)


class _FakeRunner:
    timeout_sec = 10

    def __init__(self, stdout: str) -> None:
        self.stdout = stdout
        self.args: list[str] = []

    def run(self, _tool: str, args: list[str], *, cwd: Path) -> tuple[int, str, str]:
        self.args = list(args)
        return 0, self.stdout, ""


def test_opengrep_receives_changed_paths_and_artifact_filters_other_files(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    for name in ("changed.py", "other.py"):
        (root / name).write_text("pass\n", encoding="utf-8")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule.yaml").write_text("rules: []\n", encoding="utf-8")
    stdout = json.dumps({"results": [
        {"path": "changed.py", "check_id": "rule.changed", "start": {"line": 1},
         "extra": {"message": "changed finding", "severity": "ERROR"}},
        {"path": "other.py", "check_id": "rule.other", "start": {"line": 1},
         "extra": {"message": "outside diff", "severity": "ERROR"}},
    ]})
    runner = _FakeRunner(stdout)
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", scan_id="source-diff")
    engine = SourceAnalysisEngine(workspace, root, rules_root=rules, runner=runner)

    result = engine.run_sast([root / "changed.py"], allowed_paths={"changed.py"})

    assert str(root / "changed.py") in runner.args
    assert str(root / "other.py") not in runner.args
    assert [finding.path for finding in result.findings] == ["changed.py"]


def test_full_scan_without_paths_keeps_legacy_full_tree_args(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    (root / "one.py").write_text("pass\n", encoding="utf-8")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule.yaml").write_text("rules: []\n", encoding="utf-8")
    runner = _FakeRunner('{"results": []}')
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://example.test", scan_id="source-full")
    engine = SourceAnalysisEngine(workspace, root, rules_root=rules, runner=runner)
    engine.run_sast()
    assert str(root) in runner.args


# ============================================================================
# merged from test_source_inspection.py
# ============================================================================
from security_analyzer.source_access import (  # noqa: E402
    list_readonly_source_roots,
    read_readonly_source_file,
)


def test_source_access_requires_explicit_read_only_mount(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    roots = list_readonly_source_roots([
        {"source_path": str(source), "workspace_subdir": "source", "read_only": False},
        {"source_path": str(source), "workspace_subdir": "source-ro", "read_only": True},
    ])
    assert [row["workspace_subdir"] for row in roots] == ["source-ro"]


def test_source_read_redacts_secret_assignments(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text('API_KEY = "super-secret"\nprint("hello")\n', encoding="utf-8")
    result = read_readonly_source_file(root, "app.py")
    assert result["status"] == "ok"
    assert "super-secret" not in result["content"]
    assert "[REDACTED" in result["content"]


def test_source_read_rejects_traversal_and_secret_files(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (tmp_path / "outside.py").write_text("secret", encoding="utf-8")
    (root / ".env").write_text("TOKEN=x", encoding="utf-8")
    assert read_readonly_source_file(root, "../outside.py")["status"] == "denied"
    assert read_readonly_source_file(root, ".env")["status"] == "denied"


def test_source_read_rejects_symlinks(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("print(1)", encoding="utf-8")
    (root / "linked.py").symlink_to(outside)
    assert read_readonly_source_file(root, "linked.py")["status"] == "denied"


def test_sast_runner_spools_output_without_enforcing_legacy_byte_ceiling(tmp_path: Path, monkeypatch) -> None:
    import sys

    from security_analyzer.integrations.sast import runner as runner_module
    from security_analyzer.integrations.sast.runner import SafeCommandRunner

    monkeypatch.setattr(runner_module.shutil, "which", lambda _name: sys.executable)
    runner = SafeCommandRunner(timeout_sec=10, max_output_bytes=4096)
    code, stdout, _stderr = runner.run(
        "opengrep", ["-c", "print('x' * 12000)"], cwd=tmp_path,
    )
    assert code == 0
    assert len(stdout.strip()) == 12000


def test_sast_route_inventory_has_no_5000_route_or_file_ceiling(tmp_path: Path) -> None:
    from security_analyzer.integrations.sast.routes import extract_routes

    source = tmp_path / "routes.py"
    source.write_text("\n".join(f"@app.get('/route-{index}')" for index in range(5100)), encoding="utf-8")
    routes = extract_routes(tmp_path)
    assert len(routes) == 5100


def test_agentic_repository_inventory_has_no_5000_file_ceiling(tmp_path: Path) -> None:
    from security_analyzer.integrations.sast.agentic.repository_inventory import build_inventory

    for index in range(5001):
        (tmp_path / f"source_{index}.py").write_text("pass\n", encoding="utf-8")
    inventory = build_inventory(tmp_path)
    assert inventory["file_count"] == 5001


# ============================================================================
# Merged from legacy tests/test_51_resume_pinning_and_stage_io_display.py
# ============================================================================
class _Workspace:
    def __init__(self, root: Path__51_resume_pinning_and_stag) -> None:
        self.root = root

    def resolve_path(self, rel: str) -> Path__51_resume_pinning_and_stag:
        return self.root / rel


def _orchestrator(tmp_path: Path__51_resume_pinning_and_stag, order: list[str], stages: dict) -> PipelineOrchestrator:
    orch = PipelineOrchestrator.__new__(PipelineOrchestrator)
    orch.ordered_ids = order
    orch.state = {"stages": stages}
    orch.workspace = _Workspace(tmp_path)
    return orch


def _entry(status: str, tmp_path: Path__51_resume_pinning_and_stag, artifact: str | None = "a.json", **extra) -> dict:
    arts = []
    if artifact:
        (tmp_path / artifact).write_text("{}")
        arts = [artifact]
    return {"status": status, "fingerprint": "fp", "artifacts": arts, "summary": "", "error": "", **extra}


# --- trusted resume prefix --------------------------------------------------------------------------

def test_prefix_stops_at_first_failed_stage(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    stages = {
        "s1": _entry("SUCCESS", tmp_path, "a.json"),
        "s2": _entry("SUCCESS", tmp_path, "b.json"),
        "s3": {**_entry("FAILED", tmp_path, None), "error": "cancelled"},
        "s4": _entry("SUCCESS", tmp_path, "c.json"),
    }
    orch = _orchestrator(tmp_path, ["s1", "s2", "s3", "s4"], stages)
    assert orch._trusted_resume_prefix() == {"s1", "s2"}


def test_prefix_requires_artifacts_on_disk(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    stages = {"s1": _entry("SUCCESS", tmp_path, "a.json"), "s2": _entry("SUCCESS", tmp_path, "b.json")}
    (tmp_path / "b.json").unlink()
    orch = _orchestrator(tmp_path, ["s1", "s2"], stages)
    assert orch._trusted_resume_prefix() == {"s1"}


def test_legit_skip_is_trusted_but_cancelled_skip_is_not(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    stages = {
        "s1": _entry("SUCCESS", tmp_path, "a.json"),
        "s2": {"status": "SKIPPED", "fingerprint": "", "artifacts": [], "summary": "No PCAP supplied", "error": ""},
        "s3": {"status": "SKIPPED", "fingerprint": "", "artifacts": [], "summary": "Scan cancelled before this stage ran", "error": ""},
    }
    orch = _orchestrator(tmp_path, ["s1", "s2", "s3"], stages)
    assert orch._trusted_resume_prefix() == {"s1", "s2"}


def test_partial_without_reusable_flag_is_rerun(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    stages = {"s1": _entry("PARTIAL", tmp_path, "a.json", reusable_partial=False)}
    assert _orchestrator(tmp_path, ["s1"], stages)._trusted_resume_prefix() == set()
    stages = {"s1": _entry("PARTIAL", tmp_path, "a.json", reusable_partial=True)}
    assert _orchestrator(tmp_path, ["s1"], stages)._trusted_resume_prefix() == {"s1"}


def test_auth_session_never_blocks_prefix(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    stages = {
        "s1": _entry("SUCCESS", tmp_path, "a.json"),
        "auth_session_lifecycle": _entry("SUCCESS", tmp_path, "auth.json"),
        "s3": _entry("SUCCESS", tmp_path, "c.json"),
    }
    orch = _orchestrator(tmp_path, ["s1", "auth_session_lifecycle", "s3"], stages)
    assert orch._trusted_resume_prefix() == {"s1", "s3"}


def test_running_stage_is_not_trusted(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    stages = {"s1": _entry("RUNNING", tmp_path, "a.json")}
    assert _orchestrator(tmp_path, ["s1"], stages)._trusted_resume_prefix() == set()


# --- pinned resume settings --------------------------------------------------------------------------

def _args(**kw) -> argparse.Namespace:
    base = dict(mode="deep", agents="off", output_root="output", scope=None)
    base.update(kw)
    return argparse.Namespace(**base)


def _write_scan(tmp_path: Path__51_resume_pinning_and_stag, scan_id: str, config: dict, scope: dict | None) -> None:
    scan = tmp_path / "output" / scan_id
    (scan / "meta").mkdir(parents=True)
    (scan / "meta" / "config_snapshot.json").write_text(json__51_resume_pinning_and_stag.dumps({"config": config}))
    if scope is not None:
        (scan / "scope_snapshot.json").write_text(json__51_resume_pinning_and_stag.dumps(scope))


def test_pin_restores_mode_and_agents(tmp_path: Path__51_resume_pinning_and_stag, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    _write_scan(tmp_path, "scan_1", {"scan_mode": "standard", "agents": {"enabled": True}}, None)
    args = _args(mode="deep", agents="off")
    cli._pin_resume_settings(args, "scan_1")
    assert (args.mode, args.agents) == ("standard", "on")


def test_pin_restores_saved_scope(tmp_path: Path__51_resume_pinning_and_stag, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    _write_scan(tmp_path, "scan_2", {"scan_mode": "deep", "agents": {"enabled": False}},
                {"allowed_domains": ["example.com"], "include_subdomains": True, "allowed_schemes": ["https"],
                 "allowed_ports": [443], "excluded_paths": [], "allow_private_ips": False})
    args = _args()
    cli._pin_resume_settings(args, "scan_2")
    assert args.scope is None


def test_pin_is_noop_without_snapshot(tmp_path: Path__51_resume_pinning_and_stag, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    args = _args(mode="quick", agents="on")
    cli._pin_resume_settings(args, "missing_scan")
    assert (args.mode, args.agents) == ("quick", "on")
    assert args.scope is None


# --- Input / Output display ------------------------------------------------------------------------

def _ui(tmp_path: Path__51_resume_pinning_and_stag):
    scan = tmp_path / "scan"
    (scan / "analysis").mkdir(parents=True)
    (scan / "analysis" / "a.json").write_text(json__51_resume_pinning_and_stag.dumps({"findings": []}))
    buf = io.StringIO()
    ui = PlainProgress(buf, target="t")
    ui.on_event({"type": "pipeline_start", "scan_dir": str(scan), "stages": [
        {"stage_id": "s1", "title": "One", "artifacts": ["analysis/a.json"], "inputs": []},
        {"stage_id": "s2", "title": "Two", "artifacts": ["analysis/b.json"], "inputs": ["analysis/a.json"]},
    ]})
    return ui, buf, scan


def test_stage_without_dependencies_prints_no_input(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    ui, buf, scan = _ui(tmp_path)
    ui.on_event({"type": "stage", "scan_dir": str(scan), "stage_id": "s1", "title": "One", "status": "SUCCESS",
                 "artifacts": ["analysis/a.json"], "duration_sec": 1})
    assert "Input    : no input taken" in buf.getvalue()
    assert "analysis/a.json" in buf.getvalue()


def test_stage_lists_existing_input_files(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    ui, buf, scan = _ui(tmp_path)
    ui.on_event({"type": "stage", "scan_dir": str(scan), "stage_id": "s2", "title": "Two", "status": "FAILED",
                 "error": "boom", "artifacts": [], "duration_sec": 1})
    out = buf.getvalue()
    assert "Input    : " in out and "analysis/a.json" in out
    assert "none (no output file generated)" in out


def test_missing_input_file_is_not_listed(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    ui, buf, scan = _ui(tmp_path)
    (scan / "analysis" / "a.json").unlink()
    ui.on_event({"type": "stage", "scan_dir": str(scan), "stage_id": "s2", "title": "Two", "status": "SKIPPED",
                 "artifacts": [], "duration_sec": 0})
    assert "no input taken" in buf.getvalue()


def test_reused_stage_prints_header_and_reused_label(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    ui, buf, scan = _ui(tmp_path)
    ui.on_event({"type": "stage", "scan_dir": str(scan), "stage_id": "s1", "title": "One", "status": "SUCCESS",
                 "artifacts": ["analysis/a.json"], "reused": True})
    out = buf.getvalue()
    assert "[Step 1/2] One" in out and "SUCCESS - reused" in out


def test_pipeline_start_does_not_print_stale_reused_blocks(tmp_path: Path__51_resume_pinning_and_stag) -> None:
    _ui_, buf, _scan = _ui(tmp_path)
    assert "reused" not in buf.getvalue()
