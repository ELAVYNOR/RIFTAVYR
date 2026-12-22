"""Security Analyzer step 13: consolidated reporting and export.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_26_stage20_consolidated_reporting_stage21_export.py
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





# ============================================================================
# Merged from legacy tests/test_26_stage20_consolidated_reporting_stage21_export.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_20_consolidated_reporting__21_report_export_history.py
# ==========================================================================
# ============================================================================
# merged from test_stage_20_consolidated_reporting.py
# ============================================================================
"""Stage 20 - consolidated_reporting: 9 tests (consolidated from the original per-topic test files)."""

from pathlib import Path  # noqa: E402

import pytest  # noqa: E402
import pytest as src1_pytest  # noqa: E402

from security_analyzer.core.coverage_tracker import CoverageTracker as src1_CoverageTracker  # noqa: E402
from security_analyzer.core.orchestrator import ExecutionContext as src1_ExecutionContext  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src1_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src1_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import STAGE_DEFINITIONS as src1_STAGE_DEFINITIONS  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src1_StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src1_WorkspaceManager  # noqa: E402
from security_analyzer.reporting import run_consolidated_reporting as src1_run_consolidated_reporting  # noqa: E402
from security_analyzer.reporting.coverage_analytics import CoverageAnalytics  # noqa: E402
from security_analyzer.reporting.html_renderer import HtmlRenderer  # noqa: E402
from security_analyzer.reporting.html_renderer import HtmlRenderer as src3_HtmlRenderer  # noqa: E402
from security_analyzer.reporting.markdown_renderer import MarkdownRenderer as src3_MarkdownRenderer  # noqa: E402
from security_analyzer.reporting.markdown_renderer import render_markdown_report  # noqa: E402
from security_analyzer.reporting.sarif_renderer import SarifRenderer  # noqa: E402
from security_analyzer.reporting.source_navigation import SourceNavigator  # noqa: E402
from security_analyzer.utils.redaction import scrub_text as src3_scrub_text  # noqa: E402


def test_scrub_text_masks_email_phone_and_tokens():
    text = 'mail bob@example.com call +91 98765 43210 token Bearer abcdef123456789'
    cleaned = src3_scrub_text(text)
    assert 'bob@example.com' not in cleaned
    assert '98765' not in cleaned
    assert 'abcdef123456789' not in cleaned


def test_report_renderers_redact_finding_text_before_escaping():
    secret = 'alice@example.com Bearer fake-token-123456789'
    report = {'confirmed_findings': [{'severity': 'HIGH', 'title': 'Sensitive test finding', 'finding_id': 'test-1', 'verdict': 'CONFIRMED', 'confidence': 0.9, 'category': 'test', 'description': secret, 'remediation': secret, 'resolved_evidence': [{'summary': secret, 'artifact_path': 'evidence.txt'}]}]}
    for rendered in (src3_MarkdownRenderer().render(report), src3_HtmlRenderer().render(report)):
        assert 'alice@example.com' not in rendered
        assert 'fake-token-123456789' not in rendered


def test_consolidated_report_verdict_separation_and_xss_escaping(tmp_path: Path) -> None:
    ws = src1_WorkspaceManager(project_root=tmp_path)
    scan_dir = ws.init_scan('https://example.com')
    engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['example.com']))
    cov = src1_CoverageTracker(ws)
    ws.write_json_atomic('scope_snapshot.json', engine.policy.to_dict())
    ws.write_json_atomic('verification/evidence/find_conf.json', {'schema_version': '1.0', 'scan_id': ws.scan_id, 'finding_id': 'find_conf'})
    ev_sha = ws.file_sha256('verification/evidence/find_conf.json')
    ws.write_json_atomic('verification/verified_findings.json', {'schema_version': '1.0', 'scan_id': ws.scan_id, 'stage_id': 'evidence_verification', 'findings': [{'finding_id': 'find_conf', 'title': 'Confirmed IDOR <script>alert(1)</script>', 'category': 'idor_bola', 'severity': 'HIGH', 'verdict': 'CONFIRMED', 'confidence': 0.95, 'asset_id': 'asset_1', 'endpoint_id': 'ep_1', 'identity_id': 'user_b', 'description': 'Cross-user access reproduced', 'evidence_ids': ['ev_1'], 'metadata': {'target_url': 'https://example.com/api/orders/102', 'severity_assessment': {'risk_score': 7.6, 'risk_band': 'HIGH', 'label': 'Internal ranking score (0-10). This is NOT a CVSS score.', 'cvss': None}}}, {'finding_id': 'find_rev', 'title': 'Mass Assignment Surface', 'category': 'mass_assignment_surface', 'severity': 'MEDIUM', 'verdict': 'NEEDS_HUMAN_REVIEW', 'confidence': 0.65, 'asset_id': 'asset_1', 'endpoint_id': 'ep_2', 'identity_id': 'user_a', 'description': 'Role field in schema', 'evidence_ids': [], 'metadata': {'target_url': 'https://example.com/api/users/1'}}, {'finding_id': 'find_tls', 'title': 'TLS 1.0 accepted', 'category': 'tls_legacy_protocol', 'severity': 'LOW', 'verdict': 'CONFIRMED', 'confidence': 0.95, 'asset_id': 'asset_1', 'endpoint_id': 'ep_tls', 'identity_id': 'anonymous', 'description': 'Legacy protocol negotiation succeeded', 'evidence_ids': [], 'metadata': {'target_url': 'https://example.com/'}}, {'finding_id': 'find_fp', 'title': 'Transient Glitch', 'category': 'idor_bola', 'severity': 'CRITICAL', 'verdict': 'FALSE_POSITIVE', 'confidence': 0.1, 'asset_id': 'asset_1', 'endpoint_id': 'ep_3', 'identity_id': 'user_b', 'description': 'Did not reproduce', 'evidence_ids': [], 'metadata': {'verification': {'reason': '403 Forbidden on replay'}}}], 'evidence_records': [{'evidence_id': 'ev_1', 'artifact_path': 'verification/evidence/find_conf.json', 'evidence_type': 'idor_differential_replay', 'summary': 'IDOR proof', 'sha256': ev_sha}]})
    ws.write_json_atomic('scan_state.json', {'schema_version': '2.0', 'scan_id': ws.scan_id, 'target': 'https://example.com', 'overall_status': 'SUCCESS', 'stages': {'evidence_verification': {'status': 'SUCCESS', 'fingerprint': 'test', 'artifacts': ['verification/verified_findings.json']}, 'nuclei_assessment': {'status': 'SKIPPED', 'summary': 'Nuclei unavailable'}}})
    ctx = src1_ExecutionContext(target='https://example.com', workspace=ws, scope_engine=engine, coverage=cov, config={})
    rep_def = next(s for s in src1_STAGE_DEFINITIONS if s.stage_id == 'consolidated_reporting')
    res = src1_run_consolidated_reporting(ctx, rep_def)
    assert res.status == src1_StageStatus.SUCCESS
    for artifact in (
        "reports/ai_usage.json",
        "reports/agent_activity.json",
        "reports/coverage_analytics.json",
    ):
        assert ws.resolve_path(artifact).is_file(), artifact
    assert ws.resolve_path("reports/security_report.json").is_file()
    assert ws.resolve_path("reports/security_report.md").is_file()
    # HTML, PDF and SARIF belong exclusively to the final export stage.
    for artifact in ("reports/security_report.html", "reports/security_report.pdf",
                     "reports/security_report.sarif.json"):
        assert not ws.resolve_path(artifact).exists(), artifact
    rep_json = ws.read_json('reports/security_report.json')
    assert rep_json['summary']['confirmed_count'] == 2
    assert rep_json['summary']['confirmed_vulnerability_count'] == 1
    assert rep_json['summary']['confirmed_configuration_count'] == 1
    assert len(rep_json['confirmed_vulnerabilities']) == 1
    assert len(rep_json['confirmed_configuration_issues']) == 1
    assert rep_json['summary']['confirmed_by_severity']['HIGH'] == 1
    assert rep_json['summary']['confirmed_by_severity']['CRITICAL'] == 0
    assert rep_json['summary']['review_queue_count'] == 1
    assert rep_json['summary']['suppressed_false_positives_count'] == 1
    assert rep_json['summary']['ai_final_review']['executed'] is False
    assert rep_json['summary']['ai_reruns']['requested'] == 0
    assert rep_json['summary']['ai_usage']['known_cost_usd'] is None
    assert rep_json['summary']['ai_usage']['unknown_cost_calls'] == 0
    assert 'agent_activity' in rep_json and 'agent_activity' in rep_json['summary']
    assert 'provenance' in rep_json['confirmed_findings'][0]
    assert rep_json['filtered_findings_audit_index'] == []
    assert rep_json['confirmed_findings'][0]['resolved_evidence'][0]['verified_sha256'] == ev_sha
    md_text = (scan_dir / 'reports/security_report.md').read_text(encoding='utf-8')
    assert '## 3. Confirmed Vulnerabilities' in md_text
    assert '## 3b. Confirmed Configuration Issues' in md_text
    assert 'Internal ranking (not CVSS)' in md_text
    assert '## 3c. Incomplete Coverage' in md_text
    assert '## 5. Findings Requiring Human Review' in md_text
    assert '## 6. Suppressed False Positives' in md_text
    html_text = HtmlRenderer().render(rep_json)
    assert '<script>alert(1)</script>' not in html_text
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html_text
    assert 'Internal ranking (not CVSS)' in html_text


def test_sarif_emits_21_and_source_location():
    report={"scan_id":"scan1","overall_pipeline_status":"SUCCESS","confirmed_findings":[{
        "finding_id":"f1","category":"xss","title":"XSS","severity":"HIGH","verdict":"CONFIRMED",
        "description":"reflected","metadata":{"source_location":{"path":"src/app.py","start_line":12}}
    }]}
    payload=SarifRenderer().render(report)
    assert payload["version"]=="2.1.0"
    assert payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"]==12
    rule=payload["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"]=="8.0"


def test_sarif_runtime_finding_does_not_invent_source_location():
    report={"scan_id":"scan1","confirmed_findings":[{
        "finding_id":"f-runtime","category":"missing_header","title":"Missing header",
        "severity":"HIGH","description":"Header missing on a web response.",
    }]}
    result=SarifRenderer().render(report)["runs"][0]["results"][0]
    assert "locations" not in result
    assert "synthetic_location" not in result["properties"]
    assert result["kind"] == "fail"


def test_coverage_does_not_count_partial_as_success():
    report={"coverage":{"stages":[{"status":"SUCCESS"},{"status":"PARTIAL"},{"status":"SKIPPED"}]}}
    result=CoverageAnalytics().summarize(report)
    assert result["stage_status_counts"]["SUCCESS"]==1
    assert result["successful_stage_ratio"]==pytest.approx(1/3)


def test_source_navigator_blocks_escape(tmp_path):
    root=tmp_path/"repo"; root.mkdir()  # noqa: E702
    outside=tmp_path/"secret.py"; outside.write_text("secret")  # noqa: E702
    nav=SourceNavigator(root)
    result=nav.resolve({"metadata":{"source_path":str(outside)}})
    assert result["available"] is False


def test_usage_tracker_handles_malformed_and_unknown_cost(tmp_path):
    from security_analyzer.reporting.usage_tracker import UsageTracker
    class Workspace:
        scan_id = "scan-usage"
        def resolve_path(self, rel):
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            return path
    workspace = Workspace()
    path = workspace.resolve_path("agent_runtime/llm_requests.jsonl")
    path.write_text(
        '{"scan_id":"scan-usage","agent_id":"api","model":"m1","outcome":"success","input_tokens":4,"output_tokens":6,"total_tokens":10,"cost_usd":null}\n'
        '{"scan_id":"scan-usage","input_tokens":"invalid"}\n',
        encoding="utf-8",
    )
    result = UsageTracker().summarize(workspace)
    assert result["calls"] == 1
    assert result["total_tokens"] == 10
    assert result["unknown_cost_calls"] == 1


def test_candidate_rows_are_labeled_unverified_and_escaped():
    report = {
        "scan_id": "scan-candidate",
        "summary": {},
        "coverage": {},
        "candidates": {"items": [{
            "origin": "agent", "verification_status": "rejected",
            "title": "<script>alert(1)</script>",
            "endpoint": "https://example.test/path",
        }]},
    }
    markdown = render_markdown_report(report)
    html = HtmlRenderer().render(report)
    assert "Candidates (Not Verified)" in markdown
    assert "https://example.test/path" in markdown
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert "not confirmed vulnerabilities" in html


# ============================================================================
# merged from test_stage_21_report_export_history.py
# ============================================================================
"""Stage 21 - report_export_history: 56 tests (consolidated from the original per-topic test files)."""

import ast  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import json as src1_json  # noqa: E402
import json as src2_json  # noqa: E402
import json as src3_json  # noqa: E402
import os as src3_os  # noqa: E402
import re  # noqa: E402
import time as src3_time  # noqa: E402
from http.server import BaseHTTPRequestHandler as src1_BaseHTTPRequestHandler  # noqa: E402
from pathlib import Path as src1_Path  # noqa: E402
from pathlib import Path as src2_Path  # noqa: E402
from pathlib import Path as src3_Path  # noqa: E402

import pytest as src2_pytest  # noqa: E402
import pytest as src3_pytest  # noqa: E402

from riftavyr_audit.project_verifier import ProjectVerifier  # noqa: E402
from scripts.benchmarks import benchmark_lab  # noqa: E402

src3_benchmark_score = benchmark_lab.score
from security_analyzer.cli import main as src2_main  # noqa: E402
from security_analyzer.cli import main as src3_main  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src2_CoverageTracker  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src3_CoverageTracker  # noqa: E402
from security_analyzer.core.exceptions import ArtifactValidationError as src1_ArtifactValidationError  # noqa: E402
from security_analyzer.core.exceptions import ArtifactValidationError as src3_ArtifactValidationError  # noqa: E402
from security_analyzer.core.exceptions import StageExecutionError as src2_StageExecutionError  # noqa: E402
from security_analyzer.core.exceptions import StageExecutionError as src3_StageExecutionError  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator as src1_PipelineOrchestrator  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator as src2_PipelineOrchestrator  # noqa: E402
from security_analyzer.core.orchestrator import PipelineOrchestrator as src3_PipelineOrchestrator  # noqa: E402
from security_analyzer.core.orchestrator import _strip_volatile_fields as src3__strip_volatile_fields  # noqa: E402
from security_analyzer.core.retention import cleanup_expired as src3_cleanup_expired  # noqa: E402
from security_analyzer.core.retention import find_expired_scans as src3_find_expired_scans  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src2_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src3_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src2_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src3_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import ArtifactSpec as src1_ArtifactSpec  # noqa: E402
from security_analyzer.core.stage_registry import ArtifactSpec as src2_ArtifactSpec  # noqa: E402
from security_analyzer.core.stage_registry import ArtifactSpec as src3_ArtifactSpec  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src1_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src2_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src3_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageResult as src1_StageResult  # noqa: E402
from security_analyzer.core.stage_registry import StageResult as src2_StageResult  # noqa: E402
from security_analyzer.core.stage_registry import StageResult as src3_StageResult  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src2_StageStatus  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src3_StageStatus  # noqa: E402
from security_analyzer.core.stage_registry import compute_overall_status as src1_compute_overall_status  # noqa: E402
from security_analyzer.core.stage_registry import load_validated_stage_artifact as src3_load_validated_stage_artifact  # noqa: E402
from security_analyzer.core.stage_registry import validate_stage_artifacts as src1_validate_stage_artifacts  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src2_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src3_WorkspaceManager  # noqa: E402
from security_analyzer.reporting.assessment_state import AssessmentState  # noqa: E402
from security_analyzer.reporting.run_comparison import RunComparison  # noqa: E402
from security_analyzer.ui.events import describe_artifact, fmt_duration, fmt_size, preview_file, status_symbol  # noqa: E402
from security_analyzer.ui.plain import PlainProgress  # noqa: E402

src3_REPO_ROOT = src3_Path(__file__).resolve().parents[1]

def src3__make_scan(root: Path, name: str, age_days: int) -> src3_Path:
    scan = root / name
    scan.mkdir(parents=True)
    state = scan / 'scan_state.json'
    state.write_text('{}', encoding='utf-8')
    old = src3_time.time() - age_days * 86400
    src3_os.utime(state, (old, old))
    return scan

src1_DEFS = (src1_StageDefinition('a', 'A', 't', artifacts=(src1_ArtifactSpec('a.json', ('schema_version', 'scan_id', 'stage_id')),)), src1_StageDefinition('b', 'B', 't', dependencies=('a',), artifacts=(src1_ArtifactSpec('b.json', ('schema_version', 'scan_id', 'stage_id')),)), src1_StageDefinition('c', 'C', 't', dependencies=('b',), artifacts=(src1_ArtifactSpec('c.json', ('schema_version', 'scan_id', 'stage_id')),)))

def src1__make(tmp_path: Path, config: dict | None=None, scan_id: str | None=None):
    ws = src1_WorkspaceManager(project_root=tmp_path, output_root_name='output')
    if scan_id:
        ws.load_scan(scan_id)
    else:
        ws.init_scan('https://t.example/')
    engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['t.example']))
    orch = src1_PipelineOrchestrator(target='https://t.example/', workspace=ws, scope_engine=engine, coverage=src1_CoverageTracker(ws), config=config or {}, definitions=src1_DEFS)
    calls: list[str] = []

    def runner(ctx, sd):
        calls.append(sd.stage_id)
        ctx.workspace.write_json_atomic(sd.artifacts[0].relative_path, {'schema_version': '1.0', 'scan_id': ctx.workspace.scan_id, 'stage_id': sd.stage_id})
        return src1_StageResult(sd.stage_id, src1_StageStatus.SUCCESS, 'ok', [sd.artifacts[0].relative_path])
    for definition in src1_DEFS:
        orch.register_runner(definition.stage_id, runner)
    return (orch, ws, calls)

def src3__make_orchestrator(tmp_path: Path, definitions: tuple[src3_StageDefinition, ...]):
    workspace = src3_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://example.test')
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['example.test']))
    coverage = src3_CoverageTracker(workspace)
    orchestrator = src3_PipelineOrchestrator(target='https://example.test', workspace=workspace, scope_engine=engine, coverage=coverage, config={}, definitions=definitions)
    return orchestrator

class src1__FullPipelineTestHandler(src1_BaseHTTPRequestHandler):

    def do_GET(self) -> None:
        if self.path == '/':
            html = "<html><head><title>App &lt;Home&gt;</title></head><body><a href='/api/public'>Public</a></body></html>"
            self._reply(200, 'text/html', html, {'Access-Control-Allow-Origin': 'https://untrusted-origin.example'})
        elif self.path == '/api/public':
            self._reply(200, 'application/json', '{"ok":true}')
        else:
            self._reply(404, 'text/plain', 'not found')

    def _reply(self, code: int, ctype: str, body: str, extra: dict[str, str] | None=None) -> None:
        raw = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return

class src1_Lab(src1_BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == '/':
            body, content_type = (b"<html><title>Lab</title><a href='/api/public/info'>x</a></html>", 'text/html')
        elif self.path == '/api/public/info':
            body, content_type = (src1_json.dumps({'name': 'lab', 'items': [1, 2, 3]}).encode(), 'application/json')
        else:
            body, content_type = (b'not found', 'text/plain')
        self.send_response(200 if self.path in {'/', '/api/public/info'} else 404)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def src2__orchestrator(tmp_path: Path):
    definitions = (src2_StageDefinition('foundation', 'Foundation', 'test', artifacts=(src2_ArtifactSpec('test/foundation.json', ('schema_version', 'scan_id', 'stage_id', 'ready')),)), src2_StageDefinition('middle', 'Middle', 'test', dependencies=('foundation',), artifacts=(src2_ArtifactSpec('test/middle.json', ('schema_version', 'scan_id', 'stage_id', 'ready')),)), src2_StageDefinition('requested', 'Requested', 'test', dependencies=('middle',), artifacts=(src2_ArtifactSpec('test/requested.json', ('schema_version', 'scan_id', 'stage_id', 'ready')),)), src2_StageDefinition('unrelated', 'Unrelated', 'test'))
    workspace = src2_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://example.test')
    orchestrator = src2_PipelineOrchestrator(target='https://example.test', workspace=workspace, scope_engine=src2_ScopeEngine(src2_ScopePolicy(allowed_domains=['example.test'])), coverage=src2_CoverageTracker(workspace), config={}, definitions=definitions)
    calls: list[str] = []

    def runner(ctx, stage_def):
        calls.append(stage_def.stage_id)
        relative = stage_def.artifacts[0].relative_path
        ctx.workspace.write_json_atomic(relative, {'schema_version': '1.0', 'scan_id': ctx.workspace.scan_id, 'stage_id': stage_def.stage_id, 'ready': True})
        return src2_StageResult(stage_id=stage_def.stage_id, status=src2_StageStatus.SUCCESS, summary='ok', artifacts=[relative])
    for definition in definitions:
        orchestrator.register_runner(definition.stage_id, runner)
    return (orchestrator, calls)

ROOT = Path(__file__).resolve().parents[1]

ALLOWED_TEXTUAL_HANDLERS = {"on_mount", "on_tree_node_selected"}

SCAN = ["src", "config", "docs", "scripts", "riftavyr_audit", "Dockerfile",
        "docker-compose.yml", "Makefile", "README.md", "pyproject.toml"]

SKIP = {"__pycache__", ".git", ".venv"}
ALLOWED_ATTRIBUTION_REFERENCES = {
    "docs/implementation_ledger.md",
    "docs/architecture/existing_architecture.md",
}

FORBIDDEN = [
    re.compile("st" + "rix", re.I),
    re.compile("use" + "st" + "rix", re.I),
    re.compile(r"riftavyr\.invalid"),
    re.compile(r"riftavyr_ai|RIFTAVYR_AI_"),
    re.compile("post" + "hog|scar" + r"f\.sh", re.I),
]

def _files():
    for name in SCAN:
        base = ROOT / name
        if base.is_file():
            yield base
        elif base.is_dir():
            for path in base.rglob("*"):
                if path.is_file() and not (SKIP & set(path.parts)) and path != Path(__file__):
                    yield path


@pytest.mark.skipif(not (Path(__file__).resolve().parents[1] / ".gitignore").exists(), reason="repository dotfiles (.gitignore/.dockerignore) are not part of this checkout")
def test_ignore_files_exist_and_cover_secrets():
    for name in ('.gitignore', '.dockerignore'):
        content = (src3_REPO_ROOT / name).read_text(encoding='utf-8')
        for required in ('.env', 'secrets/', 'output/', '__pycache__/'):
            assert required in content, f'{name} must contain {required}'
    assert (src3_REPO_ROOT / '.env.example').is_file()


def test_no_bytecode_in_source_tree():
    leftovers = [
        path for path in (src3_REPO_ROOT / 'src').rglob('*.pyc')
        if '__pycache__' not in path.parts
    ]
    assert leftovers == []


def test_cleanup_dry_run_keeps_data_and_execute_deletes_with_audit(tmp_path: Path):
    output_root = tmp_path / 'output'
    secrets_root = tmp_path / 'secrets'
    old_scan = src3__make_scan(output_root, 'old_scan', age_days=40)
    new_scan = src3__make_scan(output_root, 'new_scan', age_days=1)
    (secrets_root / 'old_scan').mkdir(parents=True)
    assert [path.name for path in src3_find_expired_scans(output_root, 30)] == ['old_scan']
    dry = src3_cleanup_expired(output_root, secrets_root, 30, execute=False)
    assert old_scan.exists() and (secrets_root / 'old_scan').exists()
    assert dry['executed'] is False
    real = src3_cleanup_expired(output_root, secrets_root, 30, execute=True)
    assert real['executed'] is True
    assert not old_scan.exists()
    assert not (secrets_root / 'old_scan').exists()
    assert new_scan.exists()
    audit_lines = (output_root / 'retention_audit.jsonl').read_text(encoding='utf-8').splitlines()
    assert any('"action": "deleted"' in line for line in audit_lines)


@pytest.mark.skipif(not (Path(__file__).resolve().parents[1] / ".gitignore").exists(), reason="repository dotfiles (.gitignore/.dockerignore) are not part of this checkout")
def test_repository_secret_ignore_files_exist_and_are_non_secret() -> None:
    root = src1_Path(__file__).resolve().parents[1]
    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")
    env_example = (root / ".env.example").read_text(encoding="utf-8")

    for required in (".env", "secrets/", "output/", "__pycache__/"):
        assert required in gitignore
        assert required in dockerignore

    assert "USER_A_PASSWORD=" in env_example
    assert "USER_B_TOKEN=" in env_example
    assert "real-" not in env_example.lower()


def test_artifacts_carry_provenance_and_stage_record(tmp_path):
    orch, ws, _ = src1__make(tmp_path)
    orch.run()
    provenance = ws.read_json('a.json')['provenance']
    assert provenance['producer_status'] == 'SUCCESS'
    assert provenance['input_fingerprint'] == orch.state['stages']['a']['fingerprint']
    entry = orch.state['stages']['a']
    assert entry['started_at'] and entry['finished_at'] and entry['config_hash']
    assert 'a.json' in entry['artifact_hashes']
    events = [src1_json.loads(line) for line in (ws.scan_dir / 'logs/execution.jsonl').read_text().splitlines()]
    assert any(event['event'] == 'stage_record' and event['stage_id'] == 'a' for event in events)
    assert (ws.scan_dir / 'meta/config_snapshot.json').is_file()


def test_stale_artifact_is_rejected(tmp_path):
    orch, ws, _ = src1__make(tmp_path)
    orch.run()
    payload = ws.read_json('a.json')
    payload['provenance']['input_fingerprint'] = 'old'
    ws.write_json_atomic('a.json', payload)
    with src1_pytest.raises(src1_ArtifactValidationError):
        src1_validate_stage_artifacts(ws, src1_DEFS[0], require_producer_state=True)


def test_failed_stage_skips_dependents_and_overall_fails(tmp_path):
    orch, _, _ = src1__make(tmp_path)
    orch.replace_runner('b', lambda _ctx, _sd: (_ for _ in ()).throw(RuntimeError('boom')))
    assert orch.run() == src1_StageStatus.FAILED
    assert orch.state['stages']['b']['status'] == 'FAILED'
    assert orch.state['stages']['c']['status'] == 'SKIPPED'


def test_zero_tested_targets_is_never_success(tmp_path):
    orch, _, _ = src1__make(tmp_path)

    def runner(ctx, _sd):
        ctx.workspace.write_json_atomic('a.json', {'schema_version': '1.0', 'scan_id': ctx.workspace.scan_id, 'stage_id': 'a'})
        return src1_StageResult('a', src1_StageStatus.SUCCESS, 'x', ['a.json'], metrics={'targets_total': 3, 'targets_tested': 0})
    orch.replace_runner('a', runner)
    orch.run(only_stages={'a'})
    assert orch.state['stages']['a']['status'] == 'PARTIAL'


def test_cancellation_keeps_partial_output_and_skips_rest(tmp_path):
    orch, ws, _ = src1__make(tmp_path)
    orch.replace_runner('b', lambda _ctx, _sd: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert orch.run() == src1_StageStatus.FAILED
    assert orch.state['cancelled'] is True
    assert orch.state['stages']['a']['status'] == 'SUCCESS'
    assert orch.state['stages']['c']['status'] == 'SKIPPED'
    assert ws.state_file.is_file()


def test_overall_status_rules():
    assert src1_compute_overall_status(['SUCCESS', 'SUCCESS']) == src1_StageStatus.SUCCESS
    assert src1_compute_overall_status(['SUCCESS', 'SKIPPED']) == src1_StageStatus.PARTIAL
    assert src1_compute_overall_status(['SUCCESS', 'FAILED', 'PARTIAL']) == src1_StageStatus.FAILED


def test_every_dependency_is_declared_and_verification_lists_all_producers():
    ids = {definition.stage_id for definition in src1_STAGE_DEFINITIONS}
    for definition in src1_STAGE_DEFINITIONS:
        assert set(definition.dependencies) <= ids
        assert set(definition.optional_dependencies) <= set(definition.dependencies)
    verification = next(d for d in src1_STAGE_DEFINITIONS if d.stage_id == 'evidence_verification')
    producers = {'security_review', 'online_security_checks', 'nuclei_assessment', 'network_packet_analysis', 'credential_security_audit', 'authorization_idor', 'business_logic_checks'}
    assert producers <= set(verification.dependencies)
    api_intel = next(d for d in src1_STAGE_DEFINITIONS if d.stage_id == 'api_js_intelligence')
    assert 'browser_capture' in api_intel.dependencies
    assert 'browser_capture' in api_intel.optional_dependencies
    report = next(d for d in src1_STAGE_DEFINITIONS if d.stage_id == 'consolidated_reporting')
    assert 'evidence_verification' in report.dependencies


def test_report_never_shows_pending_or_running(tmp_path):
    from security_analyzer.reporting.report_builder import ReportBuilder
    orch, ws, _ = src1__make(tmp_path)
    orch.run()
    state = ws.read_json('scan_state.json')
    state['overall_status'] = 'PENDING'
    state['stages']['c']['status'] = 'RUNNING'
    ws.write_json_atomic('scan_state.json', state)
    report = ReportBuilder(ws).build(stage_id='c')
    assert report['overall_pipeline_status'] == 'SUCCESS'
    assert {stage['stage_id']: stage['status'] for stage in report['coverage']['stages']}['c'] == 'SUCCESS'


def test_cli_scan_and_resume_accept_output_root():
    from security_analyzer.cli import build_parser
    parser = build_parser()
    assert parser.parse_args(['scan', '--target', 'https://t.example/', '--output-root', 'x']).output_root == 'x'
    assert parser.parse_args(['resume', '--scan-id', 's', '--output-root', 'x']).output_root == 'x'


def test_volatile_fields_are_removed_recursively():
    value = {'stable': 1, 'generated_at': 'one', 'nested': {'value': 2, 'timestamp': 'two'}, 'items': [{'recorded_at': 'three', 'name': 'x'}]}
    assert src3__strip_volatile_fields(value) == {'stable': 1, 'nested': {'value': 2}, 'items': [{'name': 'x'}]}


def test_unknown_optional_dependency_is_rejected(tmp_path: Path):
    definitions = (src3_StageDefinition('stage_a', 'A', 'test', optional_dependencies=('missing',)),)
    with src3_pytest.raises(src3_StageExecutionError, match='unknown dependencies'):
        src3__make_orchestrator(tmp_path, definitions)


def test_optional_skipped_dependency_does_not_block_consumer(tmp_path: Path):
    definitions = (src3_StageDefinition('optional', 'Optional', 'test'), src3_StageDefinition('consumer', 'Consumer', 'test', dependencies=('optional',), optional_dependencies=('optional',)))
    orchestrator = src3__make_orchestrator(tmp_path, definitions)
    orchestrator.state['stages']['optional']['status'] = src3_StageStatus.SKIPPED.value
    ok, reason, artifacts = orchestrator._collect_upstream_artifacts(orchestrator.definitions['consumer'])
    assert ok is True
    assert reason == ''
    assert artifacts == {}


def test_failed_optional_dependency_does_not_block_consumer(tmp_path: Path):
    definitions = (src3_StageDefinition('optional', 'Optional', 'test'), src3_StageDefinition('consumer', 'Consumer', 'test', dependencies=('optional',), optional_dependencies=('optional',)))
    orchestrator = src3__make_orchestrator(tmp_path, definitions)
    orchestrator.state['stages']['optional']['status'] = src3_StageStatus.FAILED.value
    ok, reason, artifacts = orchestrator._collect_upstream_artifacts(orchestrator.definitions['consumer'])
    assert ok is True
    assert reason == ''
    assert artifacts == {}
    assert orchestrator._upstream_stage_fingerprints(orchestrator.definitions['consumer']) == {
        'optional': 'OPTIONAL_FAILED'
    }


def test_anonymous_only_skipped_auth_dependency_is_consumable(tmp_path: Path):
    auth = src3_StageDefinition(
        "auth_session_lifecycle",
        "Authentication",
        "test",
        artifacts=(
            src3_ArtifactSpec(
                "analysis/auth_sessions.json",
                ("schema_version", "scan_id", "stage_id", "records"),
            ),
            src3_ArtifactSpec(
                "analysis/auth_brute_force_audit.json",
                ("schema_version", "scan_id", "stage_id", "status"),
            ),
        ),
    )
    consumer = src3_StageDefinition(
        "consumer",
        "Consumer",
        "test",
        dependencies=("auth_session_lifecycle",),
    )
    orchestrator = src3__make_orchestrator(tmp_path, (auth, consumer))
    ws = orchestrator.workspace
    ws.write_json_atomic(
        "analysis/auth_sessions.json",
        {
            "schema_version": "1.0",
            "scan_id": ws.scan_id,
            "stage_id": "auth_session_lifecycle",
            "records": [],
            "quality": {
                "available": True,
                "skipped": True,
                "anonymous_only": True,
            },
        },
    )
    ws.write_json_atomic(
        "analysis/auth_brute_force_audit.json",
        {
            "schema_version": "1.0",
            "scan_id": ws.scan_id,
            "stage_id": "auth_session_lifecycle",
            "status": "SKIPPED",
        },
    )
    orchestrator.state["stages"]["auth_session_lifecycle"].update({
        "status": src3_StageStatus.SKIPPED.value,
        "artifacts": [
            "analysis/auth_sessions.json",
            "analysis/auth_brute_force_audit.json",
        ],
    })

    ok, reason, artifacts = orchestrator._collect_upstream_artifacts(consumer)
    assert ok is True
    assert reason == ""
    assert "analysis/auth_sessions.json" in artifacts["auth_session_lifecycle"]


def test_skipped_auth_dependency_rejects_non_anonymous_artifact(tmp_path: Path):
    auth = src3_StageDefinition(
        "auth_session_lifecycle",
        "Authentication",
        "test",
        artifacts=(
            src3_ArtifactSpec(
                "analysis/auth_sessions.json",
                ("schema_version", "scan_id", "stage_id", "records"),
            ),
            src3_ArtifactSpec(
                "analysis/auth_brute_force_audit.json",
                ("schema_version", "scan_id", "stage_id", "status"),
            ),
        ),
    )
    consumer = src3_StageDefinition(
        "consumer",
        "Consumer",
        "test",
        dependencies=("auth_session_lifecycle",),
    )
    orchestrator = src3__make_orchestrator(tmp_path, (auth, consumer))
    ws = orchestrator.workspace
    ws.write_json_atomic(
        "analysis/auth_sessions.json",
        {
            "schema_version": "1.0",
            "scan_id": ws.scan_id,
            "stage_id": "auth_session_lifecycle",
            "records": [],
            "quality": {
                "available": True,
                "skipped": False,
                "anonymous_only": False,
            },
        },
    )
    ws.write_json_atomic(
        "analysis/auth_brute_force_audit.json",
        {
            "schema_version": "1.0",
            "scan_id": ws.scan_id,
            "stage_id": "auth_session_lifecycle",
            "status": "SKIPPED",
        },
    )
    orchestrator.state["stages"]["auth_session_lifecycle"].update({
        "status": src3_StageStatus.SKIPPED.value,
        "artifacts": [
            "analysis/auth_sessions.json",
            "analysis/auth_brute_force_audit.json",
        ],
    })

    ok, reason, artifacts = orchestrator._collect_upstream_artifacts(consumer)
    assert ok is False
    assert "not an anonymous-only result" in reason
    assert artifacts == {}


def test_artifact_loader_rejects_failed_producer_even_if_file_exists(tmp_path: Path):
    definitions = (src3_StageDefinition('producer', 'Producer', 'test', artifacts=(src3_ArtifactSpec('data/result.json', ('schema_version', 'scan_id', 'stage_id', 'items')),)),)
    orchestrator = src3__make_orchestrator(tmp_path, definitions)
    ws = orchestrator.workspace
    ws.write_json_atomic('data/result.json', {'schema_version': '1.0', 'scan_id': ws.scan_id, 'stage_id': 'producer', 'items': []})
    orchestrator.state['stages']['producer'].update({'status': src3_StageStatus.FAILED.value, 'artifacts': ['data/result.json']})
    ws.write_json_atomic('scan_state.json', orchestrator.state)
    assert src3_load_validated_stage_artifact(ws, 'producer', 'data/result.json') is None


def test_artifact_loader_requires_recorded_artifact_path(tmp_path: Path):
    definitions = (src3_StageDefinition('producer', 'Producer', 'test', artifacts=(src3_ArtifactSpec('data/result.json', ('schema_version', 'scan_id', 'stage_id', 'items')),)),)
    orchestrator = src3__make_orchestrator(tmp_path, definitions)
    ws = orchestrator.workspace
    ws.write_json_atomic('data/result.json', {'schema_version': '1.0', 'scan_id': ws.scan_id, 'stage_id': 'producer', 'items': []})
    orchestrator.state['stages']['producer'].update({'status': src3_StageStatus.SUCCESS.value, 'artifacts': []})
    ws.write_json_atomic('scan_state.json', orchestrator.state)
    assert src3_load_validated_stage_artifact(ws, 'producer', 'data/result.json') is None


def test_upstream_fingerprint_ignores_volatile_timestamps(tmp_path: Path):
    definitions = (src3_StageDefinition('producer', 'Producer', 'test', artifacts=(src3_ArtifactSpec('data/producer.json', ('schema_version', 'scan_id', 'stage_id', 'value')),)), src3_StageDefinition('consumer', 'Consumer', 'test', dependencies=('producer',)))
    orchestrator = src3__make_orchestrator(tmp_path, definitions)
    ws = orchestrator.workspace
    ws.write_json_atomic('data/producer.json', {'schema_version': '1.0', 'scan_id': ws.scan_id, 'stage_id': 'producer', 'value': 7, 'generated_at': '2026-01-01T00:00:00Z'})
    orchestrator.state['stages']['producer'].update({'status': src3_StageStatus.SUCCESS.value, 'fingerprint': 'producer-fp', 'artifacts': ['data/producer.json']})
    before = orchestrator.compute_stage_fingerprint(orchestrator.definitions['consumer'])
    ws.write_json_atomic('data/producer.json', {'schema_version': '1.0', 'scan_id': ws.scan_id, 'stage_id': 'producer', 'value': 7, 'generated_at': '2026-02-01T00:00:00Z'})
    after = orchestrator.compute_stage_fingerprint(orchestrator.definitions['consumer'])
    assert before == after


def test_reusable_partial_stage_is_skipped_on_resume(tmp_path: Path):
    definitions = (src3_StageDefinition('partial_stage', 'Partial Stage', 'test', artifacts=(src3_ArtifactSpec('data/partial.json', ('schema_version', 'scan_id', 'stage_id', 'items')),)),)
    orchestrator = src3__make_orchestrator(tmp_path, definitions)
    calls = {'count': 0}

    def runner(ctx, stage_def):
        calls['count'] += 1
        ctx.workspace.write_json_atomic('data/partial.json', {'schema_version': '1.0', 'scan_id': ctx.workspace.scan_id, 'stage_id': stage_def.stage_id, 'items': []})
        from security_analyzer.core.stage_registry import StageResult
        return StageResult(stage_id=stage_def.stage_id, status=src3_StageStatus.PARTIAL, summary='Optional capability unavailable; deterministic fallback used', artifacts=['data/partial.json'], reusable_partial=True)
    orchestrator.register_runner('partial_stage', runner)
    assert orchestrator.run(resume=False) == src3_StageStatus.PARTIAL
    assert calls['count'] == 1
    assert orchestrator.run(resume=True) == src3_StageStatus.PARTIAL
    assert calls['count'] == 1


def test_resume_rejects_artifact_modified_after_success(tmp_path: Path):
    definitions = (src3_StageDefinition('producer', 'Producer', 'test', artifacts=(src3_ArtifactSpec('data/result.json', ('schema_version', 'scan_id', 'stage_id', 'value')),)),)
    orchestrator = src3__make_orchestrator(tmp_path, definitions)

    def runner(ctx, stage_def):
        ctx.workspace.write_json_atomic('data/result.json', {'schema_version': '1.0', 'scan_id': ctx.workspace.scan_id, 'stage_id': stage_def.stage_id, 'value': 1})
        from security_analyzer.core.stage_registry import StageResult
        return StageResult(stage_id=stage_def.stage_id, status=src3_StageStatus.SUCCESS, artifacts=['data/result.json'])
    orchestrator.register_runner('producer', runner)
    orchestrator.run(resume=False)
    fingerprint = orchestrator.compute_stage_fingerprint(orchestrator.definitions['producer'])
    payload = orchestrator.workspace.read_json('data/result.json')
    payload['value'] = 2
    orchestrator.workspace.write_json_atomic('data/result.json', payload)
    assert orchestrator._can_reuse_completed_stage(orchestrator.definitions['producer'], fingerprint) is False


def test_coverage_tracker_restores_previous_scan_coverage_on_resume(tmp_path: Path):
    workspace = src3_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://example.test')
    first = src3_CoverageTracker(workspace, limits={'max_requests': 100})
    first.record_stage_coverage('domain_enumeration', status='SUCCESS', targets_total=15, targets_tested=15)
    first.record_target_tested('http_probing', 'https://example.test/api/orders?token=secret', status_code=200)
    first.record_request_failure('redirect_analysis', 'https://example.test/redirect?key=secret', 'timeout')
    first.record_skipped_check('directory_discovery', 'ffuf', 'not installed')

    resumed = src3_CoverageTracker(workspace, limits={'max_requests': 100})
    snapshot = resumed.snapshot()
    assert snapshot['stages']['domain_enumeration']['targets_tested'] == 15
    assert len(snapshot['tested_targets']) == 1
    assert len(snapshot['request_failures']) == 1
    assert len(snapshot['skipped_checks']) == 1
    assert 'secret' not in str(snapshot)

    resumed.record_stage_coverage('http_probing', status='PARTIAL', targets_total=20, targets_tested=10)
    after = src3_CoverageTracker(workspace).snapshot()
    assert after['stages']['domain_enumeration']['status'] == 'SUCCESS'
    assert after['stages']['http_probing']['status'] == 'PARTIAL'


def test_coverage_tracker_rejects_coverage_from_another_scan(tmp_path: Path):
    workspace = src3_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://example.test')
    workspace.write_json_atomic('coverage_summary.json', {
        'schema_version': '1.0',
        'scan_id': 'different-scan',
        'stages': {},
        'tested_targets': [],
        'out_of_scope_blocks': [],
        'request_failures': [],
        'skipped_checks': [],
    })
    with src3_pytest.raises(src3_ArtifactValidationError, match='different scan'):
        src3_CoverageTracker(workspace)


def test_failed_optional_stage_does_not_prevent_downstream_report_stage(tmp_path: Path):
    definitions = (
        src3_StageDefinition('optional_scanner', 'Optional scanner', 'analysis'),
        src3_StageDefinition(
            'report_consumer',
            'Report consumer',
            'reporting',
            dependencies=('optional_scanner',),
            optional_dependencies=('optional_scanner',),
            artifacts=(src3_ArtifactSpec('reports/consumer.json', ('schema_version', 'scan_id', 'stage_id', 'generated')),),
        ),
    )
    orchestrator = src3__make_orchestrator(tmp_path, definitions)
    consumer_calls = []

    def failed_optional(_ctx, _definition):
        return src3_StageResult(
            'optional_scanner',
            src3_StageStatus.FAILED,
            summary='Optional scanner failed',
            error='controlled test failure',
        )

    def report_consumer(ctx, definition):
        consumer_calls.append(definition.stage_id)
        ctx.workspace.write_json_atomic('reports/consumer.json', {
            'schema_version': '1.0',
            'scan_id': ctx.workspace.scan_id,
            'stage_id': definition.stage_id,
            'generated': True,
        })
        return src3_StageResult(
            definition.stage_id,
            src3_StageStatus.SUCCESS,
            summary='Report generated despite optional scanner failure',
            artifacts=['reports/consumer.json'],
        )

    orchestrator.register_runner('optional_scanner', failed_optional)
    orchestrator.register_runner('report_consumer', report_consumer)
    overall = orchestrator.run()
    assert overall == src3_StageStatus.FAILED
    assert consumer_calls == ['report_consumer']
    assert orchestrator.state['stages']['report_consumer']['status'] == 'SUCCESS'
    assert orchestrator.workspace.read_json('reports/consumer.json')['generated'] is True


def test_status_and_report_honor_custom_output_root(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr('security_analyzer.cli.load_settings', lambda _path: {})
    workspace = src3_WorkspaceManager(output_root_name='custom-scans')
    scan_dir = workspace.init_scan('https://example.test')
    workspace.write_json_atomic('scan_state.json', {'scan_id': workspace.scan_id, 'target': 'https://example.test', 'overall_status': 'PARTIAL', 'stages': {}})
    status_code = src3_main(['status', '--scan-id', workspace.scan_id, '--settings', 'unused.yaml', '--output-root', 'custom-scans'])
    status_payload = src3_json.loads(capsys.readouterr().out)
    assert status_code == 0
    assert src3_Path(status_payload['scan_dir']) == scan_dir
    report_code = src3_main(['report', '--scan-id', workspace.scan_id, '--settings', 'unused.yaml', '--output-root', 'custom-scans'])
    report_payload = src3_json.loads(capsys.readouterr().out)
    assert report_code == 0
    assert report_payload['scan_id'] == workspace.scan_id
    assert (scan_dir / 'reports/security_report.json').is_file()
    assert (scan_dir / 'reports/security_report.md').is_file()
    assert (scan_dir / 'reports/security_report.html').is_file()


def test_selected_stage_automatically_runs_transitive_dependencies(tmp_path: Path):
    orchestrator, calls = src2__orchestrator(tmp_path)
    status = orchestrator.run(resume=False, only_stages={'requested'})
    assert calls == ['foundation', 'middle', 'requested']
    assert orchestrator.state['stages']['unrelated']['status'] == 'PENDING'
    assert status == src2_StageStatus.PARTIAL
    events = [src2_json.loads(line) for line in orchestrator.workspace.execution_log_file.read_text().splitlines()]
    selection = next(item for item in events if item.get('event') == 'stage_selection_expanded')
    assert selection['requested_stage_ids'] == ['requested']
    assert selection['selected_stage_ids'] == ['foundation', 'middle', 'requested']


def test_selected_stage_rejects_unknown_ids(tmp_path: Path):
    orchestrator, _ = src2__orchestrator(tmp_path)
    with src2_pytest.raises(src2_StageExecutionError, match='Unknown requested stage IDs'):
        orchestrator.run(only_stages={'not-a-stage'})


def test_status_command_reports_invalid_scan_id_without_traceback(monkeypatch, tmp_path: Path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr('security_analyzer.cli.load_settings', lambda _path: {'output_root': 'output'})
    code = src2_main(['status', '--scan-id', '../escape', '--settings', 'unused.yaml'])
    captured = capsys.readouterr()
    assert code == 2
    error = src2_json.loads(captured.err)
    assert error['error_type'] == 'WorkspaceBoundaryError'
    assert captured.out == ''


def test_cli_version_is_available(capsys):
    with src2_pytest.raises(SystemExit) as exc:
        src2_main(['--version'])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip().startswith('riftavyr 0.2.0')


def test_benchmark_handles_empty_ground_truth_without_inventing_precision_or_recall():
    report = {
        "scan_id": "scan-empty",
        "target": "http://lab.example.test/",
        "overall_pipeline_status": "SUCCESS",
        "confirmed_findings": [],
        "potential_findings": [],
        "needs_human_review": [],
        "coverage": {"total_endpoints": 0, "unprobed_endpoints": 0},
    }
    manifest = {
        "benchmark": "safe-control-only",
        "target_application": "synthetic lab",
        "expected_findings": [],
        "known_safe_controls": [{"id": "SAFE-1", "endpoint_contains": "/health"}],
    }
    state = {"scan_id": "scan-empty", "target": report["target"], "stages": {}}

    result = src3_benchmark_score(report, manifest, state)

    assert result["metrics"]["true_positives"] == 0
    assert result["metrics"]["false_positives"] == 0
    assert result["metrics"]["false_negatives"] == 0
    assert result["metrics"]["precision"] is None
    assert result["metrics"]["recall"] is None
    assert result["metrics"]["endpoint_coverage"] is None
    src2_json.dumps(result, allow_nan=False)


def test_benchmark_rejects_impossible_coverage_and_nonmatching_scan_ids():
    report = {
        "scan_id": "scan-a",
        "confirmed_findings": [],
        "coverage": {"total_endpoints": 2, "unprobed_endpoints": 3},
    }
    manifest = {"expected_findings": [], "known_safe_controls": []}
    state = {"scan_id": "scan-a", "stages": {}}

    with src2_pytest.raises(ValueError, match="cannot exceed"):
        src3_benchmark_score(report, manifest, state)

    report["coverage"] = {"total_endpoints": 0, "unprobed_endpoints": 0}
    state["scan_id"] = "scan-b"
    with src2_pytest.raises(ValueError, match="must both exist and match"):
        src3_benchmark_score(report, manifest, state)


def test_step5_repository_hygiene_and_ci_contracts():
    repo_root = src2_Path(__file__).resolve().parents[1]
    if not (repo_root / "Dockerfile").is_file():
        pytest.skip("archive checkout does not include the Dockerfile packaging baseline")
    gitignore = (repo_root / ".gitignore").read_text(encoding="utf-8")
    dockerignore = (repo_root / ".dockerignore").read_text(encoding="utf-8")
    env_example = (repo_root / ".env.example").read_text(encoding="utf-8")
    workflow = (repo_root / ".github/workflows/authorized-lab-scan.yml").read_text(encoding="utf-8")
    dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    compose = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")

    for content in (gitignore, dockerignore):
        for required in (".env", "secrets/", "output/", "__pycache__/"):
            assert required in content
    assert "!.env.example" in gitignore
    assert "USER_A_TOKEN=" in env_example
    assert "USER_B_TOKEN=" in env_example
    assert "YOUR_REAL" not in env_example
    assert "workflow_dispatch:" in workflow
    assert "run_juice_shop_scan" in workflow
    assert "riftavyr -u" in workflow
    assert "contents: read" in workflow
    assert 'ENTRYPOINT ["riftavyr"]' in dockerfile
    assert 'profiles: ["lab"]' in compose
    assert "scanner_internal" in compose


def test_benchmark_calculates_tp_fp_fn_precision_recall_and_coverage():
    report = {
        "scan_id": "scan-metrics",
        "target": "http://lab.example.test/",
        "overall_pipeline_status": "PARTIAL",
        "confirmed_vulnerabilities": [
            {
                "finding_id": "F-1",
                "category": "xss",
                "title": "Reflected XSS in search",
                "severity": "HIGH",
                "metadata": {"target_url": "http://lab.example.test/search?q=1"},
            },
            {
                "finding_id": "F-2",
                "category": "misconfiguration",
                "title": "False alert on public health endpoint",
                "severity": "LOW",
                "metadata": {"target_url": "http://lab.example.test/public/health"},
            },
        ],
        "potential_findings": [{"finding_id": "P-1"}],
        "needs_human_review": [{"finding_id": "R-1"}],
        "coverage": {"total_endpoints": 10, "unprobed_endpoints": 2},
    }
    manifest = {
        "expected_findings": [
            {
                "id": "LAB-XSS-1",
                "category": "xss",
                "title_contains": "reflected xss",
                "endpoint_contains": "/search",
                "severity": "HIGH",
            },
        ],
        "known_safe_controls": [
            {"id": "SAFE-HEALTH", "endpoint_contains": "/public/health"},
        ],
    }
    state = {
        "scan_id": "scan-metrics",
        "target": report["target"],
        "stages": {
            "stage_a": {"duration_sec": 1.25},
            "stage_b": {"duration_sec": 0.75},
            "bad_duration": {"duration_sec": float("nan")},
        },
    }

    result = src3_benchmark_score(report, manifest, state)

    assert result["metrics"]["true_positives"] == 1
    assert result["metrics"]["false_positives"] == 1
    assert result["metrics"]["false_negatives"] == 0
    assert result["metrics"]["precision"] == 0.5
    assert result["metrics"]["recall"] == 1.0
    assert result["metrics"]["endpoint_coverage"] == 0.8
    assert result["metrics"]["execution_seconds_sum_of_stage_durations"] == 2.0
    assert len(result["confirmed_findings_on_known_safe_controls"]) == 1
    assert result["metrics"]["potential_findings"] == 1
    assert result["metrics"]["needs_human_review"] == 1


def test_tui_has_no_method_that_textual_would_call_as_an_event_handler():
    """Textual calls any method named on_<event> or _on_<event>. A name like _on_ready is
    triggered by Textual's own Ready event and receives the wrong argument."""
    tree = ast.parse((ROOT / "src/security_analyzer/ui/tui.py").read_text(encoding="utf-8"))
    app = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "RiftavyrApp")
    names = {n.name for n in app.body if isinstance(n, ast.FunctionDef)}
    handlers = {n for n in names if n.startswith("on_") or n.startswith("_on_")}
    assert handlers <= ALLOWED_TEXTUAL_HANDLERS, handlers - ALLOWED_TEXTUAL_HANDLERS


def test_run_comparison_detects_added_resolved_changed():
    old={"scan_id":"old","confirmed_findings":[{"finding_id":"same","severity":"LOW","verdict":"LIKELY"},{"finding_id":"gone","severity":"HIGH"}]}
    new={"scan_id":"new","confirmed_findings":[{"finding_id":"same","severity":"HIGH","verdict":"CONFIRMED"},{"finding_id":"new","severity":"MEDIUM"}]}
    diff=RunComparison().compare(new,old)
    assert (diff["added_count"],diff["resolved_count"],diff["changed_count"])==(1,1,1)


def test_assessment_export_import_integrity(tmp_path):
    source=tmp_path/"scanA"; source.mkdir()  # noqa: E702
    (source/"scan_state.json").write_text(json.dumps({"scan_id":"scanA"}))
    (source/"reports").mkdir()
    (source/"reports/report.md").write_text("report")
    archive=tmp_path/"scan.tar.gz"
    exported=AssessmentState().export(source,archive)
    assert exported["file_count"]==2
    result=AssessmentState().import_archive(archive,tmp_path/"imports")
    assert result["integrity_verified"] is True
    assert (tmp_path/"imports/scanA/reports/report.md").read_text()=="report"


def test_assessment_import_rejects_path_traversal(tmp_path):
    import io
    import tarfile
    archive=tmp_path/"evil.tar.gz"
    manifest={"schema_version":1,"scan_id":"evil","files":[{"path":"../escape","sha256":"0"*64,"size":0}]}
    with tarfile.open(archive,"w:gz") as tar:
        data=json.dumps(manifest).encode(); info=tarfile.TarInfo(AssessmentState.MANIFEST); info.size=len(data); tar.addfile(info,io.BytesIO(data))  # noqa: E702
        info=tarfile.TarInfo("../escape"); info.size=0; tar.addfile(info,io.BytesIO(b""))  # noqa: E702
    with pytest.raises(ValueError): AssessmentState().import_archive(archive,tmp_path/"out")  # noqa: E701


def test_project_verifier_reports_ast_errors(tmp_path):
    (tmp_path/"tests").mkdir()
    (tmp_path/"broken.py").write_text("def broken(:\n")
    result=ProjectVerifier(tmp_path).verify()
    check=next(x for x in result["checks"] if x["id"]=="python_ast")
    assert check["status"]=="FAILED"
    assert check["errors"][0]["path"]=="broken.py"


def test_project_verifier_does_not_claim_tests_ran(tmp_path):
    (tmp_path/"tests").mkdir()
    (tmp_path/"tests/test_sample.py").write_text("def test_ok(): assert True\n")
    result=ProjectVerifier(tmp_path).verify(run_tests=False)
    check=next(x for x in result["checks"] if x["id"]=="pytest_execution")
    assert check["status"]=="NOT_RUN"


def test_compact_u_shorthand_routes_to_scan():
    from security_analyzer.cli import _normalize_argv
    assert _normalize_argv(["/u", "https://authorized.example"]) == [
        "scan", "--target", "https://authorized.example", "--post-verify"
    ]


def test_project_verifier_executes_pytest_and_cleans_bytecode(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_ok.py").write_text("def test_ok(): assert True\n")
    cache = tmp_path / "src" / "pkg" / "__pycache__"
    cache.mkdir(parents=True)
    (cache / "stale.pyc").write_bytes(b"old")
    result = ProjectVerifier(tmp_path).verify(run_tests=True, test_timeout=30)
    execution = next(x for x in result["checks"] if x["id"] == "pytest_execution")
    hygiene = next(x for x in result["checks"] if x["id"] == "bytecode_cache_hygiene")
    assert execution["status"] == "PASSED"
    assert hygiene["status"] == "PASSED"
    assert not cache.exists()


def test_reference_copy_directories_are_gone():
    for name in ("ai", "ai_skipped_parts"):
        assert not (ROOT / name).exists(), f"{name}/ must be removed"
    assert not (ROOT / "scripts" / "rebrand_ai.sh").exists()


def test_progress_formatters() -> None:
    assert fmt_duration(1.1) == "1s"
    assert fmt_duration(61) == "1m 01s"
    assert fmt_size(1024) == "1.0 KB"
    assert status_symbol("SUCCESS", unicode_ok=False) == "+"


def test_artifact_description_and_preview_are_bounded_and_redacted(tmp_path: Path) -> None:
    (tmp_path / "artifact.json").write_text(json.dumps({"endpoints": [{"url": "https://example.test"}]}))
    info = describe_artifact(tmp_path, "artifact.json")
    assert info["exists"] and info["count"] == 1 and info["count_label"] == "endpoints"
    assert "https://example.test" in preview_file(tmp_path, "artifact.json")
    assert not describe_artifact(tmp_path, "../outside.json")["exists"]


def test_plain_progress_uses_stage_order_and_stderr_style_stream() -> None:
    output = io.StringIO()
    progress = PlainProgress(output)
    progress.on_event({"type": "pipeline_start", "stages": [
        {"stage_id": "one", "title": "One"}, {"stage_id": "two", "title": "Two"},
    ]})
    progress.on_event({"type": "stage", "stage_id": "two", "status": "RUNNING"})
    progress.on_event({"type": "stage", "stage_id": "two", "status": "PARTIAL", "duration_sec": 2, "summary": "some results"})
    lines = output.getvalue().splitlines()
    text = "\n".join(lines)
    assert "[Step 2/2] Two" in text
    assert "some results" in text
    assert text.index("[Step 2/2] Two") < text.index("some results")
