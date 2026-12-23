"""Security Analyzer step 12: source/runtime correlation and evidence verification.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_25_stage18_source_runtime_stage19_evidence_verification.py
- tests/test_stage17_production_scale_regression.py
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


from types import SimpleNamespace  # noqa: E402
from urllib.parse import urlencode  # noqa: E402

from security_analyzer.deep_checks.business_logic import (  # noqa: E402
    _build_transaction_race_candidates,
    _build_workflow_models,
)
from security_analyzer.deep_checks.parameter_canary import run_parameter_canary_checks  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_25_stage18_source_runtime_stage19_evidence_verification.py
# ============================================================================
# ==========================================================================
# Source section 1/1: test_stage_18_source_runtime_correlation__19_evidence_verification.py
# ==========================================================================
# ============================================================================
# merged from test_stage_18_source_runtime_correlation.py
# ============================================================================
"""Stage 18 - source_runtime_correlation: 3 tests (consolidated from the original per-topic test files)."""

from security_analyzer.core.workspace import WorkspaceManager  # noqa: E402
from security_analyzer.correlation.source_runtime import correlate_routes, correlate_source_runtime  # noqa: E402


def _workspace(tmp_path):
    workspace = WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://authorized.example", scan_id="scan-int-001")
    return workspace


def test_source_runtime_correlation_is_hypothesis_only_and_strips_query(tmp_path):
    workspace = _workspace(tmp_path)
    result = correlate_source_runtime(
        [{"fingerprint": "source-fp", "path": "src/app.py"}],
        [{"observation_id": "obs-1", "source_path": "src/app.py",
          "route": "https://authorized.example/api?token=secret"}],
        workspace=workspace,
    )
    assert result["status"] == "hypothesis_only"
    assert result["count"] == 1
    assert result["correlations"][0]["verified"] is False
    assert result["correlations"][0]["route"] == "https://authorized.example/api"


def test_correlation_matches_dynamic_segments_and_stays_candidate():
    routes = [{"method": "GET", "route": "/users/{}", "path": "a.py", "line": 3}]
    findings = [{"path": "a.py", "line": 9, "fingerprint": "f1"}]
    endpoints = [{"canonical_url": "https://t.example/users/42", "method": "GET"}]
    output = correlate_routes(routes, findings, endpoints)
    assert len(output["correlations"]) == 1
    row = output["correlations"][0]
    assert row["verified"] is False and row["source_fingerprints"] == ["f1"]


def test_runtime_url_correlation_drops_query_and_credentials():
    route = [{"method": "GET", "route": "/users/{}", "path": "a.py", "line": 3}]
    endpoint = [{"canonical_url": "https://user:pass@t.example/users/42?token=secret", "method": "GET"}]
    output = correlate_routes(route, [], endpoint)
    assert output["correlations"][0]["runtime_url"] == "https://t.example/users/{}"
    assert "secret" not in str(output)


# ============================================================================
# merged from test_stage_19_evidence_verification.py
# ============================================================================
"""Stage 19 - evidence_verification: 23 tests (consolidated from the original per-topic test files)."""

import stat as src1_stat  # noqa: E402
import threading as src3_threading  # noqa: E402
from http.server import BaseHTTPRequestHandler as src2_BaseHTTPRequestHandler  # noqa: E402
from http.server import BaseHTTPRequestHandler as src3_BaseHTTPRequestHandler  # noqa: E402
from http.server import ThreadingHTTPServer as src3_ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest as src2_pytest  # noqa: E402
import pytest as src3_pytest  # noqa: E402

from security_analyzer.ai.triage import _validate_ai_endpoint as src2__validate_ai_endpoint  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src1_CoverageTracker  # noqa: E402
from security_analyzer.core.coverage_tracker import CoverageTracker as src3_CoverageTracker  # noqa: E402
from security_analyzer.core.exceptions import ConfigurationError as src2_ConfigurationError  # noqa: E402
from security_analyzer.core.scope_engine import ScopeDecision as src1_ScopeDecision  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src1_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopeEngine as src3_ScopeEngine  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src1_ScopePolicy  # noqa: E402
from security_analyzer.core.scope_engine import ScopePolicy as src3_ScopePolicy  # noqa: E402
from security_analyzer.core.stage_registry import StageDefinition as src1_StageDefinition  # noqa: E402
from security_analyzer.core.stage_registry import StageStatus as src1_StageStatus  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src1_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src2_WorkspaceManager  # noqa: E402
from security_analyzer.core.workspace import WorkspaceManager as src3_WorkspaceManager  # noqa: E402
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory as src3_UnifiedEndpointInventory  # noqa: E402
from security_analyzer.models.evidence import EvidenceRecord as src2_EvidenceRecord  # noqa: E402
from security_analyzer.models.finding import FindingRecord as src1_FindingRecord  # noqa: E402
from security_analyzer.models.finding import FindingRecord as src2_FindingRecord  # noqa: E402
from security_analyzer.models.finding import FindingRecord as src3_FindingRecord  # noqa: E402
from security_analyzer.models.finding import Severity as src1_Severity  # noqa: E402
from security_analyzer.models.finding import Severity as src2_Severity  # noqa: E402
from security_analyzer.models.finding import Severity as src3_Severity  # noqa: E402
from security_analyzer.models.finding import Verdict as src1_Verdict  # noqa: E402
from security_analyzer.models.finding import Verdict as src2_Verdict  # noqa: E402
from security_analyzer.models.finding import Verdict as src3_Verdict  # noqa: E402
from security_analyzer.reporting.report_builder import ReportBuilder as src3_ReportBuilder  # noqa: E402
from security_analyzer.verification import OptionalAiTriage as src2_OptionalAiTriage  # noqa: E402
from security_analyzer.verification.confidence_scorer import ConfidenceScorer as src2_ConfidenceScorer  # noqa: E402
from security_analyzer.verification.evidence_store import EvidenceStore as src1_EvidenceStore  # noqa: E402
from security_analyzer.verification.evidence_store import EvidenceStore as src2_EvidenceStore  # noqa: E402
from security_analyzer.verification.evidence_store import sanitize_evidence_value as src1_sanitize_evidence_value  # noqa: E402
from security_analyzer.verification.finding_deduplicator import FindingDeduplicator as src3_FindingDeduplicator  # noqa: E402
from security_analyzer.verification.poc_replayer import DeterministicPocReplayer as src1_DeterministicPocReplayer  # noqa: E402
from security_analyzer.verification.poc_replayer import DeterministicPocReplayer as src3_DeterministicPocReplayer  # noqa: E402
from security_analyzer.verification.poc_replayer import ReplayOutcome as src2_ReplayOutcome  # noqa: E402
from security_analyzer.verification.severity_assessor import SeverityAssessor as src2_SeverityAssessor  # noqa: E402
from security_analyzer.verification.severity_assessor import SeverityAssessor as src3_SeverityAssessor  # noqa: E402


class src2__VerificationTestHandler(src2_BaseHTTPRequestHandler):

    def do_GET(self) -> None:
        auth = self.headers.get('Authorization', '')
        if self.path == '/api/orders/102':
            if auth in {'Bearer tok_a', 'Bearer tok_b'}:
                self._reply(200, '{"order_id":102,"owner":"alice","amount":250}')
            else:
                self._reply(401, '{"error":"login_required"}')
            return
        if self.path == '/api/orders/999':
            if auth == 'Bearer tok_a':
                self._reply(200, '{"order_id":999,"owner":"alice"}')
            elif auth == 'Bearer tok_b':
                self._reply(403, '{"error":"forbidden"}')
            else:
                self._reply(401, '{"error":"login_required"}')
            return
        self._reply(404, '{"error":"not_found"}')

    def _reply(self, code: int, body: str) -> None:
        raw = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return

class src3_Handler(src3_BaseHTTPRequestHandler):
    hits = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == '/app.js':
            body, code = (b"const k='AKIAIOSFODNN7EXAMPLE';", 200)
        elif self.path == '/flaky':
            type(self).hits += 1
            body, code = (b'boom', 500) if type(self).hits == 1 else (b'ok', 200)
        else:
            body, code = (b'nf', 404)
        self.send_response(code)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

@src3_pytest.fixture()
def env(tmp_path):
    src3_Handler.hits = 0
    server = src3_ThreadingHTTPServer(('127.0.0.1', 0), src3_Handler)
    src3_threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    ws = src3_WorkspaceManager(project_root=tmp_path, output_root_name='output')
    ws.init_scan(f'http://127.0.0.1:{port}')
    engine = src3_ScopeEngine(src3_ScopePolicy(allowed_domains=['127.0.0.1'], allowed_ports=[port], allow_private_ips=True))
    replayer = src3_DeterministicPocReplayer(workspace=ws, scope_engine=engine, coverage=src3_CoverageTracker(ws), inventory=src3_UnifiedEndpointInventory(ws), auth_manager=None)
    yield (replayer, f'http://127.0.0.1:{port}', ws)
    server.shutdown()
    server.server_close()

def src3__finding(cat, url, **meta):
    return src3_FindingRecord(title=cat, category=cat, severity=src3_Severity.INFO, verdict=src3_Verdict.LIKELY, confidence=0.8, asset_id='a', endpoint_id='e', scanner_source='t', metadata={'url': url, **meta})

def src2__workspace(tmp_path: Path) -> src2_WorkspaceManager:
    workspace = src2_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://authorized.example')
    return workspace


def test_evidence_store_directory_is_private_and_non_finite_values_are_sanitized(tmp_path):
    workspace = src1_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://example.com/')
    with src1_EvidenceStore(workspace):
        pass
    mode = src1_stat.S_IMODE((workspace.scan_dir / 'verification').stat().st_mode)
    assert mode == 448
    assert src1_sanitize_evidence_value({'score': float('nan'), 'nested': [float('inf')]}) == {'score': None, 'nested': [None]}


def test_evidence_verification_stage_is_partial_when_replay_crashes(tmp_path, monkeypatch):
    from security_analyzer.core.orchestrator import ExecutionContext
    from security_analyzer.verification import evidence_verifier
    from security_analyzer.verification.finding_deduplicator import FindingDeduplicator
    workspace = src1_WorkspaceManager(project_root=tmp_path)
    workspace.init_scan('https://example.com/')
    engine = src1_ScopeEngine(src1_ScopePolicy(allowed_domains=['example.com'], allowed_ports=[443]))
    engine.evaluate_url = lambda url, **kwargs: src1_ScopeDecision(True, url, 'unit scope')
    coverage = src1_CoverageTracker(workspace)
    finding = src1_FindingRecord(title='Replay crash fixture', category='custom_test', severity=src1_Severity.MEDIUM, verdict=src1_Verdict.LIKELY, confidence=0.6, asset_id='asset_1', endpoint_id='endpoint_1')
    monkeypatch.setattr(FindingDeduplicator, 'collect_from_workspace', lambda self, _workspace: [finding])
    monkeypatch.setattr(evidence_verifier, '_get_or_init_auth_manager', lambda _ctx: None)
    monkeypatch.setattr(evidence_verifier, 'load_validated_stage_artifact', lambda *args, **kwargs: None)
    monkeypatch.setattr(src1_DeterministicPocReplayer, 'verify_finding', lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError('synthetic replay failure')))
    ctx = ExecutionContext(target='https://example.com/', workspace=workspace, scope_engine=engine, coverage=coverage, config={'ai_triage': {'enabled': False}})
    result = evidence_verifier.run_evidence_verification(ctx, src1_StageDefinition('evidence_verification', 'Verification', 'verification'))
    assert result.status == src1_StageStatus.PARTIAL
    assert result.metrics['targets_tested'] == 0
    assert result.metrics['targets_skipped'] == 1


def test_secret_in_js_is_never_confirmed_from_http_200(env):
    replayer, base, _ = env
    outcome = replayer.verify_finding(src3__finding('hardcoded_secret_in_js', f'{base}/app.js'))
    assert outcome.verdict == src3_Verdict.NEEDS_HUMAN_REVIEW
    assert 'not established' in outcome.reason


def test_missing_secret_file_is_false_positive(env):
    replayer, base, _ = env
    outcome = replayer.verify_finding(src3__finding('hardcoded_secret_in_js', f'{base}/gone.js'))
    assert outcome.verdict == src3_Verdict.FALSE_POSITIVE


def test_one_off_500_is_not_confirmed(env):
    replayer, base, _ = env
    outcome = replayer.verify_finding(src3__finding('unhandled_boundary_exception', f'{base}/flaky'))
    assert outcome.verdict != src3_Verdict.CONFIRMED


def test_host_level_findings_merge_across_urls():
    key = src3_FindingDeduplicator.compute_dedup_key
    a = key(category='missing_csp', target_location='https://t.example/a')
    b = key(category='missing_csp', target_location='https://t.example/b/c')
    assert a == b
    assert key(category='idor_bola', target_location='https://t.example/a') != key(category='idor_bola', target_location='https://t.example/b')
    merged = src3_FindingDeduplicator().collect_and_deduplicate({'analysis/security_headers.json': {'findings': [{'category': 'missing_csp', 'url': 'https://t.example/a', 'title': 'Missing CSP'}, {'category': 'missing_csp', 'url': 'https://t.example/b/c', 'title': 'Missing CSP'}]}})
    assert len(merged) == 1
    assert set(merged[0].metadata['affected_urls']) == {'https://t.example/a', 'https://t.example/b/c'}


def test_risk_score_is_labelled_internal_not_cvss():
    result = src3_SeverityAssessor.assess(src3__finding('x', 'u'))
    assert result['method'] == 'internal_ranking_v1' and result['cvss'] is None
    assert 'NOT a CVSS' in result['label']


def test_report_separates_configuration_issues(tmp_path):
    assert src3_ReportBuilder._is_config_observation({'category': 'missing_content_security_policy'})
    assert src3_ReportBuilder._is_config_observation({'category': 'tls_legacy_protocol'})
    assert not src3_ReportBuilder._is_config_observation({'category': 'idor_bola'})


def test_cvss31_base_vector_calculation_and_validation() -> None:
    from security_analyzer.verification.cvss import (
        CvssVectorError as Step3CvssVectorError,
    )
    from security_analyzer.verification.cvss import (
        calculate_cvss31 as step3_calculate_cvss31,
    )

    critical = step3_calculate_cvss31(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    assert critical["base_score"] == 9.8
    assert critical["base_severity"] == "CRITICAL"
    assert critical["score_type"] == "CVSS_BASE_SCORE"

    zero = step3_calculate_cvss31(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    )
    assert zero["base_score"] == 0.0
    assert zero["base_severity"] == "NONE"

    with src3_pytest.raises(Step3CvssVectorError):
        step3_calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")
    with src3_pytest.raises(Step3CvssVectorError):
        step3_calculate_cvss31(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:A"
        )


def test_finding_identifier_is_stable_across_scans_and_scanner_ids() -> None:
    from security_analyzer.models.finding import (
        FindingRecord as Step3FindingRecord,
    )
    from security_analyzer.models.finding import (
        Severity as Step3Severity,
    )
    from security_analyzer.models.finding import (
        Verdict as Step3Verdict,
    )
    from security_analyzer.verification.finding_deduplicator import (
        FindingDeduplicator as Step3FindingDeduplicator,
    )

    def collect(scanner_id: str):
        finding = Step3FindingRecord(
            finding_id=scanner_id,
            title="IDOR candidate",
            category="idor_bola",
            severity=Step3Severity.HIGH,
            verdict=Step3Verdict.LIKELY,
            confidence=0.8,
            asset_id="asset_test",
            endpoint_id="ep_test",
            identity_id="attacker",
            scanner_source="test_scanner",
            metadata={
                "target_url": "https://app.example.test/api/orders/123",
                "parameter_location": "path_segment[4]",
            },
        )
        return Step3FindingDeduplicator().collect_and_deduplicate(
            {
                "analysis/authorization_matrix.json": {
                    "findings": [finding.to_dict()]
                }
            }
        )

    first = collect("random_scan_uuid_a")
    second = collect("random_scan_uuid_b")
    assert len(first) == len(second) == 1
    assert first[0].finding_id == second[0].finding_id
    assert first[0].finding_id.startswith("find_")


def test_evidence_store_migration_history_review_and_backup_restore(tmp_path) -> None:
    import sqlite3 as step3_sqlite3

    from security_analyzer.core.workspace import (
        WorkspaceManager as Step3WorkspaceManager,
    )
    from security_analyzer.verification.evidence_store import (
        EvidenceStore as Step3EvidenceStore,
    )

    workspace = Step3WorkspaceManager(project_root=tmp_path)
    workspace.init_scan("https://app.example.test")

    # Simulate an existing v1 database. The v2 migration must be additive.
    database_path = workspace.resolve_path(Step3EvidenceStore.RELATIVE_PATH)
    database_path.parent.mkdir(parents=True, exist_ok=True)
    legacy = step3_sqlite3.connect(database_path)
    legacy.execute("CREATE TABLE store_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    legacy.execute(
        "INSERT INTO store_meta(key, value) VALUES('scan_id', ?)",
        (workspace.scan_id,),
    )
    legacy.execute("PRAGMA user_version=1")
    legacy.commit()
    legacy.close()

    store = Step3EvidenceStore(workspace)
    assert store._connection.execute("PRAGMA user_version").fetchone()[0] == 2

    finding = {
        "finding_id": "find_step3_history",
        "category": "idor_bola",
        "severity": "HIGH",
        "verdict": "NEEDS_HUMAN_REVIEW",
        "confidence": 0.75,
        "metadata": {"target_url": "https://app.example.test/api/orders/123"},
    }
    store.record_finding(
        finding,
        actor="verification-engine",
        reason="Initial deterministic verification",
    )
    store.record_finding(
        {**finding, "verdict": "LIKELY", "confidence": 0.8},
        actor="verification-engine",
        reason="Second verification pass",
    )
    assert len(store.finding_history("find_step3_history")) == 2

    decision_id = store.record_human_review_decision(
        finding_id="find_step3_history",
        reviewer_id="reviewer-01",
        decision="CONFIRM",
        reason="Reproduction and authorization contrast reviewed",
        metadata={"ticket": "SEC-123"},
    )
    assert decision_id > 0
    review_history = store.human_review_history("find_step3_history")
    assert len(review_history) == 1
    assert review_history[0]["reviewer_id"] == "reviewer-01"
    assert review_history[0]["decision"] == "CONFIRM"
    assert len(store.finding_history("find_step3_history")) == 3

    # Lifecycle and reviewer-decision records are append-only.
    with src3_pytest.raises(step3_sqlite3.IntegrityError):
        store._connection.execute(
            "UPDATE finding_history SET reason='tampered' WHERE finding_id=?",
            ("find_step3_history",),
        )
    with src3_pytest.raises(step3_sqlite3.IntegrityError):
        store._connection.execute(
            "DELETE FROM human_review_decisions WHERE finding_id=?",
            ("find_step3_history",),
        )
    store._connection.rollback()

    backup_path = tmp_path / "backups" / "evidence.sqlite3"
    store.backup_to(backup_path)
    store.close()

    restored_path = tmp_path / "restored" / "evidence.sqlite3"
    Step3EvidenceStore.restore_from_backup(
        backup_path,
        restored_path,
        expected_scan_id=workspace.scan_id,
    )
    restored = step3_sqlite3.connect(restored_path)
    try:
        restored_meta = restored.execute(
            "SELECT value FROM store_meta WHERE key='scan_id'"
        ).fetchone()
        assert restored_meta[0] == workspace.scan_id
        assert restored.execute(
            "SELECT COUNT(*) FROM finding_history WHERE finding_id=?",
            ("find_step3_history",),
        ).fetchone()[0] == 3
        assert restored.execute(
            "SELECT verdict FROM findings WHERE finding_id=?",
            ("find_step3_history",),
        ).fetchone()[0] == "CONFIRMED"
        assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        restored.close()


def test_evidence_store_indexes_and_verifies_immutable_artifact(tmp_path: Path) -> None:
    workspace = src2__workspace(tmp_path)
    evidence_id = 'ev_test_0001'
    finding_id = 'find_test_0001'
    artifact = 'verification/evidence/find_test_0001.json'
    workspace.write_json_atomic(artifact, {'schema_version': '1.1', 'scan_id': workspace.scan_id, 'finding_id': finding_id, 'evidence_id': evidence_id, 'telemetry': {'Authorization': 'Bearer do-not-store'}})
    record = src2_EvidenceRecord(artifact_path=artifact, evidence_type='test', summary='proof', sha256=workspace.file_sha256(artifact), evidence_id=evidence_id)
    with src2_EvidenceStore(workspace) as store:
        integrity = store.verify_record(record, finding_id=finding_id)
        assert integrity['valid'] is True
        store.record_evidence(record, finding_id=finding_id, integrity=integrity)
        store.record_finding({'finding_id': finding_id, 'category': 'test', 'severity': 'HIGH', 'verdict': 'CONFIRMED', 'confidence': 0.95})
        store.record_replay({'finding_id': finding_id, 'verdict': 'CONFIRMED', 'replayed': True, 'reproducible': True, 'identity_contrast_verified': False, 'evidence_integrity': True})
        assert store.summary() == {'evidence_total': 1, 'evidence_verified': 1, 'evidence_invalid': 0, 'findings_indexed': 1, 'replay_outcomes': 1}
    workspace.write_json_atomic(artifact, {'schema_version': '1.1', 'scan_id': workspace.scan_id, 'finding_id': finding_id, 'evidence_id': evidence_id, 'telemetry': {'result': 'tampered'}})
    with src2_EvidenceStore(workspace) as store:
        integrity = store.verify_record(record, finding_id=finding_id)
        assert integrity['valid'] is False
        assert integrity['reason'] == 'sha256_mismatch'


def test_evidence_store_rejects_path_escape(tmp_path: Path) -> None:
    workspace = src2__workspace(tmp_path)
    record = src2_EvidenceRecord(artifact_path='../outside.json', evidence_type='test', summary='unsafe', sha256='abc')
    with src2_EvidenceStore(workspace) as store:
        result = store.verify_record(record, finding_id='find_1')
    assert result['valid'] is False
    assert result['reason'] == 'unsafe_artifact_path'


def test_ai_prompt_uses_real_finding_fields_and_redacts_sensitive_metadata() -> None:
    finding = src2_FindingRecord(title='Bearer eyJabcdefgh.eyJabcdefgh.eyJabcdefgh leaked', category='secret_exposure', severity=src2_Severity.HIGH, verdict=src2_Verdict.NEEDS_HUMAN_REVIEW, confidence=0.72, asset_id='asset_1', endpoint_id='endpoint_1', description='Potential password=topsecret in response', metadata={'target_url': 'https://authorized.example/api?token=supersecret', 'authorization': 'Bearer sensitive', 'corroborating_sources': ['scanner_a', 'scanner_b']})
    triage = src2_OptionalAiTriage({'ai_triage': {'enabled': True, 'provider': 'openrouter'}})
    prompt = triage._build_prompt(finding)
    assert 'endpoint_1' in prompt
    assert 'asset_1' in prompt
    assert 'supersecret' not in prompt
    assert 'topsecret' not in prompt
    assert 'Bearer sensitive' not in prompt
    assert 'finding.location' not in prompt


def test_ai_endpoint_allowlist_cannot_be_expanded_to_arbitrary_host() -> None:
    with src2_pytest.raises(src2_ConfigurationError):
        src2__validate_ai_endpoint('https://evil.example/v1/chat/completions', ['evil.example'])
    assert src2__validate_ai_endpoint('https://api.openai.com/v1/chat/completions').startswith('https://api.openai.com/')


def test_confidence_requires_integrity_for_confirmed_verdict() -> None:
    finding = src2_FindingRecord(title='Issue', category='test', severity=src2_Severity.HIGH, verdict=src2_Verdict.CONFIRMED, confidence=0.9, asset_id='asset_1', endpoint_id='endpoint_1')
    outcome = src2_ReplayOutcome(finding_id=finding.finding_id, replayed=True, verdict=src2_Verdict.CONFIRMED, reproducible=True, identity_contrast_verified=True, reason='reproduced')
    score = src2_ConfidenceScorer.score(finding, outcome, evidence_integrity=False)
    assert score < 0.8


def test_severity_assessment_is_explainable_and_never_upgrades() -> None:
    finding = src2_FindingRecord(title='Issue', category='test', severity=src2_Severity.MEDIUM, verdict=src2_Verdict.NEEDS_HUMAN_REVIEW, confidence=0.6, asset_id='asset_1', endpoint_id='endpoint_1')
    assessment = src2_SeverityAssessor.assess(finding)
    assert assessment['source_severity'] == 'MEDIUM'
    assert assessment['severity_was_upgraded'] is False
    assert assessment['risk_score'] == 1.95
    assert assessment['risk_band'] == 'LOW'


def test_untrusted_finding_id_cannot_escape_evidence_directory() -> None:
    from security_analyzer.verification.finding_deduplicator import FindingDeduplicator
    findings = FindingDeduplicator().collect_and_deduplicate({'analysis/authorization_matrix.json': {'findings': [{'finding_id': '../../reports/security_report', 'title': 'Untrusted ID', 'category': 'idor_bola', 'severity': 'HIGH', 'verdict': 'LIKELY', 'confidence': float('nan'), 'asset_id': 'asset_1', 'endpoint_id': 'ep_1', 'metadata': {'target_url': 'https://authorized.example/api/1'}}]}})
    assert len(findings) == 1
    assert findings[0].finding_id.startswith('find_')
    assert '/' not in findings[0].finding_id
    assert findings[0].confidence == 0.6


def test_evidence_database_is_scan_bound_and_append_only(tmp_path: Path) -> None:
    import shutil
    import sqlite3
    first = src2__workspace(tmp_path)
    artifact = 'verification/evidence/append_only.json'
    evidence_id = 'ev_append_only'
    finding_id = 'find_append_only'
    first.write_json_atomic(artifact, {'schema_version': '1.1', 'scan_id': first.scan_id, 'finding_id': finding_id, 'evidence_id': evidence_id})
    record = src2_EvidenceRecord(artifact_path=artifact, evidence_type='test', summary='immutable', sha256=first.file_sha256(artifact), evidence_id=evidence_id)
    with src2_EvidenceStore(first) as store:
        integrity = store.verify_record(record, finding_id=finding_id)
        store.record_evidence(record, finding_id=finding_id, integrity=integrity)
        with src2_pytest.raises(sqlite3.IntegrityError, match='append-only'), store._connection:
            store._connection.execute("UPDATE evidence_records SET summary='changed'")
    second = src2_WorkspaceManager(project_root=tmp_path)
    second.init_scan('https://authorized.example', scan_id='different_scan')
    source_db = first.resolve_path(src2_EvidenceStore.RELATIVE_PATH)
    destination_db = second.resolve_path(src2_EvidenceStore.RELATIVE_PATH)
    shutil.copy2(source_db, destination_db)
    with src2_pytest.raises(ValueError, match='different scan'):
        src2_EvidenceStore(second)


def test_finding_lifecycle_categories_are_distinct():
    findings = [{'finding_id': 'confirmed', 'verdict': 'CONFIRMED'}, {'finding_id': 'likely', 'verdict': 'LIKELY'}, {'finding_id': 'review', 'verdict': 'NEEDS_HUMAN_REVIEW'}, {'finding_id': 'inconclusive', 'verdict': 'INCONCLUSIVE'}, {'finding_id': 'false-positive', 'verdict': 'FALSE_POSITIVE'}]
    potential, human_review, false_positives = src3_ReportBuilder._classify_findings(findings)
    assert [item['finding_id'] for item in potential] == ['likely']
    assert {item['finding_id'] for item in human_review} == {'review', 'inconclusive'}
    assert [item['finding_id'] for item in false_positives] == ['false-positive']


def test_finding_dedup_keeps_distinct_source_locations():
    from security_analyzer.verification.finding_deduplicator import FindingDeduplicator
    base = {
        "title": "Unsafe query construction",
        "category": "sql_injection",
        "severity": "HIGH",
        "verdict": "LIKELY",
        "confidence": 0.8,
        "asset_id": "asset-a",
        "endpoint_id": "endpoint-a",
        "metadata": {"target_url": "https://example.test/api/search"},
    }
    first = {**base, "finding_id": "random-1", "metadata": {**base["metadata"], "source_location": {"path": "src/a.py", "line": 10}}}
    second = {**base, "finding_id": "random-2", "metadata": {**base["metadata"], "source_location": {"path": "src/a.py", "line": 20}}}
    findings = FindingDeduplicator().collect_and_deduplicate({
        "analysis/authorization_matrix.json": {"findings": [first, second]}
    })
    assert len(findings) == 2
    assert findings[0].metadata["dedup_key"] != findings[1].metadata["dedup_key"]


# ============================================================================
# Merged from legacy tests/test_stage17_production_scale_regression.py
# ============================================================================
class _Scope:
    def evaluate_url(self, raw_url: str, check_dns: bool = True):
        return SimpleNamespace(allowed=True, normalized_url=raw_url)


class _Client:
    def __init__(self):
        self.calls = 0

    def get(self, url, *, stage_id, allow_redirects):
        self.calls += 1
        return SimpleNamespace(status_code=200, headers={}, text="ok")


def test_workflow_models_process_all_discovered_routes_beyond_old_cap():
    endpoints = [
        SimpleNamespace(
            path=f"/api/resource-{index}/pay",
            method="GET",
            endpoint_id=f"ep-{index}",
        )
        for index in range(1_250)
    ]

    models = _build_workflow_models([], endpoints)

    assert len(models) == 1_250
    assert models[0]["resource_path"] == "/api/resource-0"


def test_transaction_and_race_plans_have_no_default_candidate_or_operation_cap():
    models = [
        {
            "resource_path": f"/api/orders/{index}",
            "actions": [
                {"action": "pay", "operation_id": f"pay-{index}"},
                {"action": "refund", "operation_id": f"refund-{index}"},
            ],
        }
        for index in range(1_250)
    ]
    # Also prove that operation IDs are not silently cut at the former 250 limit.
    models[0]["actions"].extend(
        {"action": "pay", "operation_id": f"extra-{index}"}
        for index in range(300)
    )

    transactions, races = _build_transaction_race_candidates(models)

    assert len(transactions) == 1_250
    assert len(races) == 1_250
    assert len(transactions[0]["operation_ids"]) == 302
    assert transactions[0]["execution_status"] == "NOT_EXECUTED"
    assert races[0]["execution_status"] == "NOT_EXECUTED"


def test_parameter_canary_visits_all_endpoints_and_all_query_parameters():
    endpoint_count = 120
    parameter_count = 140
    endpoints = []
    for endpoint_index in range(endpoint_count):
        query = urlencode({f"param_{i}": "1" for i in range(parameter_count)})
        url = f"https://app.example.test/api/{endpoint_index}?{query}"
        endpoints.append(
            SimpleNamespace(
                endpoint_id=f"ep-{endpoint_index}",
                hostname="app.example.test",
                path=f"/api/{endpoint_index}",
                url=url,
                query_param_names=[],
            )
        )

    client = _Client()
    workflows = []
    findings = []
    ctx = SimpleNamespace(scope_engine=_Scope())

    stats = run_parameter_canary_checks(
        ctx,
        stage_id="business_logic_checks",
        client=client,
        endpoints=endpoints,
        active_identity="anonymous",
        workflows=workflows,
        findings=findings,
        append_finding_fn=lambda _findings, _finding: None,
    )

    expected_requests = endpoint_count * parameter_count * 2
    assert stats.requests_sent == expected_requests
    assert client.calls == expected_requests
    assert stats.request_errors == 0
    assert stats.scope_blocked == 0
    assert len(stats.endpoints_probed) == endpoint_count
    assert len(workflows) == expected_requests
    assert findings == []


def test_business_logic_stage_evaluates_every_endpoint_above_legacy_limit(monkeypatch):
    import requests

    from security_analyzer.core.stage_registry import StageStatus
    from security_analyzer.deep_checks import business_logic as stage_module

    endpoint_count = 620
    endpoints = [
        SimpleNamespace(
            endpoint_id=f"ep-{index}",
            url=f"https://app.example.test/api/items/{index}?limit=10&per_page=10",
            path=f"/api/items/{index}",
            hostname="app.example.test",
            method="GET",
            reachable=True,
            scope_status="in_scope",
        )
        for index in range(endpoint_count)
    ]

    class Inventory:
        def __init__(self, _workspace):
            pass

        def get_endpoints(self, **_kwargs):
            return endpoints

    class Workspace:
        scan_id = "stage17-production-scale-test"

        def __init__(self):
            self.artifacts = {}

        def write_json_atomic(self, path, payload):
            self.artifacts[path] = payload

    class Client:
        def __init__(self):
            self.calls = 0

        def get(self, url, **_kwargs):
            self.calls += 1
            response = requests.Response()
            response.status_code = 200
            response.headers["Content-Type"] = "application/json"
            response._content = b'{"items":[]}'
            response.url = url
            return response

    client = Client()
    identity = SimpleNamespace(
        create_http_client=lambda *_args, **_kwargs: client,
    )
    auth_manager = SimpleNamespace(
        list_identities=lambda: ["anonymous"],
        get_context=lambda _identity_id: identity,
    )
    workspace = Workspace()
    scope = _Scope()
    coverage = SimpleNamespace(record_skipped_check=lambda *_args, **_kwargs: None)

    monkeypatch.setattr(stage_module, "UnifiedEndpointInventory", Inventory)
    monkeypatch.setattr(stage_module, "_get_or_init_auth_manager", lambda _ctx: auth_manager)
    monkeypatch.setattr(stage_module, "audit_identity_tokens", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(stage_module, "audit_oauth_operations", lambda _ops: [])

    ctx = SimpleNamespace(
        workspace=workspace,
        scope_engine=scope,
        coverage=coverage,
        resource_governor=object(),
        target="https://app.example.test/",
        config={
            "assessment": {"mode": "inactive"},
            "scope": {"check_dns": True},
            "timeouts": {},
            "limits": {"deep_checks_max_failure_ratio": 0.5},
            "deep_checks": {
                "enable_parameter_canary": False,
                "allow_state_changing_probes": False,
                "max_pagination_probe_value": 1000,
            },
        },
        upstream_artifacts={},
        endpoint_coverage=None,
    )
    stage_def = SimpleNamespace(stage_id="business_logic_checks")

    result = stage_module.run_business_logic_checks(ctx, stage_def)

    assert result.status == StageStatus.SUCCESS
    assert result.metrics["targets_total"] == endpoint_count
    assert result.metrics["targets_tested"] == endpoint_count
    assert result.metrics["targets_skipped"] == 0
    assert client.calls == endpoint_count * 4
    artifact = workspace.artifacts["analysis/business_logic.json"]
    assert artifact["summary"]["eligible_endpoints_total"] == endpoint_count
    assert artifact["summary"]["endpoints_evaluated"] == endpoint_count
    assert "endpoint_cap_skipped" not in artifact["summary"]


def test_stage_watcher_keeps_low_ratio_read_only_request_errors_as_notes(monkeypatch, tmp_path):
    from pathlib import Path
    from types import SimpleNamespace

    from riftavyr_audit import stage_watcher

    for helper in (
        "_is_reusable_browser_partial",
        "_is_reusable_directory_partial",
        "_is_reusable_tls_partial",
        "_is_reusable_authz_partial",
        "_is_reusable_api_js_partial",
    ):
        monkeypatch.setattr(stage_watcher, helper, lambda *_args, **_kwargs: False)

    class Workspace:
        def resolve_path(self, relative):
            return tmp_path / relative

        def read_json(self, _relative):
            return {}

    stage_id = "business_logic_checks"
    result = SimpleNamespace(
        status="SUCCESS",
        summary="Evaluated 20/20 endpoint(s), recorded 44 workflow observation(s) and 0 finding(s)",
        error="",
        metrics={
            "targets_total": 4,
            "targets_tested": 4,
            "targets_skipped": 0,
            "request_errors": 2,
            "scope_exclusions": 0,
        },
    )
    stage_def = SimpleNamespace(stage_id=stage_id, artifacts=())
    coverage_before = {"skipped_checks": [], "request_failures": []}
    coverage_after = {
        "skipped_checks": [],
        "request_failures": [
            {"stage_id": stage_id, "url": "https://app.example.test/a", "error": "ConnectTimeout"},
            {"stage_id": stage_id, "url": "https://app.example.test/b", "error": "ReadTimeout"},
        ],
    }

    issues = stage_watcher.evaluate_stage(
        workspace=Workspace(),
        stage_def=stage_def,
        result=result,
        started_wall=0,
        log_offset=0,
        coverage_before=coverage_before,
        coverage_after=coverage_after,
        project_root=Path(tmp_path),
    )
    codes = {issue.code for issue in issues}
    assert "BUSINESS_LOGIC_REQUEST_ERRORS" in codes
    assert "BUSINESS_LOGIC_TRANSPORT_ERRORS" in codes
    assert not any(issue.severity == stage_watcher.WARNING for issue in issues)
    assert not any(issue.severity == stage_watcher.BLOCKER for issue in issues)
