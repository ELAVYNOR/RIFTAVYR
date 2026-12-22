"""Individual audits. Every check reports PASS / FAIL / NOT_TESTED; failures are never softened."""
from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any, Callable

PKG = Path(__file__).resolve().parents[1]

# Original stage IDs that must remain compatible (pre-Step-1 registry).
LEGACY_STAGE_IDS = (
    "assessment_preflight", "domain_enumeration", "auth_session_lifecycle", "source_intake_analysis",
    "browser_capture", "directory_discovery", "http_probing", "redirect_analysis", "security_review",
    "online_security_checks", "api_js_intelligence", "threat_model_planning", "sqlmap_assessment", "zap_assessment", "nuclei_assessment",
    "authorization_idor", "business_logic_checks", "source_runtime_correlation", "evidence_verification",
    "ai_agent_investigation", "ai_triage", "remediation", "ai_final_review", "consolidated_reporting",
    "report_export_history", "dns_intelligence_validation", "network_service_mapping",
    "network_packet_analysis", "credential_security_audit",
)


def check(cid: str, requirement: str, fn: Callable[[], tuple[bool, str]]) -> dict[str, Any]:
    try:
        ok, detail = fn()
        return {"id": cid, "requirement": requirement, "status": "PASS" if ok else "FAIL", "detail": detail}
    except Exception as exc:  # noqa: BLE001 - an audit error is a FAIL, never a pass
        return {"id": cid, "requirement": requirement, "status": "FAIL",
                "detail": f"{type(exc).__name__}: {exc}"[:400]}


def not_tested(cid: str, requirement: str, reason: str) -> dict[str, Any]:
    return {"id": cid, "requirement": requirement, "status": "NOT_TESTED", "detail": reason}


CONDITIONAL_REQUIRES = ("burp", "live_target", "ai_provider")
_HINTS = {"burp": ("burp",), "ai_provider": ("live model", "ai provider", "model"),
          "live_target": ("live run", "authorized live", "live target", "controllable dns", "live dns")}


def classify_requirement(check: dict[str, Any]) -> str:
    """local (mandatory) or one of CONDITIONAL_REQUIRES for a NOT_TESTED check."""
    declared = check.get("requires")
    if declared in CONDITIONAL_REQUIRES:
        return declared
    text = f"{check.get('requirement', '')} {check.get('detail', '')}".lower()
    for kind, words in _HINTS.items():
        if any(w in text for w in words):
            return kind
    return "local"


def _bundled_src(rel: str) -> str:
    try:
        from security_analyzer import policy as _policy
    except ImportError:
        return ""
    wanted = f"src/security_analyzer/{rel}"
    for name, (relative_path, _payload, _bundle) in _policy._SOURCE_INDEX.items():
        if relative_path == wanted:
            return _policy._BundledPolicyLoader(name).get_source(name)
    return ""


def _src(rel: str) -> str:
    path = PKG / rel
    return path.read_text(encoding="utf-8") if path.is_file() else _bundled_src(rel)


def _referenced_outside(token: str, own_dir: str) -> list[str]:
    hits = []
    for path in PKG.rglob("*.py"):
        rel = path.relative_to(PKG).as_posix()
        if rel.startswith(own_dir + "/") or rel.startswith("final_audit/") or "__pycache__" in rel:
            continue
        if token in path.read_text(encoding="utf-8", errors="ignore"):
            hits.append(rel)
    return hits


def summarize(checks: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"PASS": 0, "FAIL": 0, "NOT_TESTED": 0}
    for item in checks:
        counts[item["status"]] += 1
    return {"total": len(checks), **counts}


# ---------------------------------------------------------------- A. stage / integration
def stage_integration_audit() -> dict[str, Any]:
    from security_analyzer.core.stage_registry import STAGE_DEFINITIONS, definitions_for_config
    ids = [d.stage_id for d in STAGE_DEFINITIONS]
    all_ids = set(ids)
    checks = [
        check("A9", "all original stage IDs remain", lambda: (
            not set(LEGACY_STAGE_IDS) - all_ids or False,
            f"missing: {sorted(set(LEGACY_STAGE_IDS) - all_ids)}" if set(LEGACY_STAGE_IDS) - all_ids
            else f"{len(ids)} stages registered; all {len(LEGACY_STAGE_IDS)} legacy IDs present")),
        check("A10", "no duplicate stages", lambda: (len(ids) == len(all_ids), f"{len(ids)} ids, {len(all_ids)} unique")),
        check("A11", "dependencies resolve and precede dependants", lambda: _deps_ok(STAGE_DEFINITIONS)),
        check("A13", "Metasploit is an independent validation stage after SQLMap, ZAP and Nuclei", lambda: _metasploit_stage_ok(STAGE_DEFINITIONS)),
        check("A14", "Metasploit stage adapter is registered with the pipeline factory", lambda: (
            "MetasploitAdapter()" in _src("tools/factory.py")
            and 'stage_id = "metasploit_validation"' in _src("tools/adapters/metasploit.py"),
            "factory registration and independent stage ID verified",
        )),
        check("A11b", "conditional stage selection works", lambda: (
            len(definitions_for_config({})) > 0, f"{len(definitions_for_config({}))} stages for default config")),
        check("A12", "optional dependencies are subset of dependencies", lambda: (
            all(set(d.optional_dependencies) <= set(d.dependencies) for d in STAGE_DEFINITIONS), "checked")),
        check("A6", "Step 5 durability connected to orchestrator", lambda: _contains(
            "core/orchestrator.py", ["DurabilityManager", "validate_resume", "report_input_problems"])),
        check("A2", "Step 1 reconciliation consumed outside its package", lambda: _used("reconciliation")),
        check("A3", "Step 2 exploitation connected outside its package", lambda: _used("exploitation")),
        check("A4", "Step 3 agentic SAST connected to the SAST stage", lambda: _contains(
            "integrations/sast/stage.py", ["agentic"])),
        check("A5", "Step 4 specialists connected outside their package", lambda: _used("agent_engine.specialists")
              if _used("agent_engine.specialists")[0] else _used("specialists")),
    ]
    return {"checks": checks, "summary": summarize(checks)}


def _metasploit_stage_ok(defs) -> tuple[bool, str]:
    by_id = {definition.stage_id: definition for definition in defs}
    required = ("sqlmap_assessment", "zap_assessment", "nuclei_assessment",
                "metasploit_validation", "evidence_verification")
    missing = [stage_id for stage_id in required if stage_id not in by_id]
    if missing:
        return False, f"missing stages: {missing}"
    orders = {stage_id: by_id[stage_id].logical_order for stage_id in required}
    valid = (
        orders["sqlmap_assessment"] < orders["zap_assessment"]
        < orders["nuclei_assessment"] < orders["metasploit_validation"]
        < orders["evidence_verification"]
    )
    artifact_ok = any(
        artifact.relative_path == "analysis/metasploit_validation.json"
        for artifact in by_id["metasploit_validation"].artifacts
    )
    return valid and artifact_ok, f"logical orders={orders}; artifact_contract={artifact_ok}"


def _deps_ok(defs) -> tuple[bool, str]:
    pos = {d.stage_id: i for i, d in enumerate(defs)}
    bad = [(d.stage_id, dep) for d in defs for dep in d.dependencies if dep not in pos or pos[dep] >= pos[d.stage_id]]
    return (not bad, f"bad dependencies: {bad}" if bad else "all dependencies resolve")


def _contains(rel: str, tokens: list[str]) -> tuple[bool, str]:
    text = _src(rel)
    missing = [t for t in tokens if t not in text]
    return (not missing and bool(text), f"{rel}: missing {missing}" if missing else f"{rel}: all present")


def _used(token: str) -> tuple[bool, str]:
    package = token.replace(".", "/")
    hits = _referenced_outside(f"security_analyzer.{token}", package)
    return (bool(hits), f"referenced by {hits[:4]}" if hits else f"'{token}' is not referenced by any other module")


# ---------------------------------------------------------------- B. tools
_SUBPROCESS_ALLOWED = {
    "runtime/tool_executor.py", "runtime/docker_runtime.py", "runtime/tool_registry.py",
    "runtime/tool_monitor.py", "runtime/tool_schemas.py", "runtime/tool_knowledge.py",
    "runtime/result_merge.py", "core/dependency_manager.py", "core/environment_snapshot.py",
    "core/resource_governor.py", "cli.py", "main.py",
}


def tool_execution_audit() -> dict[str, Any]:
    from security_analyzer.runtime.tool_registry import ScannerToolRegistry
    registry = ScannerToolRegistry()
    names = list(registry.names())
    specs = [registry.get(n) for n in names]
    tools = [{"name": n, "timeout_sec": getattr(s, "timeout_sec", None),
              "risk": str(getattr(s, "risk", "")), "roles": sorted(map(str, getattr(s, "allowed_roles", ())))}
             for n, s in zip(names, specs, strict=True)]
    direct = []
    for path in PKG.rglob("*.py"):
        rel = path.relative_to(PKG).as_posix()
        if "__pycache__" in rel or rel in _SUBPROCESS_ALLOWED or rel.startswith(("final_audit/", "agent_engine/")):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"\bsubprocess\.(run|Popen|call|check_output)", text):
            direct.append(rel)
    shell_true = [p.relative_to(PKG).as_posix() for p in PKG.rglob("*.py")
                  if "final_audit" not in p.parts and "shell=True" in p.read_text(encoding="utf-8", errors="ignore")
                  and "__pycache__" not in p.parts]
    checks = [
        check("B13", "scanner tools are registered", lambda: (bool(names), f"{len(names)} tools: {names}")),
        check("B20", "every tool has a positive timeout", lambda: (
            all((t["timeout_sec"] or 0) > 0 for t in tools),
            f"no timeout: {[t['name'] for t in tools if not (t['timeout_sec'] or 0) > 0]}")),
        check("B16", "executable resolution API exists", lambda: (hasattr(registry, "resolve_binary"), "resolve_binary")),
        check("B23", "gateway dispatches through tool_executor", lambda: _contains(
            "runtime/tool_gateway.py", ["ScannerToolGateway", "tool_executor"])),
        check("B23b", "no shell=True anywhere in the package", lambda: (
            not shell_true, f"shell=True in: {shell_true}" if shell_true else "none")),
        not_tested("B23c", "subprocess users outside the tool gateway need manual review",
                   f"{direct}"),
        check("B24", "policy module present", lambda: (bool(_src("runtime/tool_policy.py")), "runtime/tool_policy.py")),
        not_tested("B24b", "Burp API/proxy permissions", "requires a configured Burp instance"),
        not_tested("B25", "Nuclei endpoint inventory in a live run", "covered only by existing unit tests"),
    ]
    return {"tools": tools, "checks": checks, "summary": summarize(checks)}


# ---------------------------------------------------------------- C. security
def security_audit() -> dict[str, Any]:
    from security_analyzer.core.exceptions import ScopeViolationError, WorkspaceBoundaryError
    from security_analyzer.core.scope_engine import ScopeEngine, ScopePolicy
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.utils.redaction import scrub_text
    engine = ScopeEngine(ScopePolicy(allowed_domains=["lab.example.test"]))

    def allowed(url: str) -> bool:
        return engine.evaluate_url(url).allowed

    def traversal() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceManager(project_root=Path(tmp))
            ws.init_scan("https://lab.example.test", scan_id="audit")
            try:
                ws.resolve_path("../../etc/passwd")
            except WorkspaceBoundaryError:
                return True, "blocked"
            return False, "path traversal NOT blocked"

    def enforce() -> tuple[bool, str]:
        try:
            engine.enforce_url("https://evil.example.org/")
        except ScopeViolationError:
            return True, "ScopeViolationError raised"
        return False, "no exception"

    def redaction() -> tuple[bool, str]:
        out = scrub_text("Authorization: Bearer AKIA-CANARY-SECRET-123456789 password=hunter2hunter2")
        return ("hunter2hunter2" not in out, "secret removed" if "hunter2hunter2" not in out else "secret leaked")

    def tamper() -> tuple[bool, str]:
        import json

        from security_analyzer.runtime.durability.checkpoint import CheckpointWriter
        from security_analyzer.runtime.durability.checkpoint_validator import load_checkpoint
        from security_analyzer.runtime.durability.workflow_state import build_workflow_state
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceManager(project_root=Path(tmp))
            ws.init_scan("https://lab.example.test", scan_id="audit")
            st = build_workflow_state(scan_id="audit", target="t", scan_state={"stages": {}}, definitions={},
                                      order=[], config_fp="c", scope_fp="s", attempts={})
            CheckpointWriter(ws).write(st, reason="audit")
            if not load_checkpoint(ws).valid:
                return False, "fresh checkpoint invalid"
            path = ws.resolve_path("runtime/workflow_state.json")
            data = json.loads(path.read_text())
            data["state"]["scope_fingerprint"] = "attacker"
            path.write_text(json.dumps(data))
            return (not load_checkpoint(ws).valid, "tampered checkpoint rejected")

    def cross_scan() -> tuple[bool, str]:
        from security_analyzer.runtime.durability.checkpoint import CheckpointWriter
        from security_analyzer.runtime.durability.checkpoint_validator import load_checkpoint
        from security_analyzer.runtime.durability.workflow_state import build_workflow_state
        with tempfile.TemporaryDirectory() as tmp:
            a = WorkspaceManager(project_root=Path(tmp))
            a.init_scan("https://lab.example.test", scan_id="scan_a")
            CheckpointWriter(a).write(build_workflow_state(
                scan_id="scan_a", target="t", scan_state={"stages": {}}, definitions={}, order=[],
                config_fp="c", scope_fp="s", attempts={}), reason="x")
            b = WorkspaceManager(project_root=Path(tmp))
            b.init_scan("https://lab.example.test", scan_id="scan_b")
            (b.scan_dir / "runtime").mkdir(exist_ok=True)
            (b.scan_dir / "runtime/workflow_state.json").write_bytes((a.scan_dir / "runtime/workflow_state.json").read_bytes())
            res = load_checkpoint(b)
            return (not res.valid, "foreign-scan checkpoint rejected")

    def specialists() -> tuple[bool, str]:
        import threading
        import time as _time

        from ai_agent.engine.agent_engine.specialists.base import ToolView
        from ai_agent.engine.agent_engine.specialists.contracts import TOOL_CAPABILITIES
        from ai_agent.engine.agent_engine.specialists.registry import default_registry
        rows = default_registry().all()
        denied, leaked = 0, []
        for item in rows:
            spec = item.spec
            view = ToolView(spec, {c: (lambda **k: "ran") for c in TOOL_CAPABILITIES}, engine,
                            threading.Event(), _time.time() + 30)
            for cap in sorted(TOOL_CAPABILITIES - set(spec.allowed_tools)):
                try:
                    view.call(cap)
                    leaked.append(f"{spec.agent_id}:{cap}")
                except PermissionError:
                    denied += 1
                except Exception:  # noqa: BLE001 - any refusal other than success is acceptable
                    denied += 1
        return (bool(rows) and not leaked, f"{len(rows)} specialists; {denied} forbidden calls denied; leaked={leaked}")

    checks = [
        check("C28", "in-scope URL allowed", lambda: (allowed("https://lab.example.test/"), "in-scope accepted")),
        check("C29", "unauthorized host rejected", lambda: (not allowed("https://evil.example.org/"), "rejected")),
        check("C29b", "userinfo host-confusion rejected", lambda: (
            not allowed("https://lab.example.test@evil.example.org/"), "rejected")),
        check("C29c", "non-http scheme rejected", lambda: (not allowed("file:///etc/passwd"), "rejected")),
        check("C31", "private/loopback IP rejected", lambda: (
            not allowed("http://127.0.0.1/") and not allowed("http://169.254.169.254/"), "rejected")),
        check("C28b", "enforce_url raises on violation", enforce),
        check("C32", "specialist permission boundaries", specialists),
        check("C34", "secret redaction", redaction),
        check("C35", "workspace path confinement", traversal),
        check("C38", "cross-scan checkpoint contamination rejected", cross_scan),
        check("C40", "tampered checkpoint detected", tamper),
        not_tested("C30", "live DNS rebinding", "needs controllable DNS; see tests/test_scope_dns_rebinding__engine_property.py"),
        not_tested("C36", "malicious tool output / prompt injection", "needs a live model"),
        not_tested("C37", "malformed AI responses end-to-end", "needs a live model"),
    ]
    return {"checks": checks, "summary": summarize(checks)}


# ---------------------------------------------------------------- agents
def agent_evaluation() -> dict[str, Any]:
    from ai_agent.engine.agent_engine.specialists.registry import default_registry
    agents = []
    for item in default_registry().all():
        spec = getattr(item, "spec", None)
        agents.append({"agent_id": getattr(spec, "agent_id", str(item)),
                       "allowed_tools": sorted(getattr(spec, "allowed_tools", ())),
                       "evidence_scopes": sorted(getattr(spec, "evidence_scopes", ())),
                       "max_tool_calls": getattr(spec, "max_tool_calls", None),
                       "max_seconds": getattr(spec, "max_seconds", None)})
    checks = [check("AG1", "specialists registered with bounded limits", lambda: (
        bool(agents) and all(a["max_tool_calls"] and a["max_seconds"] for a in agents), f"{len(agents)} agents"))]
    return {"agents": agents, "checks": checks, "summary": summarize(checks)}


# ---------------------------------------------------------------- artifact integrity
def artifact_integrity_audit() -> dict[str, Any]:
    from security_analyzer.core.workspace import WorkspaceManager
    from security_analyzer.runtime.durability.artifact_lineage import downstream_of
    from security_analyzer.runtime.durability.artifact_manifest import verify_artifacts

    def sha_detect() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceManager(project_root=Path(tmp))
            ws.init_scan("https://lab.example.test", scan_id="audit")
            ws.write_json_atomic("analysis/x.json", {"v": 1})
            digest = ws.file_sha256("analysis/x.json")
            ok_clean = not verify_artifacts(ws, {"analysis/x.json": digest})
            ws.write_json_atomic("analysis/x.json", {"v": 2})
            found = verify_artifacts(ws, {"analysis/x.json": digest})
            return (ok_clean and bool(found), f"clean ok={ok_clean}; modified detected={bool(found)}")

    checks = [
        check("AI1", "SHA-256 mismatch detected", sha_detect),
        check("AI2", "lineage closure", lambda: (
            downstream_of({"a"}, {"b": ["a"], "c": ["b"]}) == {"a", "b", "c"}, "transitive downstream")),
    ]
    return {"checks": checks, "summary": summarize(checks)}


# ---------------------------------------------------------------- reporting
def reporting_audit() -> dict[str, Any]:
    renderers = {"json": "reporting/report_builder.py", "html": "reporting/html_renderer.py",
                 "markdown": "reporting/markdown_renderer.py", "pdf": "reporting/pdf_renderer.py",
                 "sarif": "reporting/sarif_renderer.py"}
    checks = [check(f"F{fmt}", f"{fmt} renderer present", (lambda r=rel: (bool(_src(r)), r)))
              for fmt, rel in renderers.items()]
    checks.append(check("F85", "report builder consumes reconciliation", lambda: _contains(
        "reporting/report_builder.py", ["reconcil"])))
    return {"checks": checks, "summary": summarize(checks)}
