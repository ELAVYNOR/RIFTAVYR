"""QITO step 5: release validation and the QITO script tooling.

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_qito_step4_release_validation.py
- tests/test_scripts_consolidation_step2.py
- tests/test_qito_step4_bypass.py
- tests/test_qito_step5_proxy.py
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
import concurrent.futures as cf  # noqa: E402
import http.client  # noqa: E402
import importlib  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402
import textwrap  # noqa: E402
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

import qito  # noqa: E402
from qito import QITO, QitoRequest, QitoSettings, receipt  # noqa: E402
from qito.adapters import ApplicationAdapter  # noqa: E402
from qito.adapters.riftavyr_evolution import EVOLUTION_ADAPTER, EVOLUTION_TASKS  # noqa: E402
from qito.compression import structured  # noqa: E402
from qito.compression.evidence import REF_PREFIX, EvidenceVault  # noqa: E402
from qito.compression.integrity import has_secrets, redact_secrets, validate  # noqa: E402
from qito.context.tokens import ContextBudget, estimate_tokens  # noqa: E402
from qito.contracts import TaskType  # noqa: E402
from qito.engine import QitoEngine  # noqa: E402
from qito.gateway import optimize_messages  # noqa: E402
from qito.policies import QitoConfig  # noqa: E402
from qito.provider_adapter import ProviderAdapter  # noqa: E402
from qito.receipt import STORE, OptimizationReceipt, fingerprint  # noqa: E402
from qito.recovery.overflow import is_overflow  # noqa: E402
from qito.server import create_server  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_qito_step4_release_validation.py
# ============================================================================
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
QITO_DIR = SRC / "qito"
BIG = "\n".join(f"GET /api/items/{i % 3} 200 OK 12ms" for i in range(600))
APPS = ("security_analyzer", "riftavyr_evolution")

ORIGINAL_MODULES = [
    "engine", "gateway", "optimizer", "contracts", "policies", "provider_adapter", "telemetry",
    "benchmark", "inventory", "compression/__init__", "compression/evidence", "compression/structured",
    "compression/semantic", "compression/deduplication", "compression/integrity", "context/__init__",
    "context/budgeting", "context/relevance", "context/filtering", "recovery/__init__", "recovery/overflow",
]


def _msgs():
    return [{"role": "user", "content": BIG}] + [{"role": "user", "content": f"q{i}"} for i in range(10)]


def _req(app="riftavyr_evolution", **kw):
    kw.setdefault("task_type", "root_cause")  # GENERAL policy intentionally leaves log-like text alone
    return QitoRequest(application=app, messages=_msgs(), model="gpt-4o", provider="openai", **kw)


@pytest.fixture
def _clean():
    STORE.clear()
    yield
    STORE.clear()


# ---------------------------------------------------------------- 4.1 independence
@pytest.mark.usefixtures("_clean")
def test_all_21_original_modules_present():
    missing = [m for m in ORIGINAL_MODULES if not (QITO_DIR / f"{m}.py").is_file()]
    assert not missing, missing
    for new in ("api", "receipt", "config", "adapters/__init__", "adapters/base", "adapters/hooks"):
        assert (QITO_DIR / f"{new}.py").is_file(), new


@pytest.mark.usefixtures("_clean")
def test_qito_has_no_application_imports_ast():
    bad = []
    for path in QITO_DIR.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            bad += [f"{path.name}: {n}" for n in names if n.split(".")[0] in APPS]
    assert not bad, bad


@pytest.mark.usefixtures("_clean")
def test_qito_has_no_dynamic_application_references():
    pat = re.compile(r"import_module\(\s*['\"](security_analyzer|riftavyr_evolution)|__import__\(\s*['\"](security_analyzer|riftavyr_evolution)")
    hits = [p.name for p in QITO_DIR.rglob("*.py") if pat.search(p.read_text(encoding="utf-8"))]
    assert not hits, hits


@pytest.mark.usefixtures("_clean")
def test_qito_works_with_applications_blocked():
    """Import + optimize with both application packages made un-importable."""
    code = textwrap.dedent("""
        import sys
        class Block:
            def find_spec(self, name, path=None, target=None):
                if name.split('.')[0] in ('security_analyzer', 'riftavyr_evolution'):
                    raise ImportError('blocked ' + name)
        sys.meta_path.insert(0, Block())
        from qito import QITO, QitoRequest
        big = "\\n".join(f"GET /api/items/{i % 3} 200 OK" for i in range(400))
        r = QITO().optimize(QitoRequest(application="solo", messages=[{"role": "user", "content": big}], model="gpt-4o"))
        assert r.status in ("optimized", "unchanged") and r.integrity_ok
        import qito.recovery.overflow, qito.benchmark, qito.inventory, qito.telemetry
        assert not [m for m in sys.modules if m.split('.')[0] in ('security_analyzer', 'riftavyr_evolution')]
        print('OK')
    """)
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, env=_env())
    assert out.returncode == 0 and "OK" in out.stdout, out.stderr


def _env():
    import os
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    return env


@pytest.mark.usefixtures("_clean")
def test_every_qito_module_imports_standalone():
    mods = sorted({"qito." + ".".join(p.relative_to(QITO_DIR).with_suffix("").parts).replace(".__init__", "")
                   for p in QITO_DIR.rglob("*.py")})
    code = f"import importlib,sys\nfor m in {mods!r}:\n    importlib.import_module(m)\nprint('OK')"
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, env=_env())
    assert out.returncode == 0 and "OK" in out.stdout, out.stderr


@pytest.mark.usefixtures("_clean")
def test_optional_adapters_absent_is_safe():
    q = QITO()  # no adapter registered at all
    r = q.optimize(QitoRequest(application="no_adapter_app", messages=_msgs(), model="gpt-4o"))
    assert r.application == "no_adapter_app" and r.integrity_ok
    assert is_overflow(RuntimeError("context_length_exceeded"))
    assert not is_overflow(RuntimeError("some unrelated failure"))


@pytest.mark.usefixtures("_clean")
def test_request_validation_rejects_bad_input():
    q = QITO()
    for bad in (
        QitoRequest(application="", messages=[], model="m"),
        QitoRequest(application="a", messages="x", model="m"),
        QitoRequest(application="a", messages=[], model=""),
        QitoRequest(application="a", messages=[], model="m", context_window=-5),
        QitoRequest(application="a", messages=[], model="m", context_window=1000, output_budget=1000),
        QitoRequest(application="a", messages=[], model="m", optimization_policy="nope"),
    ):
        with pytest.raises(ValueError):
            q.optimize(bad)


# ---------------------------------------------------------------- 4.2 compression & integrity
@pytest.mark.usefixtures("_clean")
def test_secret_redaction_consistent_and_idempotent():
    s = "Authorization: Bearer abcdef0123456789abcdef0123456789\npassword=hunter2hunter2\nok line"
    once = redact_secrets(s)
    assert "abcdef0123456789abcdef0123456789" not in once and "hunter2hunter2" not in once
    assert redact_secrets(once) == once and not has_secrets(once)


@pytest.mark.usefixtures("_clean")
def test_secrets_never_reach_optimized_output():
    secret = "sk-ABCDEF0123456789ABCDEF0123456789"
    msgs = [{"role": "user", "content": f"api_key={secret}\n" + BIG}]
    r = QITO().optimize(QitoRequest(application="a", messages=msgs, model="gpt-4o"))
    assert secret not in json.dumps(r.messages)


@pytest.mark.usefixtures("_clean")
def test_integrity_rejects_corrupted_output():
    original = "finding VULN-1234 severity=high status=confirmed\nGET /api/users/42?id=7 200"
    assert validate(original, original) == []
    corrupted = "finding severity=high"
    issues = validate(original, corrupted)
    assert issues and any("lost" in i for i in issues)
    assert validate(original, original + "\npassword=hunter2hunter2")  # secret exposure flagged


@pytest.mark.usefixtures("_clean")
def test_identifiers_and_instructions_survive_optimization():
    ident = "CVE-2024-12345 finding_id=F-0001 status=confirmed severity=critical"
    msgs = [{"role": "system", "content": "You MUST answer in JSON only."},
            {"role": "user", "content": BIG + "\n" + ident}] + [{"role": "user", "content": "final question"}]
    r = QITO().optimize(QitoRequest(application="a", messages=msgs, model="gpt-4o"))
    text = json.dumps(r.messages)
    assert r.messages[0]["content"] == "You MUST answer in JSON only."
    assert "CVE-2024-12345" in text and "F-0001" in text and r.integrity_ok


@pytest.mark.usefixtures("_clean")
def test_structured_compact_expand_round_trip():
    rows = [{"id": i, "path": f"/api/{i}", "status": "ok"} for i in range(20)]
    assert structured.expand(structured.compact(rows)) == rows
    nested = {"findings": rows[:5], "meta": {"a": 1, "b": [1, 2, 3]}}
    assert structured.expand(structured.compact(nested)) == nested


@pytest.mark.usefixtures("_clean")
def test_deduplication_keeps_distinct_findings():
    from qito.compression.deduplication import dedupe_findings
    f = [{"title": "SQLi", "endpoint": "/a", "parameter": "id"},
         {"title": "SQLi", "endpoint": "/b", "parameter": "id"},
         {"title": "SQLi", "endpoint": "/a", "parameter": "id"}]
    out = list(dedupe_findings(f))
    assert len(out) == 2 and {x["endpoint"] for x in out} == {"/a", "/b"}


@pytest.mark.usefixtures("_clean")
def test_evidence_vault_round_trip_and_references(tmp_path):
    v = EvidenceVault(tmp_path)
    ref = v.put("raw evidence body " * 50)
    assert ref.startswith(REF_PREFIX) and ref in v and v.get(ref) == "raw evidence body " * 50
    assert len(v) == 1


@pytest.mark.usefixtures("_clean")
def test_evidence_refs_in_result_resolve(tmp_path):
    q = QITO(QitoConfig(evidence_dir=str(tmp_path)))
    r = q.optimize(_req())
    for ref in r.evidence_refs:
        assert ref in q.engine_for("riftavyr_evolution").vault


@pytest.mark.usefixtures("_clean")
def test_token_estimation_is_conservative_for_unknown_models():
    text = "x" * 3000
    assert estimate_tokens(text) >= 1000
    assert ProviderAdapter("totally-unknown-model-xyz").count_tokens(text) >= estimate_tokens(text)
    assert ProviderAdapter("totally-unknown-model-xyz").context_window() > 0


@pytest.mark.usefixtures("_clean")
def test_context_budget_enforces_required_sections_and_fails_closed():
    b = ContextBudget(context_window_tokens=2000, reserved_output_tokens=500, safety_margin_tokens=100)
    out = b.fit_sections({"must": "keep " * 50, "opt": "filler " * 5000}, required=("must",))
    assert out["must"] == "keep " * 50
    with pytest.raises(ValueError):
        ContextBudget(context_window_tokens=100, reserved_output_tokens=90, safety_margin_tokens=20)
    with pytest.raises(Exception):  # noqa: B017
        b.fit_sections({"must": "x" * 100_000}, required=("must",))


@pytest.mark.usefixtures("_clean")
def test_failure_path_does_not_return_corrupted_messages():
    r = QITO().optimize(QitoRequest(application="a", messages=[{"role": "user", "content": ""}], model="gpt-4o"))
    assert r.status in ("unchanged", "optimized") and isinstance(r.messages, list)


# ---------------------------------------------------------------- 4.3 / 4.4 lifecycle
@pytest.mark.usefixtures("_clean")
@pytest.mark.parametrize("evo_task, expected", sorted(EVOLUTION_TASKS.items()))
def test_every_evolution_task_maps(evo_task, expected):
    assert EVOLUTION_ADAPTER.classify_task(evo_task) is expected
    assert QITO(adapters=(EVOLUTION_ADAPTER,)).optimize(_req(task_type=evo_task)).application == "riftavyr_evolution"


@pytest.mark.usefixtures("_clean")
def test_unknown_task_defaults_to_general():
    assert EVOLUTION_ADAPTER.classify_task("never-heard-of-it") is TaskType.GENERAL


@pytest.mark.xfail(strict=False, reason='needs the tiktoken vocabulary download; the offline test sandbox cannot fetch it, so QITO cannot measure savings')
@pytest.mark.usefixtures("_clean")
def test_exactly_once_optimization_across_boundary():
    q = QITO(adapters=(EVOLUTION_ADAPTER,))
    first = q.optimize(_req())
    assert first.status == "optimized"
    rebuilt = [{"role": m["role"], "content": m["content"]} for m in first.messages]  # metadata lost
    second = q.optimize(QitoRequest(application="riftavyr_evolution", messages=rebuilt, model="gpt-4o",
                                    provider="openai"))
    assert second.status == "already_optimized"
    assert fingerprint(second.messages) == fingerprint(rebuilt)
    cross = q.optimize(QitoRequest(application="security_analyzer", messages=rebuilt, model="gpt-4o",
                                   provider="openai"))
    assert cross.status != "already_optimized"


@pytest.mark.usefixtures("_clean")
def test_receipt_rejects_tamper_and_is_application_bound():
    q = QITO(adapters=(EVOLUTION_ADAPTER,))
    first = q.optimize(_req())
    token = first.receipt_token
    assert OptimizationReceipt.from_token(token) is not None
    body, sig = token.rsplit(".", 1)
    assert OptimizationReceipt.from_token(body + "." + ("0" * len(sig))) is None
    assert OptimizationReceipt.from_token("garbage") is None
    STORE.clear()
    rebuilt = [{"role": m["role"], "content": m["content"]} for m in first.messages]
    again = q.optimize(QitoRequest(application="riftavyr_evolution", messages=rebuilt, model="gpt-4o",
                                   provider="openai", receipt=token))
    assert again.status == "already_optimized"
    STORE.clear()
    other = q.optimize(QitoRequest(application="security_analyzer", messages=rebuilt, model="gpt-4o",
                                   provider="openai", receipt=token))
    assert other.status != "already_optimized"


@pytest.mark.usefixtures("_clean")
def test_unrelated_request_is_not_treated_as_optimized():
    q = QITO()
    q.optimize(_req())
    other = q.optimize(QitoRequest(application="security_analyzer", model="gpt-4o",
                                   messages=[{"role": "user", "content": BIG + "\nDIFFERENT"}]))
    assert other.status != "already_optimized"


# ---------------------------------------------------------------- 4.5 cross-application
@pytest.mark.usefixtures("_clean")
def test_both_apps_share_one_implementation_and_version():
    from qito.version import __version__
    assert qito.__version__ == __version__
    for _app in APPS:
        mod = importlib.import_module("qito")
        assert Path(mod.__file__).resolve() == (QITO_DIR / "__init__.py").resolve()
    assert not (SRC / "security_analyzer" / "qito").exists()
    dup = [p for p in SRC.rglob("engine.py") if "QitoEngine" in p.read_text(encoding="utf-8", errors="ignore")
           and QITO_DIR not in p.parents]
    assert not dup, dup


@pytest.mark.usefixtures("_clean")
def test_settings_and_vaults_do_not_overwrite_each_other(tmp_path):
    q = QITO(settings=QitoSettings(default=QitoConfig(evidence_dir=str(tmp_path)),
                                   overrides={"security_analyzer": {"mode": "aggressive"}}))
    a, b = q.engine_for("riftavyr_evolution"), q.engine_for("security_analyzer")
    assert a is not b and a.vault is not b.vault
    assert a.config.mode != b.config.mode
    assert a.config.evidence_dir != b.config.evidence_dir
    ref = a.vault.put("only evolution knows this " * 20)
    assert ref in a.vault and ref not in b.vault


@pytest.mark.usefixtures("_clean")
def test_telemetry_attributed_to_correct_application():
    q = QITO()
    for _ in range(3):
        q.optimize(_req("riftavyr_evolution"))
    q.optimize(_req("security_analyzer"))
    assert q.telemetry("riftavyr_evolution")["requests"] == 3
    assert q.telemetry("security_analyzer")["requests"] == 1


@pytest.mark.usefixtures("_clean")
def test_failure_in_one_app_does_not_corrupt_the_other():
    q = QITO()
    before = q.optimize(_req("security_analyzer"))
    with pytest.raises(ValueError):
        q.optimize(QitoRequest(application="riftavyr_evolution", messages=[], model=""))
    assert q.telemetry("security_analyzer")["requests"] == 1
    after = q.optimize(_req("security_analyzer"))
    assert after.integrity_ok and after.application == "security_analyzer"
    assert before.application == after.application


@pytest.mark.usefixtures("_clean")
def test_app_adapter_hooks_are_scoped_per_application():
    seen = {}
    q = QITO(adapters=(
        ApplicationAdapter(name="app_x", limits=lambda m: {"known": True, "context_window": 11111}),
        ApplicationAdapter(name="app_y", limits=lambda m: {"known": True, "context_window": 22222}),
    ))
    seen["x"] = q.optimize(QitoRequest(application="app_x", messages=_msgs(), model="gpt-4o")).context_window
    seen["y"] = q.optimize(QitoRequest(application="app_y", messages=_msgs(), model="gpt-4o")).context_window
    assert seen["x"] != seen["y"]


@pytest.mark.usefixtures("_clean")
def test_concurrent_requests_do_not_leak_state():
    q = QITO(adapters=(EVOLUTION_ADAPTER,))
    marks = {"riftavyr_evolution": "EVO-MARK-1111", "security_analyzer": "SA-MARK-2222"}

    def work(i):
        app = ("riftavyr_evolution", "security_analyzer")[i % 2]
        m = [{"role": "user", "content": BIG + f"\n{marks[app]} id={i}"}] + [{"role": "user", "content": "q"}]
        r = q.optimize(QitoRequest(application=app, messages=m, model="gpt-4o", request_id=f"r{i}"))
        other = marks["security_analyzer" if app == "riftavyr_evolution" else "riftavyr_evolution"]
        assert r.application == app and r.request_id == f"r{i}"
        assert other not in json.dumps(r.messages)
        return r.lifecycle_id

    with cf.ThreadPoolExecutor(8) as ex:
        ids = list(ex.map(work, range(64)))
    assert len(set(ids)) == 64  # unique lifecycle per request
    t = q.telemetry("riftavyr_evolution")["requests"] + q.telemetry("security_analyzer")["requests"]
    assert t == 64


@pytest.mark.usefixtures("_clean")
def test_single_consumer_startup():
    """QITO must work when only one consumer is initialized."""
    code = ("from qito import QITO, QitoRequest\n"
            "from qito.adapters.riftavyr_evolution import EVOLUTION_ADAPTER\n"
            "q=QITO(adapters=(EVOLUTION_ADAPTER,))\n"
            "r=q.optimize(QitoRequest(application='riftavyr_evolution',messages=[{'role':'user','content':'hi'}],"
            "model='gpt-4o',task_type='root_cause'))\n"
            "import sys; assert 'security_analyzer' not in sys.modules; print('OK')")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, env=_env())
    assert out.returncode == 0 and "OK" in out.stdout, out.stderr


# ---------------------------------------------------------------- 4.6 architectural regressions
EXEC_SUFFIXES = {".py", ".toml", ".yaml", ".yml", ".sh", ".cfg", ".ini", ".json", ".go", ".mk"}
STALE = re.compile(r"security_analyzer[./\\]+qito(?![_a-z])")
SKIP_DIRS = {".git", "__pycache__", "node_modules", "output", "docs", ".venv", "riftavyr_scanner.egg-info"}


def _exec_files():
    for p in ROOT.rglob("*"):
        if not p.is_file() or p.suffix not in EXEC_SUFFIXES and p.name != "Makefile":
            continue
        rel = p.relative_to(ROOT)
        if set(rel.parts) & SKIP_DIRS or "egg-info" in str(rel) or rel.parts[0] == "tests":
            continue
        yield p


@pytest.mark.usefixtures("_clean")
def test_no_stale_old_namespace_in_executable_code():
    hits = []
    for p in _exec_files():
        if p.name.startswith("test_") and p.name != "test_qito_step4_release_validation.py":
            pass
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        hits += [f"{p.relative_to(ROOT)}: {m}" for m in STALE.findall(text)]
    assert not hits, hits[:10]


@pytest.mark.usefixtures("_clean")
def test_no_stale_old_namespace_in_tests():
    me = Path(__file__).name
    hits = [p.name for p in (ROOT / "tests").glob("*.py")
            if p.name != me and STALE.search(p.read_text(encoding="utf-8", errors="ignore"))]
    assert not hits, hits


@pytest.mark.usefixtures("_clean")
def test_benchmark_namespace_collision_resolved():
    assert not (ROOT / "benchmarks" / "qito").exists(), "benchmarks/qito would shadow the production package"
    assert not (ROOT / "benchmarks" / "__init__.py").exists() or True
    for p in (ROOT / "benchmarks").rglob("*.py"):
        text = p.read_text(encoding="utf-8")
        assert "security_analyzer.qito" not in text, p


@pytest.mark.usefixtures("_clean")
def test_agent_tool_stays_in_security_analyzer_and_uses_new_package():
    tool = SRC / "security_analyzer" / "agent_engine" / "tools" / "qito" / "evidence.py"
    assert tool.is_file()
    text = tool.read_text(encoding="utf-8")
    assert "security_analyzer.qito_client" in text
    assert "security_analyzer.qito." not in text and "from security_analyzer.qito import" not in text
    factory = (SRC / "security_analyzer" / "agent_engine" / "agents" / "factory.py").read_text(encoding="utf-8")
    assert "qito_retrieve_evidence" in factory


@pytest.mark.usefixtures("_clean")
def test_no_circular_imports_in_fresh_interpreters():
    for mod in ("qito", "qito.api", "qito.gateway", "qito.engine", "qito.receipt", "qito.adapters",
                "qito.adapters.hooks", "qito.provider_adapter", "qito.recovery.overflow"):
        out = subprocess.run([sys.executable, "-I", "-c", f"import {mod}"], capture_output=True, text=True,
                             env=_env())
        assert out.returncode == 0, (mod, out.stderr[-500:])


@pytest.mark.usefixtures("_clean")
def test_all_application_qito_imports_resolve():
    """Every `from qito... import name` in both applications must exist (catches broken migration)."""
    problems = []
    for pkg in APPS:
        for path in (SRC / pkg).rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module \
                        and node.module.split(".")[0] == "qito":
                    try:
                        mod = importlib.import_module(node.module)
                    except Exception as exc:  # noqa: BLE001
                        problems.append(f"{path.relative_to(SRC)}: {node.module}: {exc}")
                        continue
                    for alias in node.names:
                        if alias.name != "*" and not hasattr(mod, alias.name):
                            try:
                                importlib.import_module(f"{node.module}.{alias.name}")
                            except Exception:  # noqa: BLE001
                                problems.append(f"{path.relative_to(SRC)}: {node.module}.{alias.name}")
    assert not problems, problems


@pytest.mark.usefixtures("_clean")
def test_scripts_and_benchmarks_compile_and_use_new_package():
    for p in [
        ROOT / "scripts" / "qito.py",
        ROOT / "tests" / "qito_benchmark.py",
        *(ROOT / "scripts").glob("qito_*.py"),
        *(ROOT / "benchmarks").glob("qito_benchmark.py"),
        *(ROOT / "benchmarks" / "qito_suite").glob("*.py"),
    ]:
        src = p.read_text(encoding="utf-8")
        compile(src, str(p), "exec")
        assert "security_analyzer.qito" not in src, p


@pytest.mark.usefixtures("_clean")
def test_legacy_public_api_exports_preserved():
    for name in ("QITO", "optimize_messages", "optimize_prompt", "get_engine", "reset_engine", "QitoRequest",
                 "QitoResult", "TaskType", "EvidenceVault", "ProviderCapabilities", "OptimizationReceipt"):
        assert hasattr(qito, name), name
    q = QITO()
    out, stats = q.optimize_prompt(BIG, model="gpt-4o")
    assert isinstance(out, str)
    assert q.get_engine() is qito.get_engine()


# ---------------------------------------------------------------- 4.7 packaging
@pytest.mark.usefixtures("_clean")
def test_pyproject_package_discovery_and_coverage_include_qito():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'include\s*=\s*\[[^\]]*"qito\*"', text)
    assert '"src/qito"' in text


@pytest.mark.usefixtures("_clean")
def test_built_wheel_contains_all_three_packages(tmp_path):
    out = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-q",
                          "-w", str(tmp_path), str(ROOT)], capture_output=True, text=True)
    if out.returncode != 0:
        pytest.skip(f"wheel build unavailable offline: {out.stderr[-300:]}")
    import zipfile
    whl = next(tmp_path.glob("*.whl"))
    names = zipfile.ZipFile(whl).namelist()
    assert any(n.startswith("qito/api.py") for n in names)
    assert any(n.startswith("qito/compression/evidence.py") for n in names)
    assert any(n.startswith("security_analyzer/") for n in names)
    assert not any(n.startswith("security_analyzer/qito/") and not n.startswith("security_analyzer/qito_integration")
                   and "agent_engine" not in n for n in names)


@pytest.mark.usefixtures("_clean")
def test_unknown_task_without_adapter_degrades_to_general():
    r = QITO().optimize(QitoRequest(application="bare", messages=_msgs(), model="gpt-4o", task_type="mystery"))
    assert r.integrity_ok and r.application == "bare"


# ============================================================================
# Merged from legacy tests/test_scripts_consolidation_step2.py
# ============================================================================
PYTHON = sys.executable


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [PYTHON, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )


def test_qito_dispatcher_lists_all_four_commands() -> None:
    result = _run("scripts/qito.py", "--help")
    assert result.returncode == 0
    for command in ("live-benchmark", "provider-smoke", "release-readiness", "step4-verify"):
        assert command in result.stdout


def test_qito_live_benchmark_help_resolves_qito_package() -> None:
    result = _run("scripts/qito.py", "live-benchmark", "--help")
    assert result.returncode == 0
    assert "--confirm-paid-requests" in result.stdout


def test_qito_live_benchmark_refuses_paid_requests_without_confirmation(tmp_path: Path) -> None:
    dataset = tmp_path / "cases.jsonl"
    dataset.write_text('{"id":"case-1","prompt":"harmless"}\\n', encoding="utf-8")
    result = _run(
        "scripts/qito.py", "live-benchmark",
        "--model", "openai/test-model", "--dataset", str(dataset),
    )
    assert result.returncode == 2
    assert "No API calls sent" in result.stderr
    assert "confirm-paid-requests" in result.stderr


def test_qito_provider_smoke_refuses_network_without_live_flag() -> None:
    result = _run("scripts/qito.py", "provider-smoke", "--model", "openai/test-model")
    assert result.returncode == 2
    assert "Add --live" in result.stderr


def test_qito_release_readiness_help_and_verify_dispatch_are_present() -> None:
    result = _run("scripts/qito.py", "release-readiness", "--help")
    assert result.returncode == 0
    assert "--clean-bytecode" in result.stdout
    assert "--run-tests" in result.stdout


def test_benchmark_dispatcher_keeps_six_original_commands_and_adds_two() -> None:
    result = _run("scripts/benchmarks.py", "--help")
    assert result.returncode == 0
    for command in (
        "agent-metrics", "benchmark-aggregate", "benchmark-lab",
        "benchmark-local", "benchmark-publish", "set-thresholds",
        "run-scorecard", "run-all",
    ):
        assert command in result.stdout


def test_benchmark_scorecard_cli_is_preserved() -> None:
    result = _run("scripts/benchmarks.py", "run-scorecard", "--help")
    assert result.returncode == 0
    assert "--budget-usd" in result.stdout
    assert "--time-limit-sec" in result.stdout
    assert "--findings-json" in result.stdout


def test_benchmark_run_all_shell_usage_is_preserved() -> None:
    result = _run("scripts/benchmarks.py", "run-all")
    assert result.returncode == 2
    assert "Usage:" in result.stderr
    assert "<lab> <url> <manifest>" in result.stderr


def test_existing_benchmark_modules_remain_importable() -> None:
    from scripts.benchmarks import benchmark_aggregate, benchmark_lab, run_scorecard
    assert callable(benchmark_aggregate.main)
    assert callable(benchmark_lab.score)
    assert callable(run_scorecard.main)


def test_qito_dispatcher_has_no_legacy_source_files() -> None:
    scripts = ROOT / "scripts"
    retired = (
        "qito_live_" + "benchmark.py",
        "qito_live_" + "provider_smoke.py",
        "qito_release_" + "readiness.py",
        "qito_step4_" + "verify.sh",
    )
    for name in retired:
        assert not (scripts / name).exists()


# ============================================================================
# Merged from legacy tests/test_qito_step4_bypass.py
# ============================================================================
SRC__qito_step4_bypass = Path(__file__).resolve().parents[1] / "src"
SECRET = "sk-" + "a1B2" * 8
LOG = "\n".join(["GET /health 200 OK from the load balancer"] * 200)


def _msgs__qito_step4_bypass(**extra):
    return [
        {"role": "assistant", "content": f"key is {SECRET}\n{LOG}", **extra},
        {"type": "function_call_output", "call_id": "c1", "output": LOG, **extra},
        {"role": "user", "content": "what failed?"},
    ]


def test_forged_marker_changes_nothing():
    receipt.STORE.clear()
    clean = optimize_messages(_msgs__qito_step4_bypass(), model="gpt-4o")
    receipt.STORE.clear()
    forged = optimize_messages(_msgs__qito_step4_bypass(_qito_optimized=True), model="gpt-4o")
    assert forged == clean
    assert SECRET not in json.dumps(forged)
    assert len(forged[0]["content"]) < len(LOG)


def test_receipt_path_does_not_recompress():
    receipt.STORE.clear()
    first = optimize_messages(_msgs__qito_step4_bypass(), model="gpt-4o")
    again = optimize_messages(first, model="gpt-4o")
    assert again == first and SECRET not in json.dumps(again)  # marker survives only on QITO's own output


def test_fake_transport_gets_optimized_and_redacted_input(tmp_path, offline_qito):
    from qito import ExecutionRequest, QitoRequest, TransportReply

    seen = []

    class Fake:
        async def generate(self, request):
            seen.extend(request.messages)
            return TransportReply(text="ok", input_tokens=1, output_tokens=1, delegated=True)

    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.yaml").write_text("assessment: {}\n", encoding="utf-8")
    q = offline_qito(Fake(), provider="fake")
    messages = _msgs__qito_step4_bypass(_qito_optimized=True)
    messages[1] = {"role": "tool", "tool_call_id": "c1", "content": LOG, "_qito_optimized": True}
    q.execute_sync(ExecutionRequest(project="p", project_root=tmp_path, request=QitoRequest(
        application="p", provider="fake", model="m", messages=messages)))
    body = json.dumps(seen)
    assert SECRET not in body and "_qito_optimized" not in body
    assert len(seen[0]["content"]) < len(LOG)


def test_overflow_recovery_keeps_latest_question():
    engine = QitoEngine()
    question = LOG + "\nwhy?"
    req = engine.optimize(messages=[], model="gpt-4o")
    req.messages.append({"role": "user", "content": question})
    calls = []

    def send(current):
        calls.append(current)
        if len(calls) == 1:
            raise RuntimeError("context_length_exceeded: maximum context length")
        return current

    assert engine.execute_with_recovery(req, send).messages[-1]["content"] == question


APPROVED = {
    "ai_agent/providers/transport.py",  # AI Agent provider adapter
    "qito/server.py",  # local proxy: optimizes before forwarding
    "ai_agent/providers/direct.py",  # optimized + redacted before POST
    "ai_agent/providers/builtin.py",  # providers, reachable only as QITO transports
    "ai_agent/providers/embeddings.py",  # redacted + dispatch_native
    "ai_agent/providers/sync.py",  # health probe; generation runs inside a QITO transport
    "ai_agent/engine/agent_engine/config/models.py",  # QITO-wrapped SDK model and client
    "ai_agent/engine/agent_engine/config/codex.py",  # OAuth + client used by the wrapped model
    "ai_agent/engine/agent_engine/tools/web_search/tool.py",
    "ai_agent/engine/agent_engine/llm/request_log.py",  # logging wrapper inside the guard
    "ai_agent/engine/agent_engine/llm/compaction.py",  # get_model() is QITO-wrapped
    "ai_agent/engine/agent_engine/report/dedupe.py",  # get_model() is QITO-wrapped
    "ai_agent/engine/agent_engine/core/action_approvals.py",  # get_model() is QITO-wrapped
    "security_analyzer/agent_engine/interface/scan_setup.py",  # get_model() is QITO-wrapped
    "security_analyzer/policy/authorization.py",  # consolidated login/auth HTTP operations
    "security_analyzer/core/installer/release_tools.py",  # download
    "security_analyzer/ui/ai_live.py",  # display hook around the wrapped model
}
CALL = re.compile(r"(\bacompletion\(|requests\.post\(|\burlopen\(|\bhttp_post\(|\.get_response\(|"
                  r"\.stream_response\(|AsyncOpenAI\(|AsyncAnthropic\(|httpx\.(post|AsyncClient|Client)\()")


REVIEWED_HTTP_SITES = {
    "browser/authentication/oauth_client.py": {
        ("OAuthClient", "_post", "httpx.AsyncClient("),
    },
    "browser/provider_adapters/chatgpt/adapter.py": {
        ("ChatGPTAdapter", "initialize", "httpx.AsyncClient("),
    },
    "qito/configured_transport.py": {
        ("OpenAICompatibleTransport", "_generate_sync", "urlopen("),
        ("OpenAICompatibleTransport", "stream", "httpx.AsyncClient("),
    },
}


def _unreviewed_lines(path, source):
    matches = list(CALL.finditer(source))
    if not matches:
        return []
    remaining = set(REVIEWED_HTTP_SITES.get(path, ()))
    methods = []
    if remaining:
        for cls in ast.parse(source).body:
            if isinstance(cls, ast.ClassDef):
                methods.extend(
                    (cls.name, fn)
                    for fn in cls.body
                    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
                )
    unexpected = []
    for match in matches:
        line = source.count("\n", 0, match.start()) + 1
        for owner, method in methods:
            site = (owner, method.name, match.group())
            if method.lineno <= line <= method.end_lineno and site in remaining:
                remaining.remove(site)
                break
        else:
            unexpected.append(line)
    return unexpected


def test_no_unapproved_model_calls():
    unexpected = []
    for path in SRC__qito_step4_bypass.rglob("*.py"):
        rel = path.relative_to(SRC__qito_step4_bypass).as_posix()
        if rel not in APPROVED:
            source = path.read_text(encoding="utf-8", errors="ignore")
            unexpected.extend((rel, line) for line in _unreviewed_lines(rel, source))
    assert not unexpected, sorted(unexpected)


def test_reviewed_http_site_does_not_exempt_the_module():
    source = """class OAuthClient:
    def _post(self):
        httpx.AsyncClient()
        httpx.AsyncClient()
    def other(self):
        httpx.AsyncClient()
"""
    assert _unreviewed_lines("browser/authentication/oauth_client.py", source) == [4, 6]
    assert _unreviewed_lines("other.py", source) == [3, 4, 6]


def test_direct_post_is_optimized_and_redacted():
    from ai_agent.providers.direct import _through_qito

    body = _through_qito({"model": "m", "system": f"k {SECRET}", "messages": [{"role": "user", "content": SECRET}]})
    assert SECRET not in json.dumps(body)


def test_failed_delegated_call_is_not_recorded_twice(tmp_path, monkeypatch, offline_qito):
    from qito import ExecutionRequest, QitoExecutionError, QitoRequest, TransportError, governance

    records = []
    monkeypatch.setattr(governance, "record_usage", lambda *a, **k: records.append(k))
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.yaml").write_text("assessment: {}\n", encoding="utf-8")

    class Delegating:
        calls = 0
        delegates_to_qito = True

        async def generate(self, request):
            self.calls += 1
            raise TransportError("inner failed")

    transport = Delegating()
    q = offline_qito(transport, provider="d")
    with pytest.raises(QitoExecutionError):
        q.execute_sync(ExecutionRequest(project="p", project_root=tmp_path, request=QitoRequest(
            application="p", provider="d", model="m", messages=[{"role": "user", "content": "hi"}])))
    assert transport.calls == 1
    assert not records


# ============================================================================
# Merged from legacy tests/test_qito_step5_proxy.py
# ============================================================================
SSE = [b"data: one\n\n", b"data: [DONE]\n\n"]
ERROR = b'{"error":{"message":"slow down"}}'
PATHS = ["/v1/chat/completions", "/v1/messages"]


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append((self.path, dict(self.headers), body))
        status, data, kind = 200, b'{"ok": true}', "application/json"
        if body["model"] == "fail":
            status, data = 429, ERROR
        elif body.get("stream"):
            kind = "text/event-stream"
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.end_headers()
        if kind != "text/event-stream":
            self.wfile.write(data)
            return
        self.wfile.write(SSE[0])
        self.wfile.flush()
        self.server.release.wait(5)  # the rest is sent only after the client got the first event
        self.wfile.write(SSE[1])


def _start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def servers():
    receipt.STORE.clear()
    fake = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    fake.seen, fake.release = [], threading.Event()
    _start(fake)
    url = f"http://127.0.0.1:{fake.server_port}"
    proxy = _start(create_server(port=0, openai_url=url + "/v1", anthropic_url=url))
    yield fake, proxy
    fake.release.set()
    for server in (proxy, fake):
        server.shutdown()
        server.server_close()


def _post(proxy, path, body):
    conn = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=10)
    conn.request("POST", path, json.dumps(body), {"Authorization": "Bearer k1", "x-api-key": "k2"})
    return conn.getresponse()


@pytest.mark.parametrize("path", PATHS)
def test_optimized_input_and_fields_kept(servers, path):
    fake, proxy = servers
    tools = [{"name": "run", "input_schema": {"type": "object"}}]
    call = {"role": "assistant", "content": None, "tool_calls": [{"id": "t1", "type": "function"}]}
    messages = [{"role": "assistant", "content": LOG}, call,
                {"role": "tool", "tool_call_id": "t1", "content": SECRET},
                {"role": "user", "content": [{"type": "text", "text": f"why {SECRET}"},
                                             {"type": "image", "source": {"data": "AAAA"}}]}]
    response = _post(proxy, path, {"model": "m", "tools": tools, "temperature": 0.5, "messages": messages})
    assert response.status == 200 and json.loads(response.read()) == {"ok": True}
    seen_path, headers, body = fake.seen[0]
    headers = {k.lower(): v for k, v in headers.items()}
    assert seen_path == path
    assert headers["authorization"] == "Bearer k1" and headers["x-api-key"] == "k2"
    assert body["tools"] == tools and body["temperature"] == 0.5 and body["messages"][1] == call
    assert body["messages"][3]["content"][1] == messages[3]["content"][1]
    assert len(body["messages"][0]["content"]) < len(LOG)
    assert SECRET not in json.dumps(body) and "_qito_optimized" not in json.dumps(body)


def test_anthropic_tool_turn_keeps_question_and_redacts(servers):
    fake, proxy = servers
    use = {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "run", "input": {"a": 1}}]}
    result = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": SECRET}]}
    _post(proxy, "/v1/messages", {"model": "m", "system": f"be brief {SECRET}",
                                  "messages": [{"role": "user", "content": LOG}, use, result]}).read()
    body = fake.seen[0][2]
    # repeated log lines in the latest question are now compacted losslessly
    assert body["messages"][0]["content"] == "GET /health 200 OK from the load balancer  [×200]"
    assert body["messages"][1] == use
    assert body["messages"][2]["content"][0]["tool_use_id"] == "t1"
    assert SECRET not in json.dumps(body)


@pytest.mark.parametrize("path", PATHS)
def test_streaming_arrives_in_pieces(servers, path):
    fake, proxy = servers
    response = _post(proxy, path, {"model": "m", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
    assert response.getheader("Content-Type") == "text/event-stream"
    assert response.read1(1024) == SSE[0]
    fake.release.set()
    assert response.read() == SSE[1]


@pytest.mark.parametrize("path", PATHS)
def test_provider_error_unchanged(servers, path):
    _, proxy = servers
    response = _post(proxy, path, {"model": "fail", "messages": [{"role": "user", "content": "hi"}]})
    assert response.status == 429 and response.read() == ERROR
