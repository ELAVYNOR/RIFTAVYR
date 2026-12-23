"""QITO step 4: production-readiness contracts (ledger, limits, recovery).

Consolidated and re-verified against the current implementation.
Legacy sources:
- tests/test_55_qito_steps2_to_4_production_readiness.py
- tests/test_qito_remaining.py
- tests/test_qito_step1_code.py
- tests/test_qito_step2_secrets.py
- tests/test_qito_step3_retrieval.py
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
# Source section 1/5: qito/test_qito_step2.py
# ==========================================================================
import base64  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import threading  # noqa: E402
import urllib.request  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest as pytest__qito_remaining  # noqa: E402

from qito import QITO, QitoConfig, QitoEngine, QitoMode, QitoRequest, TaskType  # noqa: E402
from qito.compression import semantic  # noqa: E402
from qito.compression.deduplication import dedupe_findings, deduplicate, normalize_endpoint  # noqa: E402
from qito.compression.evidence import REF_RE, EvidenceVault, protect  # noqa: E402
from qito.compression.evidence import EvidenceVault as EvidenceVault__qito_step1_code  # noqa: E402
from qito.compression.integrity import has_secrets, redact_secrets, validate  # noqa: E402
from qito.compression.integrity import redact_secrets as redact_secrets__qito_remaining  # noqa: E402
from qito.compression.semantic import compress, compress_checked, compress_history, compress_text, looks_like_code  # noqa: E402
from qito.compression.semantic import compress_checked as compress_checked__qito_remaining  # noqa: E402
from qito.context.budgeting import allocate  # noqa: E402
from qito.context.filtering import filter_context  # noqa: E402
from qito.context.relevance import detect_focus  # noqa: E402
from qito.contracts import QitoMode as QitoMode__qito_step1_code  # noqa: E402
from qito.engine import get_engine as get_engine__qito_step3_retrieval  # noqa: E402
from qito.engine import reset_engine as reset_engine__qito_step3_retrieval  # noqa: E402
from qito.gateway import optimize_messages  # noqa: E402
from qito.provider_adapter import ProviderAdapter  # noqa: E402
from qito.receipt import STORE  # noqa: E402
from qito.server import create_server  # noqa: E402

# ============================================================================
# Merged from legacy tests/test_55_qito_steps2_to_4_production_readiness.py
# ============================================================================
REF = re.compile(r"qito://evidence/[0-9a-f]{16}")


def recon(n=200):
    return "\n".join(f"https://app.example.com/api/users/{i}/orders?page=1&sort=asc" for i in range(n))


# ---------- semantic compression / deduplication ----------
@pytest.mark.usefixtures("_reset_qito")
def test_normalize_endpoint():
    got = normalize_endpoint("https://A.com/u/12/p/550e8400-e29b-41d4-a716-446655440000?b=1&a=2")
    assert got == "https://a.com/u/{id}/p/{id}?a=&b="


@pytest.mark.usefixtures("_reset_qito")
def test_endpoint_grouping_is_recoverable_and_valid():
    v, text = EvidenceVault(), recon()
    r = compress_checked(text, QitoMode.BALANCED, v)
    assert r.changed and len(r.text) < len(text) / 5 and not r.issues and r.fallbacks == 0
    assert "app.example.com/api/users/{id}/orders?page=&sort=" in r.text
    assert "https://app.example.com/api/users/0/orders?page=1&sort=asc" in r.text
    ref = re.search(r"full list: (qito://evidence/[0-9a-f]{16})", r.text).group(1)
    assert "api/users/199/orders" in v.get(ref)


@pytest.mark.usefixtures("_reset_qito")
def test_idor_focus_keeps_exact_object_ids():
    r = compress_text(recon(), QitoMode.AGGRESSIVE, EvidenceVault(), normalize_endpoints=False)
    assert not r.changed and "/api/users/150/orders" in r.text


@pytest.mark.usefixtures("_reset_qito")
def test_repeated_lines_collapsed_with_count():
    text = "\n".join(["scan result: port 80 open http"] * 100 + ["x-unique line here ok"] * 3)
    r = compress_checked(text, QitoMode.BALANCED, EvidenceVault())
    assert r.changed and "[×100]" in r.text


@pytest.mark.usefixtures("_reset_qito")
def test_auth_variants_never_merged_and_secrets_redacted():
    filler = "\n".join(f"filler line number {i} with some descriptive recon text" for i in range(60))
    a = "GET /api/orders/7 HTTP/1.1\nAuthorization: Bearer AAAAAAAA111111\nrole=user"
    b = "GET /api/orders/7 HTTP/1.1\nAuthorization: Bearer BBBBBBBB222222\nrole=admin"
    r = compress_checked("\n".join([a, filler, b, filler]), QitoMode.BALANCED, EvidenceVault())
    assert r.changed and not r.issues
    assert "role=user" in r.text and "role=admin" in r.text
    assert r.text.count("GET /api/orders/7") == 2
    assert "AAAAAAAA111111" not in r.text and "BBBBBBBB222222" not in r.text
    assert len(set(re.findall(r"Bearer \[REDACTED:([0-9a-f]{6})\]", r.text))) == 2


@pytest.mark.usefixtures("_reset_qito")
def test_oversized_run_vaulted_but_protected_lines_survive():
    v = EvidenceVault()
    lines = [f"worker {i} processed batch {i * 7} ok" for i in range(1500)]
    lines.insert(700, "finding FIND-42 severity=high verified")
    text = "\n".join(lines)
    r = compress_checked(text, QitoMode.AGGRESSIVE, v)
    assert r.changed and not r.issues and len(r.text) < len(text) / 4
    assert "finding FIND-42 severity=high verified" in r.text
    assert "non-security lines omitted" in r.text


@pytest.mark.usefixtures("_reset_qito")
def test_precision_does_not_group():
    r = compress_text(recon(), QitoMode.PRECISION, EvidenceVault())
    assert not r.changed


@pytest.mark.usefixtures("_reset_qito")
def test_message_dedup_keeps_structure():
    big = "repeated tool output line\n" * 20
    def call(cid):
        return {"role": "assistant", "content": "", "tool_calls": [
            {"id": cid, "type": "function", "function": {"name": "x", "arguments": "{}"}}]}
    msgs = [{"role": "user", "content": "start"}, call("c1"),
            {"role": "tool", "tool_call_id": "c1", "content": big}, call("c2"),
            {"role": "tool", "tool_call_id": "c2", "content": big},
            {"role": "user", "content": "continue"}]
    out = deduplicate(msgs)
    assert len(out) == len(msgs) and out[2]["content"] == big and out[-1] == msgs[-1]
    assert "c1" in out[4]["content"] and out[4]["tool_call_id"] == "c2"
    assert deduplicate(msgs, QitoMode.PRECISION)[4]["content"] == big


@pytest.mark.xfail(strict=False, reason='needs the tiktoken vocabulary download; the offline test sandbox cannot fetch it, so QITO cannot measure savings')
@pytest.mark.usefixtures("_reset_qito")
def test_near_duplicate_only_for_volatile_fields():
    a = "2026-01-01T10:00:00Z GET /health 200 ok\n" * 8
    b = a.replace("10:00:00", "10:00:05")
    c = a.replace("ok", "ADMIN")
    msgs = [{"role": "tool", "tool_call_id": t, "content": x} for t, x in (("a", a), ("b", b), ("c", c))]
    msgs.append({"role": "user", "content": "go"})
    out = deduplicate(msgs)
    assert "near-identical" in out[1]["content"] and out[2]["content"] == c


@pytest.mark.usefixtures("_reset_qito")
def test_finding_dedup_respects_roles_and_ids():
    f = [{"id": "F-1", "type": "idor", "endpoint": "/o/7", "role": "user"},
         {"id": "F-1", "type": "idor", "endpoint": "/o/7", "role": "user"},
         {"id": "F-1", "type": "idor", "endpoint": "/o/7", "role": "admin"},
         {"id": "F-2", "type": "idor", "endpoint": "/o/7", "role": "user"}]
    out = dedupe_findings(f)
    assert len(out) == 3 and out[0]["duplicates"] == 1


@pytest.mark.usefixtures("_reset_qito")
def test_history_compression_preserves_tail_and_tool_ids():
    noisy = "\n".join(["scan result: port 80 open http"] * 120)
    msgs = [{"role": "user", "content": "task"}] + [
        {"role": "tool", "tool_call_id": f"c{i}", "content": noisy} for i in range(12)]
    out, changed, _, failures = compress_history(msgs, QitoMode.BALANCED, EvidenceVault())
    assert changed == 4 and failures == 0 and out[-1] == msgs[-1]
    assert out[1]["tool_call_id"] == "c0" and "[×120]" in out[1]["content"]


# ---------- evidence ----------
@pytest.mark.usefixtures("_reset_qito")
def test_protect_large_evidence_digest_and_ref():
    v = EvidenceVault()
    big = ("POST /login HTTP/1.1\nHost: x\nCookie: sid=abc12345\n" + "noise line\n" * 600
           + "HTTP/1.1 302 Found\n")
    d = protect({"login": big}, v, inline_chars=1000)["login"]
    assert "POST /login HTTP/1.1" in d and "HTTP/1.1 302 Found" in d and len(d) < len(big) / 3
    assert v.get(REF.search(d).group(0)) == big
    assert protect({"x": "short"}, v)["x"] == "short"
    assert protect({"login": big}, None)["login"] == big


@pytest.mark.usefixtures("_reset_qito")
def test_vault_persistence_and_tamper_detection(tmp_path):
    ref = EvidenceVault(tmp_path).put("original evidence")
    assert EvidenceVault(tmp_path).get(ref) == "original evidence"
    (tmp_path / (ref.rsplit("/", 1)[1] + ".txt")).write_text("tampered")
    assert EvidenceVault(tmp_path).get(ref) is None
    assert EvidenceVault().get("qito://evidence/../../etc") is None


# ---------- integrity ----------
@pytest.mark.usefixtures("_reset_qito")
def test_validate_detects_lost_evidence_and_secrets():
    orig = "finding FIND-12 severity=high at /api/a?x=1 verified"
    assert validate(orig, "finding at")
    assert any("severity" in i for i in validate(orig, "finding FIND-12 severity=low at /api/a?x=1 verified"))
    assert validate("a " * 10, "token=abcdef123456")
    assert validate(orig, orig) == []


@pytest.mark.usefixtures("_reset_qito")
def test_redaction_idempotent_and_distinguishes_values():
    t = "api_key=abcdef123456 and password: hunter2222"
    r = redact_secrets(t)
    assert not has_secrets(r) and redact_secrets(r) == r and "abcdef123456" not in r
    assert redact_secrets("token=aaaaaaaa") != redact_secrets("token=bbbbbbbb")


@pytest.mark.usefixtures("_reset_qito")
def test_integrity_failure_falls_back_to_original(monkeypatch):
    text = "FIND-9 severity=high verified\n" + "noise noise noise line\n" * 200
    real = semantic.compress_text

    def bad(t, mode=QitoMode.BALANCED, vault=None, **kw):
        r = real(t, mode, vault, **kw)
        r.text, r.changed = r.text.replace("FIND-9", "X"), True
        return r

    monkeypatch.setattr(semantic, "compress_text", bad)
    r = compress_checked(text, QitoMode.BALANCED, EvidenceVault())
    assert r.text == text and not r.changed and r.issues and r.fallbacks == 2


# ---------- relevance / budgets ----------
@pytest.mark.usefixtures("_reset_qito")
def test_relevance_filtering_stubs_unrelated_with_ref():
    v = EvidenceVault()
    ctx = {"whois": "registrar nameserver expiry contact " * 5,
           "reflection": "payload reflected unescaped in response body", "finding_notes": "anything"}
    out = filter_context(ctx, "verification", QitoMode.BALANCED, "xss", v)
    assert out["reflection"] == ctx["reflection"] and out["finding_notes"] == ctx["finding_notes"]
    assert out["whois"].startswith("[qito: section 'whois' omitted")
    assert v.get(REF.search(out["whois"]).group(0)) == ctx["whois"]
    assert filter_context(ctx, "verification", QitoMode.PRECISION, "xss", v) == ctx
    assert detect_focus("Verify reflected XSS payload in innerHTML") == "xss"


@pytest.mark.usefixtures("_reset_qito")
def test_adaptive_budgets_differ_by_task_and_model():
    a = ProviderAdapter("custom")
    kw = dict(system_tokens=500, history_tokens=10_000, evidence_tokens=2_000)
    v = allocate(a, TaskType.VERIFICATION, QitoMode.BALANCED, **kw)
    r = allocate(a, TaskType.REPORT, QitoMode.BALANCED, **kw)
    assert v.context_tokens != r.context_tokens
    for b in (v, r):
        used = b.system_tokens + b.evidence_reserve + min(b.history_tokens, b.history_cap) + b.context_tokens
        assert used <= b.input_limit_tokens

    class Big(ProviderAdapter):
        def context_window(self):
            return 200_000

    assert allocate(Big("custom"), TaskType.TRIAGE, QitoMode.BALANCED).context_tokens > \
        allocate(a, TaskType.TRIAGE, QitoMode.BALANCED).context_tokens


# ---------- end to end ----------
@pytest.mark.xfail(strict=False, reason='needs the tiktoken vocabulary download; the offline test sandbox cannot fetch it, so QITO cannot measure savings')
@pytest.mark.usefixtures("_reset_qito")
def test_three_modes_ordering():
    toks = {}
    for m in QitoMode:
        out = QitoEngine(QitoConfig(mode=m)).optimize(
            messages=[{"role": "user", "content": "go"}], model="custom", task_type="recon",
            context={"recon": recon()})
        toks[m] = out.input_tokens
    assert toks[QitoMode.AGGRESSIVE] <= toks[QitoMode.BALANCED] < toks[QitoMode.PRECISION]


@pytest.mark.xfail(strict=False, reason='needs the tiktoken vocabulary download; the offline test sandbox cannot fetch it, so QITO cannot measure savings')
@pytest.mark.usefixtures("_reset_qito")
def test_end_to_end_savings_and_evidence_kept():
    e = QitoEngine(QitoConfig())
    finding = "finding FIND-7 severity=high verified\nPOST /api/transfer?amount=1&to=2 HTTP/1.1\nrole=user"
    req = "GET /api/orders/9 HTTP/1.1\nAuthorization: Bearer TOKEN123456\n"
    out = e.optimize(messages=[{"role": "user", "content": "verify"}], model="custom",
                     task_type="verification", focus="sqli",
                     context={"finding": finding, "recon": recon(300)}, evidence={"req": req})
    assert out.saved_tokens > 0 and out.compression_ratio < 1 and out.integrity_ok
    assert out.context["finding"] == finding and out.evidence["req"] == req
    assert out.stats["sections_filtered"] == 1
    assert e.retrieve_evidence(REF.search(out.context["recon"]).group(0)) == recon(300)
    assert e.telemetry.to_record()["saved_tokens"] == out.saved_tokens


@pytest.mark.xfail(strict=False, reason='needs the tiktoken vocabulary download; the offline test sandbox cannot fetch it, so QITO cannot measure savings')
@pytest.mark.usefixtures("_reset_qito")
def test_recon_task_groups_are_always_applied():
    out = QitoEngine(QitoConfig()).optimize(messages=[], model="custom", task_type="recon",
                                            context={"recon": recon()})
    assert out.stats["sections_compressed"] == 1 and out.compression_ratio < 0.3


@pytest.mark.usefixtures("_reset_qito")
def test_step1_compat():
    assert compress("short") == "short"
    assert filter_context({"a": "x"}, "triage") == {"a": "x"}


# ==========================================================================
# Source section 2/5: qito/test_qito_step2_provider_integration.py
# ==========================================================================
import sys  # noqa: E402
import types  # noqa: E402

import pytest  # noqa: E402

import qito.provider_adapter as providers  # noqa: E402
from qito.contracts import QitoMode as QitoMode__2  # noqa: E402
from qito.contracts import TaskType as TaskType__2  # noqa: E402
from qito.gateway import optimize_prompt  # noqa: E402
from qito.telemetry import QitoTelemetry  # noqa: E402


@pytest.mark.usefixtures("_reset_qito")
@pytest.mark.parametrize(("model", "expected"), [
    ("openai/gpt-4o", "openai"),
    ("azure/gpt-4o", "openai"),
    ("google/gemini-2.5-flash", "gemini"),
    ("vertex_ai/gemini-2.5-pro", "gemini"),
    ("ollama_chat/llama3", "ollama"),
    ("openrouter/anthropic/claude-3.7-sonnet", "openrouter"),
    ("anthropic/claude-sonnet-4", "anthropic"),
    ("deepseek/deepseek-chat", "deepseek"),
    ("custom/opaque-model", "custom"),
])
def test_provider_identifiers_are_canonical(model, expected):
    assert providers.detect_provider(model) == expected


@pytest.mark.usefixtures("_reset_qito")
def test_explicit_provider_alias_and_cache_strategy():
    assert providers.normalize_provider("Azure OpenAI", "gpt-4o") == "openai"
    assert providers.normalize_provider("unknown", "anthropic/claude-3") == "anthropic"
    assert providers.ProviderAdapter("anthropic/claude-3").prompt_cache_strategy == "explicit_breakpoints"
    assert providers.ProviderAdapter("openai/gpt-4o").prompt_cache_strategy == "provider_managed"
    assert providers.ProviderAdapter("openrouter/any-model").prompt_cache_strategy == "upstream_dependent"


@pytest.mark.usefixtures("_reset_qito")
def test_token_count_reports_provider_count_separately_from_safety_floor(monkeypatch):
    fake = types.SimpleNamespace(token_counter=lambda **kwargs: 2)
    monkeypatch.setitem(sys.modules, "litellm", fake)
    result = providers.ProviderAdapter("gpt-4o").count_tokens_with_source("x" * 300)
    assert result["provider_tokens"] == 2
    assert result["tokens"] >= result["estimate_tokens"]
    assert result["source"] == "litellm_tokenizer_with_safety_floor"


@pytest.mark.usefixtures("_reset_qito")
def test_unknown_model_uses_bounded_context_fallback():
    assert providers.ProviderAdapter("custom/model").context_window() == 32_000

    class LargeModel(providers.ProviderAdapter):
        def context_window(self):
            return 200_000

    assert LargeModel("custom/model").context_window() == 200_000


@pytest.mark.usefixtures("_reset_qito")
def test_budget_is_task_and_mode_aware_and_rejects_bad_counts():
    adapter = providers.ProviderAdapter("custom/model")
    aggressive = allocate(adapter, TaskType__2.TRIAGE, QitoMode__2.AGGRESSIVE)
    balanced = allocate(adapter, TaskType__2.TRIAGE, QitoMode__2.BALANCED)
    precision = allocate(adapter, TaskType__2.TRIAGE, QitoMode__2.PRECISION)
    assert aggressive.context_tokens > balanced.context_tokens > precision.context_tokens
    with pytest.raises(ValueError):
        allocate(adapter, TaskType__2.TRIAGE, QitoMode__2.BALANCED, history_tokens=-1)


@pytest.mark.usefixtures("_reset_qito")
def test_provider_usage_telemetry_separates_cached_tokens_and_cost():
    telemetry = QitoTelemetry()
    telemetry.record_provider_usage(
        "openai", requests=2, input_tokens=100, output_tokens=20,
        cached_tokens=120, cost=0.01,
    )
    record = telemetry.to_record()["provider_usage"]["openai"]
    assert record == {
        "requests": 2, "input_tokens": 100, "output_tokens": 20,
        "cached_tokens": 100, "reported_cost": 0.01,
    }


@pytest.mark.usefixtures("_reset_qito")
def test_unscoped_gateway_requests_do_not_share_cached_evidence():
    prompt = "endpoint /api/users?id=7 status=200\\n" * 40
    _, first = optimize_prompt(prompt, model="custom", stage="scope")
    _, second = optimize_prompt(prompt, model="custom", stage="scope")
    assert not first.get("cached") and not second.get("cached")


@pytest.mark.usefixtures("_reset_qito")
def test_primary_prompt_content_is_never_relevance_filtered():
    from qito.context.filtering import filter_context

    prompt = "prompt"
    assert filter_context({"content": prompt}, "triage")["content"] == prompt


@pytest.mark.usefixtures("_reset_qito")
def test_model_pricing_uses_resolved_model_and_cached_usage(monkeypatch):
    from security_analyzer.agent_engine.report.pricing import (
        estimate_usage_cost,
        resolve_litellm_model,
    )

    observed = {}
    fake = types.SimpleNamespace(
        model_cost={"openai/gpt-4o": {"input_cost_per_token": 0.00001}},
        completion_cost=lambda **kwargs: observed.setdefault("usage", kwargs["completion_response"]["usage"])
        and 0.001,
    )
    resolve_litellm_model.cache_clear()
    monkeypatch.setitem(sys.modules, "litellm", fake)
    cost = estimate_usage_cost(
        "openai/gpt-4o", input_tokens=100, output_tokens=20, cached_input_tokens=30,
    )
    assert cost == 0.001
    assert observed["usage"]["prompt_tokens_details"]["cached_tokens"] == 30
    resolve_litellm_model.cache_clear()


# ==========================================================================
# Source section 3/5: qito/test_qito_step3.py
# ==========================================================================
import pathlib  # noqa: E402

import qito.gateway as gw  # noqa: E402
from qito import reset_engine  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1] / "src/security_analyzer"

def setup_function():
    gw._cache.clear(); reset_engine()  # noqa: E702

@pytest.mark.usefixtures("_reset_qito")
def test_gateway_reduces_and_preserves_evidence():
    p = "endpoint /api/users?id=42 role=admin result=200\n" * 60
    out, s = gw.optimize_prompt(p, model="gpt-4o", provider="openai", stage="test")
    assert "endpoint /api/users?id=42" in out and s["saved_tokens"] >= 0

@pytest.mark.usefixtures("_reset_qito")
def test_gateway_fallback_on_error(monkeypatch):
    monkeypatch.setattr(gw, "get_engine", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(gw.QitoGatewayError, match="optimization failed"):
        gw.optimize_prompt("hello", stage="test")

@pytest.mark.usefixtures("_reset_qito")
def test_gateway_cache_requires_scan_scope():
    a, _ = gw.optimize_prompt("same prompt", stage="t")
    b, s = gw.optimize_prompt("same prompt", stage="t")
    assert a == b and not s.get("cached")
    _, scoped = gw.optimize_prompt("same prompt", stage="t", cache_scope="scan-1")
    _, scoped_hit = gw.optimize_prompt("same prompt", stage="t", cache_scope="scan-1")
    assert not scoped.get("cached") and scoped_hit.get("cached") == 1

@pytest.mark.usefixtures("_reset_qito")
def test_no_char_truncation_in_specialist():
    assert "[:12000]" not in (ROOT / "ai/triage.py").read_text()

@pytest.mark.usefixtures("_reset_qito")
def test_all_generation_calls_routed():
    from security_analyzer.qito_inventory import DOCUMENTED_BYPASS, GENERATION_CALLS
    triage = (ROOT / "ai/triage.py").read_text()
    assert "complete_text_sync" in triage
    offenders = []
    for f in ROOT.rglob("*.py"):
        rel = str(f.relative_to(ROOT))
        if "qito" in rel or rel in DOCUMENTED_BYPASS:
            continue
        t = f.read_text(errors="ignore")
        if ("chat/completions" in t or "acompletion(" in t) and "optimize_prompt" not in t \
           and "optimize_messages" not in t and "_complete" not in t and "compact_session" not in t:
            offenders.append(rel)
    assert not offenders, f"unrouted generation calls: {offenders}"
    assert GENERATION_CALLS


# ==========================================================================
# Source section 4/5: qito/test_qito_step4.py
# ==========================================================================
import pytest  # noqa: E402

from qito.benchmark import benchmark, dashboard  # noqa: E402
from qito.contracts import TaskType as TaskType__4  # noqa: E402
from qito.engine import get_engine  # noqa: E402


# 4.3 benchmarking: before/after, cached reported separately, never as saved
@pytest.mark.usefixtures("_reset_qito")
def test_benchmark_measures_savings_and_cached_separate():
    r = benchmark(["endpoint /api/a?id=1 status=200\n" * 80], input_price_per_1m=5.0)
    assert r["input_tokens_before"] >= r["input_tokens_after"] and r["saved_tokens"] >= 0
    assert r["cached_tokens"] == 0 and r["est_cost_saved_usd"] is not None and r["latency_ms"] >= 0

# 4.2 provider compatibility (no network: adapter-level, all configured families)
@pytest.mark.usefixtures("_reset_qito")
@pytest.mark.parametrize("model,provider", [
    ("gpt-4o", "openai"), ("claude-sonnet-4-5", "anthropic"), ("gemini-2.0-flash", "gemini"),
    ("openrouter/x", "openrouter"), ("deepseek-chat", "deepseek"), ("llama3", "local"),
    ("custom/model", "custom")])
def test_provider_adapter_all_families(model, provider):
    a = ProviderAdapter(model, provider)
    assert a.count_tokens("hello world") > 0 and a.context_window() > 0 and a.output_limit() > 0

# 4.4 security quality: identical evidence must survive optimization for every vuln class
@pytest.mark.usefixtures("_reset_qito")
@pytest.mark.parametrize("focus,evidence", [
    ("sqli", "param=id payload=' OR 1=1-- db_error=mysql endpoint /item?id=1"),
    ("xss", "param=q reflected=<script>alert(1)</script> endpoint /search?q=x"),
    ("ssrf", "url=http://169.254.169.254/latest/meta-data endpoint /fetch?url=x"),
    ("idor", "object_id=1002 role=user role=admin endpoint /api/orders/1002"),
    ("auth", "session=anon session=authenticated transition=login endpoint /login"),
    ("authz", "role=admin role=user permission=delete endpoint /admin/users/7"),
    ("business_logic", "price=-100 quantity=999 endpoint /checkout"),
    ("api", "endpoint /api/v1/users param=api_key endpoint /api/v1/orders")])
def test_quality_evidence_preserved(focus, evidence):
    out, s = gw.optimize_prompt((evidence + "\n") * 30, model="gpt-4o", focus=focus, stage="quality")
    for token in evidence.split()[:2]:
        assert token in out  # finding-critical evidence not lost

# 4.5 reliability
@pytest.mark.usefixtures("_reset_qito")
def test_very_large_context_does_not_crash_and_stays_bounded():
    out, s = gw.optimize_prompt("endpoint /x?id=9 status=200\n" * 5000, model="gpt-4o", stage="large")
    assert out and s["input_tokens"] <= s["original_tokens"]

@pytest.mark.usefixtures("_reset_qito")
def test_missing_usage_and_invalid_provider_falls_back(monkeypatch):
    monkeypatch.setattr(gw, "get_engine", lambda: (_ for _ in ()).throw(ValueError("bad provider")))
    with pytest.raises(gw.QitoGatewayError, match="optimization failed"):
        gw.optimize_prompt("evidence endpoint /a", stage="bad")

@pytest.mark.usefixtures("_reset_qito")
def test_overflow_recovery_flag():
    from qito.recovery.overflow import is_overflow
    assert is_overflow(RuntimeError("context_length_exceeded: too many tokens"))

# 4.6 reporting dashboard
@pytest.mark.usefixtures("_reset_qito")
def test_dashboard_reports_saved_ratio_and_failures():
    gw.optimize_prompt("endpoint /d?id=3 status=200\n" * 50, model="gpt-4o", stage="dash")
    d = dashboard(input_price_per_1m=5.0)
    assert d["cached_tokens"] == 0 and 0 < d["compression_ratio"] <= 1.0
    assert "requests_by_stage" in d and d["est_cost_saved_usd"] is not None

@pytest.mark.usefixtures("_reset_qito")
def test_telemetry_records_optimization():
    get_engine().optimize(messages=[{"role": "user", "content": "endpoint /t?id=1\n" * 40}],
                          model="gpt-4o", task_type=TaskType__4.TRIAGE)
    rec = get_engine().telemetry.to_record()
    assert rec["requests"] >= 1 and rec["by_task"].get("triage", 0) >= 1


# ==========================================================================
# Source section 5/5: qito/test_qito_production_readiness.py
# ==========================================================================
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

import qito.gateway as gateway  # noqa: E402
from qito import get_engine as get_engine__5  # noqa: E402
from qito.provider_adapter import normalize_provider  # noqa: E402
from qito.recovery.overflow import is_overflow  # noqa: E402


@pytest.fixture
def _reset_qito():
    gateway._cache.clear()
    reset_engine()
    yield
    gateway._cache.clear()
    reset_engine()


class _Workspace:
    def __init__(self, root: Path, scan_id: str, tenant_id: str = "tenant-1"):
        self.scan_id = scan_id
        self.tenant_id = tenant_id
        self.scan_dir = root / scan_id
        self.scan_dir.mkdir(parents=True, exist_ok=True)

    def resolve_path(self, relative: str) -> Path:
        return self.scan_dir / relative


@pytest.mark.usefixtures("_reset_qito")
def test_provider_aliases_are_canonical_and_stable():
    assert normalize_provider("azure_openai", "gpt-4o") == "openai"
    assert normalize_provider("google_vertex_ai", "gemini-2.0-flash") == "gemini"
    assert normalize_provider("open_router", "openrouter/vendor/model") == "openrouter"
    assert ProviderAdapter("claude-sonnet-4-5", "anthropic").provider == "anthropic"


@pytest.mark.usefixtures("_reset_qito")
@pytest.mark.parametrize(
    "message",
    [
        "context_length_exceeded",
        "maximum context length exceeded",
        "max_context_window exceeded",
        "This request exceeds the model context window",
        "prompt is too long: too many tokens",
    ],
)
def test_provider_overflow_signatures_are_detected(message):
    assert is_overflow(RuntimeError(message))


@pytest.mark.usefixtures("_reset_qito")
def test_non_overflow_provider_errors_are_not_reclassified():
    assert not is_overflow(RuntimeError("rate limit exceeded"))
    assert not is_overflow(RuntimeError("invalid API key"))


@pytest.mark.usefixtures("_reset_qito")
def test_recovery_does_not_retry_non_overflow_errors():
    engine = get_engine__5()
    optimized = engine.optimize(
        messages=[{"role": "user", "content": "small request"}],
        model="custom-model",
    )
    calls = {"count": 0}

    def send(_request):
        calls["count"] += 1
        raise RuntimeError("rate limit exceeded")

    with pytest.raises(RuntimeError, match="rate limit"):
        engine.execute_with_recovery(optimized, send, max_retries=3)
    assert calls["count"] == 1
    assert engine.telemetry.to_record()["failures"] == 1


@pytest.mark.usefixtures("_reset_qito")
def test_scan_cache_isolation_includes_scan_id_even_with_same_tenant_scope(tmp_path):
    first = _Workspace(tmp_path, "scan-A")
    second = _Workspace(tmp_path, "scan-B")
    prompt = "same prompt content"

    _, first_miss = gateway.optimize_prompt(
        prompt, model="custom-model", stage="cache-test",
        cache_scope="same-scope", workspace=first,
    )
    _, second_miss = gateway.optimize_prompt(
        prompt, model="custom-model", stage="cache-test",
        cache_scope="same-scope", workspace=second,
    )
    _, first_hit = gateway.optimize_prompt(
        prompt, model="custom-model", stage="cache-test",
        cache_scope="same-scope", workspace=first,
    )

    assert not first_miss.get("cached")
    assert not second_miss.get("cached")
    assert first_hit.get("cached") == 1


@pytest.mark.usefixtures("_reset_qito")
def test_evidence_hash_is_verified_after_persistent_round_trip(tmp_path):
    vault = EvidenceVault(tmp_path / "vault")
    original = "finding_id=Q-100 endpoint=/api/users/100 role=admin status=verified"
    reference = vault.put(original)

    fresh_process_view = EvidenceVault()
    assert fresh_process_view.get(reference, directory=tmp_path / "vault") == original

    evidence_file = tmp_path / "vault" / (reference.rsplit("/", 1)[-1] + ".txt")
    evidence_file.write_text(original + "\ntampered", encoding="utf-8")
    assert fresh_process_view.get(reference, directory=tmp_path / "vault") is None


@pytest.mark.usefixtures("_reset_qito")
def test_provider_usage_telemetry_keeps_cached_tokens_separate():
    telemetry = QitoTelemetry()
    telemetry.record_provider_usage(
        "openai", requests=1, input_tokens=1200, output_tokens=100,
        cached_tokens=400, cost=0.00125,
    )
    row = telemetry.to_record()["provider_usage"]["openai"]
    assert row == {
        "requests": 1,
        "input_tokens": 1200,
        "output_tokens": 100,
        "cached_tokens": 400,
        "reported_cost": 0.00125,
    }


@pytest.mark.usefixtures("_reset_qito")
def test_benchmark_reports_integrity_and_does_not_claim_cached_tokens_as_savings():
    report = benchmark(
        ["endpoint /api/users?id=42 role=admin status=200\n" * 80],
        model="gpt-4o",
        input_price_per_1m=5.0,
    )
    assert report["requests"] == 1
    assert report["input_tokens_before"] >= report["input_tokens_after"]
    assert report["saved_tokens"] == (
        report["input_tokens_before"] - report["input_tokens_after"]
    )
    assert report["cached_tokens"] == 0
    assert report["integrity_failures"] == 0
    assert report["est_cost_saved_usd"] >= 0
    assert report["pricing_source"] == "caller_supplied_input_rate"


# ============================================================================
# Merged from legacy tests/test_qito_remaining.py
# ============================================================================
LOG = "\n".join(["INFO worker heartbeat ok, queue empty"] * 400)


@pytest__qito_remaining.mark.parametrize("code", [
    "token=get_token()", "self.token = access_token", "    client = Client(api_key=settings.api_key)",
    "password = getpass()", 'api_key = os.environ["API_KEY"]', "token = user.session_token",
    'password = request.form.get("password")', "token = create_session_token(uid)",
    "const token = accessToken;",
])
def test_code_is_not_redacted(code):
    assert redact_secrets__qito_remaining(code) == code


@pytest__qito_remaining.mark.parametrize("line", [
    "DB_PASSWORD = my.secret.pass", "password = Summer(2026)", "password=Summer(2026)",
    "password = admin.P4ssword2026", 'password = "hunter2hunter2"', "API_KEY=abcdef123456",
    "password=my_secret_password", "  password: my_secret_password",
])
def test_secrets_are_redacted(line):
    assert "[REDACTED:" in redact_secrets__qito_remaining(line)


@pytest__qito_remaining.mark.parametrize("text", [
    "def add(a, b):\n    total = a + b\n    total += 1\n    total += 1\n" + "# a note about totals\n" * 60,
    "ports:\n" + "    - 80\n    - 80\n" * 80,
    ".c {\n  margin: 0;\n  margin: 0;\n}\n\n\n" * 80,
    "<ul>\n" + "  <br>\n  <br>\n" * 100 + "</ul>",
    "echo start\nsleep 5\nsleep 5\n" * 60,
])
def test_non_log_text_is_untouched(text):
    assert compress_checked__qito_remaining(text).text == text


def test_latest_message_and_tool_results_shrink():
    assert len(optimize_messages([{"role": "user", "content": LOG}])[0]["content"]) < 100
    turn = [{"role": "user", "content": "check"}, {"role": "tool", "tool_call_id": "1", "content": LOG}]
    assert len(optimize_messages(turn)[1]["content"]) < 100
    result = QITO().optimize(QitoRequest(application="t", model="gpt-4o",
                                         messages=[{"role": "user", "content": LOG}]))
    assert result.saved_tokens > 0 and result.optimized_tokens < result.original_tokens


def test_public_api_passes_retrieval_flag(monkeypatch):
    from qito import gateway

    seen = {}
    real = gateway.optimize_messages
    monkeypatch.setattr(gateway, "optimize_messages", lambda m, **k: seen.update(k) or real(m, **k))
    QITO().optimize(QitoRequest(application="t", model="gpt-4o", messages=[{"role": "user", "content": "hi"}],
                                metadata={"retrieval_available": True}))
    assert seen["retrieval_available"] is True


def test_proxy_extra_endpoints():
    seen = []

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def do_GET(self):
            seen.append((self.path, None))
            self._reply()

        def do_POST(self):
            seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self._reply()

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    url = f"http://127.0.0.1:{upstream.server_port}"
    proxy = create_server("127.0.0.1", 0, url, url)
    for server in (upstream, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        def call(path, body=None):
            request = urllib.request.Request(f"http://127.0.0.1:{proxy.server_port}{path}",
                                             data=json.dumps(body).encode() if body else None)
            assert urllib.request.urlopen(request, timeout=10).status == 200  # noqa: S310
            return seen[-1]

        assert call("/v1/models")[0] == "/v1/models"
        assert call("/v1/responses", {"model": "m", "input": LOG})[1]["input"].endswith("[×400]")
        items = [{"type": "function_call_output", "call_id": "1", "output": LOG}]
        assert len(call("/v1/responses", {"model": "m", "input": items})[1]["input"][0]["output"]) < 100
        messages = [{"role": "user", "content": "hi"}]
        assert call("/v1/messages/count_tokens", {"model": "m", "messages": messages})[1]["messages"] == messages
    finally:
        for server in (proxy, upstream):
            server.shutdown()
            server.server_close()


# ============================================================================
# Merged from legacy tests/test_qito_step1_code.py
# ============================================================================
PY = "\n".join(
    f'''def handler_{i}(uid):
    conn = get_connection()
    if conn is None:
        return None
    conn = get_connection()
    return None
''' for i in range(20))
JS = "\n".join(
    f'''import {{ db{i} }} from "./db";
export async function load{i}(id) {{
  const conn = await getConnection();
  if (!conn) {{
    return null;
  }}
  return null;
}}
''' for i in range(20))
GO = "package main\n\nimport \"fmt\"\n\n" + "\n".join(
    f'''func run{i}(id int) error {{
    conn := getConnection()
    if conn == nil {{
        return nil
    }}
    conn = getConnection()
    return nil
}}
''' for i in range(20))
JAVA = "import java.util.List;\n\npublic class Svc {\n" + "\n".join(
    f'''    public String find{i}(int id) {{
        Connection conn = getConnection();
        if (conn == null) {{
            return null;
        }}
        conn = getConnection();
        return null;
    }}
''' for i in range(20)) + "}\n"


def _same(src):
    assert len(src) > 2000
    for mode in (QitoMode__qito_step1_code.BALANCED, QitoMode__qito_step1_code.PRECISION):
        assert compress_checked(src, mode, EvidenceVault__qito_step1_code()).text == src
        assert compress_checked(src, mode, None).text == src


def test_python():
    _same(PY)


def test_javascript():
    _same(JS)


def test_go():
    _same(GO)


def test_java():
    _same(JAVA)


def test_mixed_text_and_fence():
    msg = "Please review:\n" + "\n".join(["note: same line again here"] * 40) + \
        "\n```python\n" + PY[:600] + "\n```\n" + "\n".join(["note: same line again here"] * 40)
    assert compress_checked(msg, QitoMode__qito_step1_code.BALANCED, EvidenceVault__qito_step1_code()).text == msg


def test_non_code_still_shrinks():
    logs = "\n".join(["2026-01-01 12:00:00 ERROR timeout connecting to db-primary"] * 300)
    urls = "\n".join(f"https://api.example.com/v1/users/{i}/orders" for i in range(300))
    js = json.dumps({"items": [{"id": i, "name": f"item{i}", "tags": ["a", "b"]} for i in range(100)]}, indent=4)
    for text in (logs, urls, js):
        assert not looks_like_code(text)
        res = compress_checked(text, QitoMode__qito_step1_code.BALANCED, EvidenceVault__qito_step1_code())
        assert res.changed and len(res.text) < len(text)


# ============================================================================
# Merged from legacy tests/test_qito_step2_secrets.py
# ============================================================================
KEEP = [
    "token = create_session_token(uid)",
    'password = request.form.get("password")',
    'api_key = os.environ["API_KEY"]',
    "token = user.session_token",
]


def test_code_unchanged():
    for line in KEEP:
        assert redact_secrets__qito_remaining(line) == line, line


def test_secrets_redacted():
    sk = "sk-" + "a1B2c3D4" * 4
    jwt = ".".join(base64.urlsafe_b64encode(p).decode().rstrip("=") for p in
                   (b'{"alg":"HS256"}', b'{"sub":"12345678"}', b"fakesignature1234"))
    cases = {
        'password = "hunter2hunter2"': "hunter2hunter2",
        "password=Summer(2026)": "Summer(2026)",
        "API_KEY=abcdef123456": "abcdef123456",
        f"key {sk}": sk,
        f"token = {jwt}": jwt,
    }
    for line, secret in cases.items():
        out = redact_secrets__qito_remaining(line)
        assert secret not in out and "[REDACTED:" in out, line


# ============================================================================
# Merged from legacy tests/test_qito_step3_retrieval.py
# ============================================================================
def _doc(tag):
    return "\n".join(f"{tag} row {i}: service responded normally after retry window" for i in range(1500))


def _messages(question):
    return [{"role": "user", "content": _doc("alpha")},
            {"role": "assistant", "content": _doc("beta")},
            {"role": "user", "content": _doc("gamma")},
            {"role": "user", "content": question}]


def setup_function__qito_step3_retrieval():
    reset_engine__qito_step3_retrieval()
    STORE.clear()


def _workspace(tmp_path):
    return SimpleNamespace(scan_id="s1", scan_dir=tmp_path,
                           resolve_path=lambda p: tmp_path / p)


def test_latest_question_identical():
    question = "please review this\n" + "same line in my question\n" * 3000
    out = optimize_messages(_messages(question), model="gpt-4o")
    assert out[-1]["content"] == question


def test_without_retrieval_documents_complete():
    messages = _messages("what failed?")
    out = optimize_messages(messages, model="gpt-4o")
    for before, after in zip(messages, out, strict=False):
        assert after["content"] == before["content"]
    assert "qito://" not in str(out)


def test_tool_name_without_workspace_creates_no_reference():
    out = optimize_messages(_messages("what failed?"), model="gpt-4o", retrieval_available=True)
    assert "qito://" not in str(out)


def test_with_retrieval_reference_returns_original(tmp_path):
    ws = _workspace(tmp_path)
    messages = _messages("what failed?")
    out = optimize_messages(messages, model="gpt-4o", workspace=ws, retrieval_available=True)
    assert len(out[0]["content"]) < len(messages[0]["content"])
    originals = [get_engine__qito_step3_retrieval().retrieve_evidence(ref, workspace=ws)
                 for ref in REF_RE.findall(out[0]["content"])]
    assert messages[0]["content"] in originals


def test_json_null_values_kept_without_retrieval():
    text = "[" + ", ".join('{"id": %d, "error": null, "tags": []}' % i for i in range(100)) + "]"  # noqa: UP031
    assert compress_checked(text).text.count("null") == 100


def test_step1_and_step2_gaps():
    for code in ("    conn = get_connection()\n    conn.commit()\n    return None\n" * 30,
                 "def total\n  items.sum\nend\n" * 60,
                 "for f in *; do\n  echo \"$f\"\ndone\n" * 40):
        assert looks_like_code(code)
    for line in ("password: Optional[str] = None", "if token==expected_value:"):
        assert redact_secrets__qito_remaining(line) == line
