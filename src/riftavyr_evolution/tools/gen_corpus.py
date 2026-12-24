#!/usr/bin/env python3
"""Deterministically generate the Step 1 benchmark corpus, manifest and thresholds.

IMPORTANT: these are template fixtures modeled on documented vulnerable apps. The
'recorded_scan_result' of each case is produced by a seeded baseline simulator, NOT
by the real analyzer. Replace the recorded results with real recordings later using
the same scan-result-v1 format. Every case is marked is_real_recording=false.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from ingest.taxonomy import CLASSES, CRITICAL_CLASSES  # noqa: E402

SEED = 1337
CORPUS_DIR = ROOT / "benchmarks" / "corpus"
MANIFEST_PATH = ROOT / "benchmarks" / "manifests" / "real-v1.json"
THRESHOLDS_PATH = ROOT / "benchmarks" / "manifests" / "thresholds-v2.json"

# class: (app, endpoints, params, evidence, severity, aliases, p_detect, p_trap_fp)
SPECS = {
    "sqli": ("juice-shop", ["GET /rest/products/search", "POST /rest/user/login", "GET /api/Products/{n}"], ["q", "email", "id"],
             "database error text appeared in the response after a syntax-breaking probe", "critical",
             ["sqli", "SQL Injection", "sql_injection"], 0.80, 0.15),
    "xss_reflected": ("dvwa", ["GET /vulnerabilities/xss_r/", "GET /search", "GET /rest/products/search"], ["name", "q", "query"],
                      "probe marker was reflected unescaped inside an HTML context", "medium",
                      ["xss", "Reflected XSS", "reflected_xss"], 0.75, 0.25),
    "xss_stored": ("dvwa", ["POST /vulnerabilities/xss_s/", "POST /api/Feedbacks", "POST /rest/products/{n}/reviews"], ["mtxMessage", "comment", "message"],
                   "probe marker was returned unescaped on a later page load", "high",
                   ["stored_xss", "Stored XSS", "persistent_xss"], 0.50, 0.15),
    "xss_dom": ("juice-shop", ["GET /#/search", "GET /#/track-result", "GET /#/welcome"], ["q", "id", "banner"],
                "client-side sink received the probe marker from a URL source", "medium",
                ["dom_xss", "DOM XSS", "dom_based_xss"], 0.35, 0.20),
    "broken_auth": ("webgoat", ["POST /login", "POST /rest/user/reset-password", "POST /api/auth/token"], ["password", "answer", "token"],
                    "authentication succeeded without valid credentials", "critical",
                    ["broken_authentication", "Authentication Bypass", "auth_bypass"], 0.45, 0.12),
    "broken_access_control": ("juice-shop", ["GET /rest/basket/{n}", "GET /api/Users/{n}", "PUT /api/Addresss/{n}"], ["id", "userid", "bid"],
                              "resource of another user was returned with a low-privilege session", "high",
                              ["idor", "IDOR", "broken_access_control"], 0.40, 0.18),
    "ssrf": ("webgoat", ["POST /profile/image/url", "GET /fetch", "POST /api/webhook"], ["imageUrl", "url", "callback"],
             "server issued an outbound request to a controlled collaborator host", "high",
             ["server_side_request_forgery", "SSRF", "ssrf"], 0.50, 0.10),
    "command_injection": ("dvwa", ["POST /vulnerabilities/exec/", "GET /ping", "POST /api/diagnostics"], ["ip", "host", "target"],
                          "command output marker appeared in the response", "critical",
                          ["os_command_injection", "Command Injection", "cmd_injection"], 0.70, 0.10),
    "path_traversal": ("juice-shop", ["GET /ftp/{n}", "GET /vulnerabilities/fi/", "GET /download"], ["file", "page", "path"],
                       "contents of a file outside the intended directory were returned", "high",
                       ["directory_traversal", "Path Traversal", "lfi"], 0.70, 0.12),
    "xxe": ("webgoat", ["POST /xxe/simple", "POST /file-upload", "POST /api/import"], ["xml", "body", "document"],
            "external entity content was resolved and reflected", "high",
            ["xml_external_entity", "XXE", "xxe"], 0.55, 0.10),
    "insecure_deserialization": ("webgoat", ["POST /InsecureDeserialization/task", "POST /api/session/restore", "POST /rest/state"], ["token", "state", "payload"],
                                 "unsafe object deserialization caused observable behaviour change", "critical",
                                 ["deserialization", "Insecure Deserialization", "unsafe_deserialization"], 0.30, 0.08),
    "csrf": ("dvwa", ["POST /vulnerabilities/csrf/", "POST /rest/user/change-password", "POST /api/Users/{n}/email"], ["password_new", "new", "email"],
             "state-changing request accepted without an anti-CSRF token", "medium",
             ["cross_site_request_forgery", "CSRF", "csrf"], 0.50, 0.25),
    "open_redirect": ("juice-shop", ["GET /redirect", "GET /login", "GET /logout"], ["to", "next", "return"],
                      "response redirected to an attacker-controlled external host", "low",
                      ["unvalidated_redirect", "Open Redirect", "open_redirect"], 0.65, 0.20),
    "security_misconfiguration": ("juice-shop", ["GET /metrics", "GET /ftp/", "GET /api-docs"], ["", "", ""],
                                  "debug or administrative endpoint exposed without protection", "medium",
                                  ["misconfiguration", "Security Misconfiguration", "security_misconfig"], 0.85, 0.20),
    "sensitive_data_exposure": ("crapi", ["GET /identity/api/v2/user/dashboard", "GET /community/api/v2/community/posts", "GET /workshop/api/shop/orders/{n}"], ["", "id", "id"],
                                "response contained fields that should not be public", "medium",
                                ["information_disclosure", "Sensitive Data Exposure", "data_exposure"], 0.60, 0.20),
    "jwt_flaws": ("crapi", ["POST /identity/api/auth/login", "GET /identity/api/v2/user/dashboard", "POST /workshop/api/shop/apply_coupon"], ["token", "authorization", "jwt"],
                  "token accepted despite weak or missing signature verification", "high",
                  ["jwt", "JWT Weakness", "jwt_flaws"], 0.40, 0.10),
    "business_logic": ("crapi", ["POST /workshop/api/shop/orders", "POST /workshop/api/shop/apply_coupon", "POST /identity/api/auth/forgot-password"], ["quantity", "coupon_code", "email"],
                       "workflow rule was bypassed and the server accepted the invalid state", "medium",
                       ["logic_flaw", "Business Logic Flaw", "business_logic"], 0.15, 0.10),
    "api_bola": ("crapi", ["GET /community/api/v2/community/posts/{n}", "GET /workshop/api/mechanic/mechanic_report", "GET /identity/api/v2/vehicle/{n}/location"], ["post_id", "report_id", "vehicleId"],
                 "object belonging to another user was readable by id substitution", "high",
                 ["bola", "BOLA", "broken_object_level_authorization"], 0.35, 0.15),
    "mass_assignment": ("crapi", ["POST /workshop/api/shop/orders", "PUT /identity/api/v2/user/profile", "POST /identity/api/auth/signup"], ["status", "role", "credit"],
                        "server accepted and applied a protected property supplied by the client", "high",
                        ["mass_assignment", "Mass Assignment", "auto_binding"], 0.30, 0.12),
    "excessive_data_exposure": ("crapi", ["GET /community/api/v2/community/posts/recent", "GET /identity/api/v2/user/dashboard", "GET /workshop/api/mechanic/"], ["", "", ""],
                                "response carried more fields than the client needs, including private ones", "medium",
                                ["api_excessive_data_exposure", "Excessive Data Exposure", "excessive_data_exposure"], 0.45, 0.20),
}

assert set(SPECS) == set(CLASSES), "SPECS must cover exactly the canonical classes"

CATEGORY_PLAN = [("positive", "pos", 7), ("edge", "edg", 3), ("negative", "neg", 3), ("malformed", "mal", 1), ("false_positive_trap", "trp", 4)]
HOLDOUT = {("positive", 6), ("positive", 7), ("edge", 3), ("negative", 3), ("false_positive_trap", 4)}
EDGE_PARAMS = ["header.x-forwarded-host", "json.profile.name", "cookie.session"]
STAGE_OF = {cls: f"stage_{index + 4:02d}" for index, cls in enumerate(sorted(CLASSES))}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def endpoint_for(template: str, n: int) -> str:
    return template.replace("{n}", str(100 + n))


def build_case(cls: str, category: str, short: str, idx: int) -> dict:
    app, endpoints, params, evidence, severity, aliases, p_detect, p_trap = SPECS[cls]
    meta = CLASSES[cls]
    case_id = f"{cls}-{short}-{idx:02d}".replace("_", "-")
    rng = random.Random(f"{SEED}:{case_id}")
    stage = STAGE_OF[cls]
    k = (idx - 1) % 3
    primary = endpoint_for(endpoints[k], idx)
    sibling = endpoint_for(endpoints[(k + 1) % 3], idx)
    param = params[k]
    split = "holdout" if (category, idx) in HOLDOUT else "train"
    target = f"{case_id}-target"

    entries, traps, clean = [], [], []
    if category in ("positive", "edge"):
        if category == "edge":
            param = EDGE_PARAMS[(idx - 1) % 3]
        entries.append({
            "entry_id": f"{case_id}-e1", "vuln_class": cls, "cwe": meta["cwe"], "severity": severity,
            "location": {"endpoint": primary, "parameter": param}, "must_find": True,
            "expected_stage": stage, "proof": evidence,
        })
        if category == "positive" and idx % 2 == 0:
            traps.append({
                "trap_id": f"{case_id}-t1", "vuln_class": cls, "location": {"endpoint": sibling, "parameter": params[(k + 1) % 3]},
                "expected_stage": stage, "reason": "sibling endpoint validates and encodes input correctly",
            })
    elif category == "negative":
        clean.append({"check_id": f"{case_id}-c1", "vuln_class": cls, "endpoint": primary, "expected_stage": stage})
    elif category == "false_positive_trap":
        traps.append({
            "trap_id": f"{case_id}-t1", "vuln_class": cls, "location": {"endpoint": primary, "parameter": param},
            "expected_stage": stage, "reason": "looks vulnerable but input is validated, encoded or ignored",
        })

    ground_truth = {
        "schema_version": "ground-truth-v1", "target_id": target,
        "entries": entries, "traps": traps, "clean_locations": clean,
    }

    stage_status = "ok"
    if category == "malformed":
        stage_status = "error"
    elif rng.random() < 0.05:
        stage_status = "timeout"
    stage_record = {"stage_id": stage, "status": stage_status, "duration_ms": round(rng.uniform(200, 4000), 1)}
    if stage_status == "error":
        stage_record["error"] = "input rejected: response body could not be parsed"
    stages = [
        {"stage_id": "stage_01", "status": "ok", "duration_ms": round(rng.uniform(50, 300), 1)},
        {"stage_id": "stage_02", "status": "ok", "duration_ms": round(rng.uniform(50, 300), 1)},
        stage_record,
    ]

    findings = []

    def make_finding(suffix: str, loc_endpoint: str, loc_param: str, conf_low: float, conf_high: float) -> dict:
        location = {"endpoint": loc_endpoint + (rng.choice(["", "?probe=1"]))}
        if loc_param:
            location["parameter"] = loc_param
        return {
            "finding_id": f"{case_id}-f{suffix}", "vuln_class": rng.choice(aliases), "cwe": meta["cwe"],
            "owasp": meta["owasp"], "severity": severity, "confidence": round(rng.uniform(conf_low, conf_high), 3),
            "location": location, "evidence": evidence, "stage_id": stage,
            "duration_ms": round(rng.uniform(80, 900), 1),
        }

    if stage_status == "ok":
        if category in ("positive", "edge"):
            p = p_detect * (0.5 if category == "edge" else 1.0)
            if rng.random() < p:
                findings.append(make_finding("1", primary, param, 0.55, 0.97))
                if rng.random() < 0.10:
                    dup = make_finding("2", primary, param, 0.30, 0.54)
                    findings.append(dup)
            if traps and rng.random() < p_trap:
                findings.append(make_finding("3", sibling, params[(k + 1) % 3], 0.50, 0.90))
        elif category == "false_positive_trap" and rng.random() < p_trap:
            findings.append(make_finding("1", primary, param, 0.50, 0.90))
        elif category == "negative" and rng.random() < 0.06:
            findings.append(make_finding("1", primary, "", 0.40, 0.80))

    scan = {
        "schema_version": "scan-result-v1", "run_id": f"{case_id}-run", "timestamp": "2026-12-11T00:00:00Z",
        "target_id": target, "analyzer_version": "baseline-simulator-v1", "stages": stages, "findings": findings,
    }
    return {
        "case_id": case_id, "vuln_class": cls, "category": category, "split": split,
        "provenance": {"basis": "template_fixture", "modeled_on": app, "recorded_by": "baseline-simulator-v1", "is_real_recording": False},
        "ground_truth": ground_truth, "recorded_scan_result": scan,
    }


def main() -> int:
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    manifest_cases = []
    for cls in sorted(CLASSES):
        (CORPUS_DIR / cls).mkdir(parents=True, exist_ok=True)
        for category, short, count in CATEGORY_PLAN:
            for idx in range(1, count + 1):
                case = build_case(cls, category, short, idx)
                data = dump(case)
                rel = f"{cls}/{case['case_id']}.json"
                (CORPUS_DIR / rel).write_bytes(data)
                manifest_cases.append({
                    "case_id": case["case_id"], "path": rel, "split": case["split"], "category": category,
                    "vuln_class": cls, "sha256": sha256_bytes(data),
                })
    manifest_cases.sort(key=lambda c: c["case_id"])
    manifest = {
        "benchmark_id": "r-aee-real-v1", "version": "1.0.0", "seed": SEED, "cases": manifest_cases,
        "cases_hash": sha256_bytes(dump(manifest_cases)),
    }
    MANIFEST_PATH.write_bytes(dump(manifest))
    thresholds = {
        "thresholds_version": "2.0.0",
        "critical_classes": CRITICAL_CLASSES,
        "minimum_cases": 300,
        "minimum_classes": 15,
        "minimum_holdout_fraction": 0.25,
        "minimum_holdout_cases_per_class": 4,
        "min_samples_for_metric": 3,
        "wilson_z": 1.96,
        "minimum_precision": 0.90,
        "maximum_false_positive_rate": 0.05,
        "required_recall_improvement_ratio": 0.25,
        "critical_recall_regression_tolerance": 0.0,
    }
    THRESHOLDS_PATH.write_bytes(dump(thresholds))
    print(f"generated {len(manifest_cases)} cases across {len(CLASSES)} classes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
