#!/usr/bin/env python3
"""Generate knowledge/vuln_knowledge.json, payload_families.json, rule_library.json and manifest.json.

Content is detection and verification knowledge only, based on public OWASP, CWE and MITRE material.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from ingest.taxonomy import CLASSES  # noqa: E402

VERSION = "1.0.0"
OUT = ROOT / "knowledge"

API_MAP = {
    "api_bola": "API1:2023", "broken_auth": "API2:2023", "mass_assignment": "API3:2023",
    "excessive_data_exposure": "API3:2023", "broken_access_control": "API5:2023", "ssrf": "API7:2023",
    "security_misconfiguration": "API8:2023", "business_logic": "API6:2023", "jwt_flaws": "API2:2023",
    "sensitive_data_exposure": "API3:2023",
}

# class -> dict(title, symptoms, signals, weak, miss, fp, verify, evidence, variants[(slug, context, extra_miss)])
K = {
    "sqli": dict(
        title="SQL injection", severity="critical",
        symptoms=["database error text in the response after a syntax-breaking input", "response content changes when a boolean-equivalent pair of inputs is sent"],
        signals=["database vendor error signature", "consistent difference between true and false condition responses", "reproducible response-length delta"],
        weak=["generic HTTP 500 page", "response size jitter caused by dynamic content"],
        miss=["blind_no_visible_output", "response_not_recognized", "probe_blocked"], fp=["generic_error_page", "weak_signal_trusted"],
        verify="send a matched pair of benign condition probes and compare normalized responses across repeats",
        evidence="two or more repeatable response differences tied to the condition, or a database error signature unique to the probe",
        variants=[("error_query", "query string parameter with verbose database errors", None),
                  ("blind_boolean", "parameter where only response content differs", "blind_no_visible_output"),
                  ("blind_time", "parameter where only response timing differs", "timing_too_short"),
                  ("json_body", "field inside a JSON request body", "wrong_probe"),
                  ("login_form", "credential field of a login form", "state_auth_missing"),
                  ("header_cookie", "value read from a header or cookie", "no_probe_sent"),
                  ("second_order", "stored value used later in another query", "second_order_trigger_missing"),
                  ("orm_raw", "raw fragment passed to an ORM query builder", "response_not_recognized")]),
    "xss_reflected": dict(
        title="Reflected cross-site scripting", severity="medium",
        symptoms=["probe marker returned unescaped in the response body", "marker breaks out of an attribute or script context"],
        signals=["marker reflected with markup characters intact", "marker reflected in an executable HTML context"],
        weak=["marker reflected HTML-encoded", "marker reflected only inside a JSON string with a JSON content type"],
        miss=["probe_blocked", "wrong_probe", "response_not_recognized"], fp=["reflection_mistaken_for_execution", "weak_signal_trusted"],
        verify="send an inert unique marker with markup characters and inspect the reflection context",
        evidence="marker reflected unescaped in an HTML, attribute or script context of a renderable content type",
        variants=[("html_body", "reflection inside HTML text content", None), ("attribute", "reflection inside a quoted attribute", "wrong_probe"),
                  ("script_block", "reflection inside an inline script string", "wrong_probe"), ("url_context", "reflection inside a link target", "response_not_recognized"),
                  ("error_page", "reflection inside an error message page", "response_not_recognized"), ("header_reflect", "header value echoed into the page", "no_probe_sent"),
                  ("filtered", "reflection behind a partial input filter", "probe_blocked"), ("post_form", "reflection after a POST form submission", "state_auth_missing")]),
    "xss_stored": dict(
        title="Stored cross-site scripting", severity="high",
        symptoms=["marker submitted earlier appears unescaped on a later page", "marker visible to other sessions"],
        signals=["marker persisted and rendered unescaped on a retrieval page"],
        weak=["marker stored but encoded on output", "marker only visible in the submitter's own preview"],
        miss=["second_order_trigger_missing", "state_auth_missing", "no_probe_sent"], fp=["reflection_mistaken_for_execution", "weak_signal_trusted"],
        verify="submit a unique inert marker, then crawl retrieval pages and inspect rendering context",
        evidence="marker retrieved on a separate request and rendered unescaped",
        variants=[("comment", "user comment field", "second_order_trigger_missing"), ("profile", "profile attribute shown to other users", "state_auth_missing"),
                  ("review", "product review text", "second_order_trigger_missing"), ("filename", "uploaded file name shown in a list", "no_probe_sent"),
                  ("admin_view", "value rendered only in an administrative view", "state_auth_missing"), ("api_json", "value stored through an API and rendered by a client", "response_not_recognized"),
                  ("delayed", "value rendered after a background job", "timing_too_short"), ("rich_text", "rich text field with partial sanitization", "probe_blocked")]),
    "xss_dom": dict(
        title="DOM-based cross-site scripting", severity="medium",
        symptoms=["client-side script reads a URL source and writes it to a sink", "marker appears in the live DOM but not in the raw response"],
        signals=["marker present in the rendered DOM tree as markup", "known source to sink flow in client code"],
        weak=["source read without a dangerous sink", "sink receives encoded data"],
        miss=["response_not_recognized", "no_probe_sent", "state_auth_missing"], fp=["weak_signal_trusted", "shared_template_noise"],
        verify="load the page in an instrumented renderer with an inert marker in the source and inspect the DOM",
        evidence="marker present as parsed markup in the rendered DOM after client-side processing",
        variants=[("hash_source", "location hash used by a client route", "no_probe_sent"), ("query_source", "query parameter written to the page by script", "response_not_recognized"),
                  ("postmessage", "message event data written to the page", "no_probe_sent"), ("storage_source", "web storage value written to the page", "state_auth_missing"),
                  ("innerhtml", "assignment to an HTML-parsing sink", None), ("document_write", "legacy write sink", None),
                  ("framework_bypass", "framework sanitization bypass helper", "response_not_recognized"), ("spa_route", "single-page application route parameter", "no_probe_sent")]),
    "broken_auth": dict(
        title="Broken authentication", severity="critical",
        symptoms=["session granted without valid credentials", "no throttling on repeated credential attempts"],
        signals=["authenticated response obtained with an invalid secret", "unlimited attempts accepted without lockout or delay"],
        weak=["redirect to login on every path", "different message for unknown user only"],
        miss=["state_auth_missing", "wrong_probe", "no_probe_sent"], fp=["weak_signal_trusted", "confidence_too_high_for_evidence"],
        verify="compare authenticated and unauthenticated responses using only accounts owned by the tester",
        evidence="protected content returned without a valid credential, or measured absence of attempt limits",
        variants=[("default_creds", "documented default account", "no_probe_sent"), ("no_lockout", "login endpoint without attempt limits", "timing_too_short"),
                  ("reset_flow", "password reset question or token flow", "state_auth_missing"), ("token_predictable", "session token with low entropy", "response_not_recognized"),
                  ("session_fixation", "session identifier kept across login", "state_auth_missing"), ("mfa_skip", "second factor step that can be skipped", "state_auth_missing"),
                  ("logout_stale", "session valid after logout", "state_auth_missing"), ("enum_user", "account existence revealed by responses", "response_not_recognized")]),
    "broken_access_control": dict(
        title="Broken access control", severity="high",
        symptoms=["resource of another account returned to a low-privilege session", "privileged function reachable without privilege"],
        signals=["identical protected content returned to two different identities", "privileged action accepted from a low-privilege session"],
        weak=["200 status with an empty body", "public data returned for any identifier"],
        miss=["state_auth_missing", "no_probe_sent", "duplicate_suppression_too_aggressive"], fp=["weak_signal_trusted", "shared_template_noise"],
        verify="replay a request owned by identity A using identity B and compare content",
        evidence="content or action belonging to identity A succeeds for identity B",
        variants=[("idor_numeric", "numeric object identifier in the path", "state_auth_missing"), ("idor_guid", "unguessable identifier leaked elsewhere", "state_auth_missing"),
                  ("function_level", "administrative route without role check", "no_probe_sent"), ("method_swap", "role check applied to one HTTP method only", "no_probe_sent"),
                  ("param_role", "role flag accepted from the client", "wrong_probe"), ("forced_browse", "unlinked privileged page", "no_probe_sent"),
                  ("multi_step", "later workflow step without ownership check", "state_auth_missing"), ("tenant_cross", "cross-tenant identifier", "state_auth_missing")]),
    "ssrf": dict(
        title="Server-side request forgery", severity="high",
        symptoms=["server fetches a client-supplied address", "response differs for reachable versus unreachable internal targets"],
        signals=["inbound request observed at a controlled collaborator", "distinct response behaviour for loopback versus closed ports"],
        weak=["URL echoed in the response without being fetched", "client-side fetch of the supplied address"],
        miss=["blind_no_visible_output", "probe_blocked", "no_probe_sent"], fp=["reflection_mistaken_for_execution", "weak_signal_trusted"],
        verify="supply a controlled collaborator address and observe whether the server contacts it",
        evidence="out-of-band interaction recorded from the server address, or response content derived from a fetched resource",
        variants=[("image_url", "image import by URL", "no_probe_sent"), ("webhook", "webhook target setting", "blind_no_visible_output"),
                  ("pdf_render", "server-side document renderer fetching resources", "blind_no_visible_output"), ("redirect_follow", "fetcher that follows redirects", "probe_blocked"),
                  ("dns_rebinding", "address check done before fetch", "probe_blocked"), ("header_host", "host header used for outbound call", "no_probe_sent"),
                  ("xml_fetch", "XML parser fetching external resources", "blind_no_visible_output"), ("api_proxy", "proxy endpoint taking a URL parameter", "response_not_recognized")]),
    "command_injection": dict(
        title="OS command injection", severity="critical",
        symptoms=["command output marker appears in the response", "response timing depends on an injected condition"],
        signals=["inert canary string produced by the shell appears in output", "stable timing change tied to the condition"],
        weak=["error text mentioning a shell by coincidence", "slow response from load"],
        miss=["blind_no_visible_output", "probe_blocked", "wrong_probe"], fp=["weak_signal_trusted", "generic_error_page"],
        verify="send an inert canary command and look for the canary in the output",
        evidence="canary produced by the interpreter appears in the response, or out-of-band interaction occurs",
        variants=[("ping_form", "network diagnostic form field", None), ("filename_arg", "file name passed to a command line tool", "wrong_probe"),
                  ("blind_oob", "command with no visible output", "blind_no_visible_output"), ("blind_time", "command with timing signal only", "timing_too_short"),
                  ("json_field", "field inside a JSON request", "wrong_probe"), ("header_arg", "header value passed to a script", "no_probe_sent"),
                  ("filtered_chars", "input filter removing separators", "probe_blocked"), ("upload_meta", "metadata processed by an external tool", "no_probe_sent")]),
    "path_traversal": dict(
        title="Path traversal", severity="high",
        symptoms=["file outside the intended directory returned", "error reveals a resolved file system path"],
        signals=["known benign file content returned for a traversal sequence", "path error text for a probe sequence"],
        weak=["same page returned for any value", "error mentioning a path unrelated to the probe"],
        miss=["probe_blocked", "wrong_probe", "response_not_recognized"], fp=["generic_error_page", "shared_template_noise"],
        verify="request a known benign file using traversal sequences and compare content to its known signature",
        evidence="content matching a known file signature outside the intended root",
        variants=[("file_param", "file name query parameter", None), ("path_segment", "traversal through a path segment", "wrong_probe"),
                  ("encoded", "single or double encoded sequences", "probe_blocked"), ("null_byte_ext", "extension check weakness", "probe_blocked"),
                  ("zip_slip", "archive extraction path", "no_probe_sent"), ("include_param", "page include parameter", None),
                  ("download_api", "download endpoint with a name parameter", "response_not_recognized"), ("windows_sep", "alternate separator handling", "wrong_probe")]),
    "xxe": dict(
        title="XML external entity processing", severity="high",
        symptoms=["entity content from a controlled resource resolved in the output", "parser error that names an external resource"],
        signals=["controlled entity value reflected", "parser fetch observed at a collaborator"],
        weak=["generic XML parse error", "entity text echoed without resolution"],
        miss=["blind_no_visible_output", "wrong_probe", "no_probe_sent"], fp=["generic_error_page", "weak_signal_trusted"],
        verify="send a document with an inert internal entity, then a controlled external entity, and compare output",
        evidence="entity resolution visible in output or recorded out-of-band",
        variants=[("xml_body", "XML request body", None), ("soap", "SOAP envelope endpoint", "wrong_probe"), ("svg_upload", "SVG image upload", "no_probe_sent"),
                  ("office_doc", "office document import", "no_probe_sent"), ("blind_oob", "parser with no visible output", "blind_no_visible_output"),
                  ("json_to_xml", "content type switch from JSON to XML", "wrong_probe"), ("rss_import", "feed import", "no_probe_sent"), ("param_entity", "parameter entity handling", "blind_no_visible_output")]),
    "insecure_deserialization": dict(
        title="Insecure deserialization", severity="high",
        symptoms=["serialized object accepted from the client", "deserialization error reveals class names"],
        signals=["error text naming a serialization library for a malformed object", "object field tampering accepted"],
        weak=["opaque base64 value of unknown purpose", "signed value that fails verification"],
        miss=["blind_no_visible_output", "response_not_recognized", "no_probe_sent"], fp=["weak_signal_trusted", "confidence_too_high_for_evidence"],
        verify="send a malformed serialized value and look for library-specific errors; never send gadget chains",
        evidence="library-specific parse error for a controlled malformed value, or accepted tampered state",
        variants=[("java_cookie", "serialized object in a cookie", "response_not_recognized"), ("viewstate", "framework view state", "response_not_recognized"),
                  ("python_pickle", "binary session blob", "response_not_recognized"), ("php_object", "serialized array in a parameter", "response_not_recognized"),
                  ("json_typed", "JSON with type discriminator", "no_probe_sent"), ("yaml_load", "unsafe YAML parsing", "no_probe_sent"),
                  ("message_queue", "message consumed from a queue", "blind_no_visible_output"), ("state_restore", "state restore endpoint", "state_auth_missing")]),
    "csrf": dict(
        title="Cross-site request forgery", severity="medium",
        symptoms=["state-changing request accepted without an anti-forgery token", "cookie sent on cross-site requests"],
        signals=["state change succeeds when token is removed", "cookie lacks SameSite protection on a state-changing endpoint"],
        weak=["token present but unused", "idempotent read request"],
        miss=["state_auth_missing", "wrong_probe", "no_probe_sent"], fp=["weak_signal_trusted", "confidence_too_high_for_evidence"],
        verify="replay a state-changing request without the token and without the origin header and compare effect",
        evidence="state change observed with missing or invalid token and cross-origin headers",
        variants=[("form_post", "HTML form POST", "state_auth_missing"), ("json_api", "JSON endpoint relying on cookies", "wrong_probe"), ("get_state_change", "state change over GET", "no_probe_sent"),
                  ("token_not_bound", "token not bound to the session", "state_auth_missing"), ("samesite_none", "cookie with permissive SameSite", "no_probe_sent"),
                  ("method_override", "method override parameter", "wrong_probe"), ("referer_check_weak", "weak origin check", "wrong_probe"), ("multi_step", "multi-step form with unchecked final step", "state_auth_missing")]),
    "open_redirect": dict(
        title="Open redirect", severity="low",
        symptoms=["redirect target taken from a request parameter", "location header contains attacker-chosen host"],
        signals=["3xx response whose location equals the supplied external host"],
        weak=["redirect to a relative path only", "client-side display of the supplied URL"],
        miss=["wrong_probe", "probe_blocked", "no_probe_sent"], fp=["weak_signal_trusted", "shared_template_noise"],
        verify="supply an external inert host and inspect the location header without following it",
        evidence="location header or meta refresh pointing to the supplied external host",
        variants=[("next_param", "next or return parameter after login", "state_auth_missing"), ("url_param", "generic redirect endpoint", None), ("scheme_relative", "protocol-relative bypass", "probe_blocked"),
                  ("encoded_host", "encoded host bypass", "probe_blocked"), ("js_redirect", "client-side redirect", "response_not_recognized"), ("header_host", "redirect built from host header", "no_probe_sent"),
                  ("allowlist_weak", "substring allowlist check", "wrong_probe"), ("oauth_redirect", "redirect uri handling", "state_auth_missing")]),
    "security_misconfiguration": dict(
        title="Security misconfiguration", severity="medium",
        symptoms=["debug or admin interface reachable", "missing or weak security headers", "default content or verbose errors"],
        signals=["known interface signature at a documented path", "absent protective header on sensitive responses"],
        weak=["header missing on static public assets", "banner without a version"],
        miss=["no_probe_sent", "response_not_recognized", "state_auth_missing"], fp=["weak_signal_trusted", "shared_template_noise"],
        verify="request documented paths and inspect headers using read-only requests",
        evidence="documented interface signature or measured configuration deviation on the response",
        variants=[("debug_page", "debug console enabled", "no_probe_sent"), ("directory_listing", "directory listing enabled", "no_probe_sent"), ("cors_wildcard", "permissive cross-origin policy", "response_not_recognized"),
                  ("missing_headers", "missing security headers", None), ("verbose_errors", "stack traces in errors", "response_not_recognized"), ("default_creds_page", "default admin page", "no_probe_sent"),
                  ("http_methods", "unneeded HTTP methods enabled", "no_probe_sent"), ("cookie_flags", "cookies without protective flags", None)]),
    "sensitive_data_exposure": dict(
        title="Sensitive data exposure", severity="medium",
        symptoms=["secrets, personal data or internal paths present in responses", "sensitive data sent without transport protection"],
        signals=["secret-shaped token or personal data pattern in a response", "cleartext transport for sensitive routes"],
        weak=["random-looking identifier that is public", "sample data in documentation"],
        miss=["response_not_recognized", "no_probe_sent", "state_auth_missing"], fp=["weak_signal_trusted", "shared_template_noise"],
        verify="scan responses with pattern checks and validate matches against format rules only",
        evidence="pattern match validated by format check in a response not intended for the audience",
        variants=[("backup_file", "backup or archive file in web root", "no_probe_sent"), ("api_key_leak", "key in client-side code", "response_not_recognized"), ("pii_response", "personal data in an API response", "state_auth_missing"),
                  ("error_leak", "internals in an error message", "response_not_recognized"), ("source_map", "published source maps", "no_probe_sent"), ("cleartext_http", "sensitive route over cleartext", None),
                  ("log_exposure", "log file reachable", "no_probe_sent"), ("metadata_leak", "document metadata exposure", "response_not_recognized")]),
    "jwt_flaws": dict(
        title="JSON Web Token flaws", severity="high",
        symptoms=["token accepted with a modified or removed signature", "token carries sensitive or role claims without server check"],
        signals=["server accepts a token with the signature algorithm set to none", "tampered claim changes authorization outcome"],
        weak=["token present in a cookie", "long lifetime without other signs"],
        miss=["state_auth_missing", "wrong_probe", "no_probe_sent"], fp=["weak_signal_trusted", "confidence_too_high_for_evidence"],
        verify="submit locally modified copies of a tester-owned token and compare authorization results",
        evidence="modified token accepted with changed privileges",
        variants=[("alg_none", "none algorithm acceptance", "wrong_probe"), ("weak_secret", "guessable signing secret", "wrong_probe"), ("alg_confusion", "algorithm confusion between key types", "wrong_probe"),
                  ("claim_tamper", "role claim trusted from the client", "state_auth_missing"), ("no_expiry", "token without expiry enforcement", "timing_too_short"), ("kid_injection", "key identifier lookup weakness", "wrong_probe"),
                  ("token_in_url", "token placed in the URL", "no_probe_sent"), ("no_revocation", "token valid after logout", "state_auth_missing")]),
    "business_logic": dict(
        title="Business logic and rate-limit flaws", severity="medium",
        symptoms=["workflow step accepted out of order", "limits or prices accepted from the client", "no throttling on costly actions"],
        signals=["repeated action succeeds beyond documented limit", "step reordering accepted"],
        weak=["slow responses under load", "documented generous limits"],
        miss=["state_auth_missing", "timing_too_short", "no_probe_sent"], fp=["weak_signal_trusted", "confidence_too_high_for_evidence"],
        verify="exercise the workflow with tester-owned data and compare outcomes to the documented rules",
        evidence="documented rule violated in an observed response sequence",
        variants=[("rate_limit", "action without rate limit", "timing_too_short"), ("price_tamper", "client-supplied price", "wrong_probe"), ("step_skip", "skipped workflow step", "state_auth_missing"),
                  ("coupon_reuse", "single-use code reused", "state_auth_missing"), ("race_window", "parallel request race", "timing_too_short"), ("negative_qty", "negative quantity accepted", "wrong_probe"),
                  ("otp_brute", "short code without attempt limit", "timing_too_short"), ("account_enum_rate", "enumeration without throttling", "timing_too_short")]),
    "api_bola": dict(
        title="Broken object level authorization", severity="high",
        symptoms=["object identifier from another user accepted by an API", "list and detail endpoints disagree on ownership checks"],
        signals=["object of another identity returned with the caller's token"],
        weak=["public object returned", "empty object returned"],
        miss=["state_auth_missing", "duplicate_suppression_too_aggressive", "no_probe_sent"], fp=["weak_signal_trusted", "shared_template_noise"],
        verify="request an object created by identity A using identity B token",
        evidence="object owned by identity A returned or modified using identity B token",
        variants=[("path_id", "identifier in the path", "state_auth_missing"), ("query_id", "identifier in the query", "state_auth_missing"), ("body_id", "identifier in the body", "wrong_probe"),
                  ("nested_resource", "nested resource under another parent", "state_auth_missing"), ("batch_endpoint", "batch endpoint with identifier list", "no_probe_sent"), ("graphql_node", "graph query by identifier", "wrong_probe"),
                  ("delete_method", "delete without ownership check", "no_probe_sent"), ("export_endpoint", "export of another user's data", "state_auth_missing")]),
    "mass_assignment": dict(
        title="Mass assignment", severity="medium",
        symptoms=["extra properties in a request change protected fields", "response echoes protected properties"],
        signals=["protected property changed after being supplied in a write request"],
        weak=["unknown property ignored silently", "property echoed but not stored"],
        miss=["wrong_probe", "state_auth_missing", "no_probe_sent"], fp=["reflection_mistaken_for_execution", "weak_signal_trusted"],
        verify="add a documented protected property to a write request on a tester-owned object and re-read it",
        evidence="protected property persisted with the supplied value on re-read",
        variants=[("role_field", "role or admin property", "wrong_probe"), ("owner_field", "owner identifier property", "wrong_probe"), ("price_field", "price or balance property", "wrong_probe"),
                  ("status_field", "status property", "wrong_probe"), ("nested_object", "nested object property", "wrong_probe"), ("patch_method", "partial update endpoint", "no_probe_sent"),
                  ("registration", "registration form", "state_auth_missing"), ("bulk_update", "bulk update endpoint", "no_probe_sent")]),
    "excessive_data_exposure": dict(
        title="Excessive data exposure", severity="medium",
        symptoms=["response contains properties the client does not need", "internal fields present in objects"],
        signals=["sensitive property names present in the response schema", "response larger than documented schema"],
        weak=["public property names", "documented optional fields"],
        miss=["response_not_recognized", "state_auth_missing", "no_probe_sent"], fp=["weak_signal_trusted", "shared_template_noise"],
        verify="compare response fields with the documented schema and classify extra fields",
        evidence="undocumented sensitive field present for the calling identity",
        variants=[("user_object", "user object with hash or token fields", "response_not_recognized"), ("list_endpoint", "list returning full objects", "response_not_recognized"), ("debug_fields", "debug properties left in output", "response_not_recognized"),
                  ("graphql_overfetch", "graph query returning extra fields", "no_probe_sent"), ("export_full", "export with internal columns", "state_auth_missing"), ("error_object", "error object with internals", "response_not_recognized"),
                  ("nested_leak", "nested relation leaking fields", "response_not_recognized"), ("pagination_meta", "metadata revealing totals or ids", "response_not_recognized")]),
}

PAYLOADS = {
    "sqli": [("quote_break", ["'", "\""], "database error signature unique to the probe"), ("boolean_pair", ["{v} AND 1=1", "{v} AND 1=2"], "consistent response difference between the pair")],
    "xss_reflected": [("inert_marker", ["raee{n}\"'<b>x"], "marker reflected with markup characters intact")],
    "xss_stored": [("inert_marker_store", ["raee{n}-stored<i>x"], "marker rendered unescaped on a retrieval page")],
    "xss_dom": [("dom_marker", ["#raee{n}<i>x"], "marker present as markup in rendered DOM")],
    "broken_auth": [("empty_secret", [""], "protected content without a valid credential")],
    "broken_access_control": [("identity_swap", ["{id_owned_by_other}"], "other identity's content returned")],
    "ssrf": [("collaborator", ["{collaborator_url}"], "inbound interaction from the server")],
    "command_injection": [("echo_canary", ["; echo raee{n}"], "canary in output")],
    "path_traversal": [("known_file", ["../" * 3 + "{known_file}"], "known file signature in output")],
    "xxe": [("internal_entity", ["<!DOCTYPE a [<!ENTITY e \"raee{n}\">]><a>&e;</a>"], "entity value reflected")],
    "insecure_deserialization": [("malformed_blob", ["{truncated_value}"], "library-specific parse error")],
    "csrf": [("no_token", ["{request_without_token}"], "state change succeeds without token")],
    "open_redirect": [("external_host", ["https://{collaborator_host}/"], "location header equals the supplied host")],
    "security_misconfiguration": [("documented_paths", ["{documented_path}"], "known interface signature")],
    "sensitive_data_exposure": [("pattern_scan", ["{response_body}"], "validated secret or personal data pattern")],
    "jwt_flaws": [("modified_claim", ["{owned_token_with_changed_claim}"], "authorization outcome changes")],
    "business_logic": [("repeat_action", ["{action_repeated_n_times}"], "documented limit exceeded")],
    "api_bola": [("foreign_object", ["{object_id_owned_by_other}"], "object returned with caller token")],
    "mass_assignment": [("extra_property", ["{protected_property}"], "property persisted on re-read")],
    "excessive_data_exposure": [("schema_diff", ["{response_body}"], "undocumented sensitive field present")],
}

RULE_KINDS = [("signature", "response body matches a documented signature for the class"), ("differential", "paired probe responses differ consistently"), ("context", "probe marker appears in an exploitable context")]


def canon(obj) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def h(obj) -> str:
    return hashlib.sha256(canon(obj)).hexdigest()


def build() -> None:
    entries = []
    for cls in sorted(K):
        spec, meta = K[cls], CLASSES[cls]
        for index, (slug, context, extra) in enumerate(spec["variants"], start=1):
            miss = list(spec["miss"])
            if extra and extra not in miss:
                miss.insert(0, extra)
            entry = {
                "id": f"VK-{cls.upper()}-{index:02d}", "class": cls, "variant": slug, "title": f"{spec['title']}: {context}",
                "cwe": meta["cwe"], "owasp_top10": meta["owasp"] if not str(meta["owasp"]).startswith("API") else "A01:2021",
                "owasp_api_top10": API_MAP.get(cls, str(meta["owasp"]) if str(meta["owasp"]).startswith("API") else "none"),
                "severity_guidance": spec["severity"], "context": context,
                "symptoms": spec["symptoms"], "detection_signals": spec["signals"], "weak_signals": spec["weak"],
                "miss_causes": miss, "false_positive_causes": spec["fp"],
                "safe_verification": spec["verify"], "evidence_needed": spec["evidence"], "version": VERSION,
            }
            entry["hash"] = h({k: v for k, v in entry.items() if k != "hash"})
            entries.append(entry)
    kdoc = {"schema_version": "vuln-knowledge-v1", "version": VERSION, "entries": entries}

    families = []
    for cls in sorted(PAYLOADS):
        for slug, probes, evidence in PAYLOADS[cls]:
            families.append({"family_id": f"PF-{cls.upper()}-{slug.upper()}", "class": cls, "name": slug, "probes": probes, "expected_evidence": evidence,
                             "damage": "none", "version": VERSION})
    pdoc = {"schema_version": "payload-families-v1", "version": VERSION, "families": families}

    stage_of = {cls: f"stage_{i + 4:02d}" for i, cls in enumerate(sorted(CLASSES))}
    rules = []
    for cls in sorted(K):
        for n, (kind, text) in enumerate(RULE_KINDS, start=1):
            rules.append({"rule_id": f"RL-{cls.upper()}-{n:02d}", "class": cls, "stage_id": stage_of[cls], "kind": kind, "description": text,
                          "min_confidence": 0.5, "enabled": True, "version": 1,
                          "performance": {"status": "unmeasured", "true_positives": None, "false_positives": None}})
    rdoc = {"schema_version": "rule-library-v1", "version": VERSION, "rules": rules}

    OUT.mkdir(parents=True, exist_ok=True)
    files = {"vuln_knowledge.json": kdoc, "payload_families.json": pdoc, "rule_library.json": rdoc}
    manifest = {"schema_version": "knowledge-manifest-v1", "version": VERSION, "files": {}}
    for name, doc in files.items():
        data = canon(doc)
        (OUT / name).write_bytes(data)
        manifest["files"][name] = hashlib.sha256(data).hexdigest()
    (OUT / "manifest.json").write_bytes(canon(manifest))
    print(f"entries={len(entries)} families={len(families)} rules={len(rules)}")


if __name__ == "__main__":
    build()
