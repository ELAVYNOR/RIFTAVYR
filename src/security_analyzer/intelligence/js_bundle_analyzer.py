from __future__ import annotations

import hashlib
import re
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import requests

from security_analyzer.core.exceptions import ScopeViolationError
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.intelligence.js_route_regex import extract_routes
from security_analyzer.intelligence.openapi_analyzer import is_oversize_error
from security_analyzer.utils.http_client import ScopedHttpClient

SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)
SOURCE_MAP_RE = re.compile(r"""(?://[#@]|/\*[#@])\s*sourceMappingURL=([^\s*]+)""")
SERVICE_WORKER_REGISTER_RE = re.compile(
    r"""(?:navigator\s*\.\s*serviceWorker\s*\.\s*register|serviceWorker\s*\.\s*register)\s*\(\s*(?:new\s+URL\s*\(\s*)?['"]([^'"]+)['"]""",
    re.IGNORECASE,
)

API_PATH_RE = re.compile(
    r"""["'`]((?:https?://[a-zA-Z0-9.-]+(?::\d+)?)?/(?:api|v[1-9]|graphql|auth|oauth|users|account|orders|payments|admin)(?=[/?#"'`])[a-zA-Z0-9_./{}?=&%,:-]*)["'`]"""
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("stripe_live_secret", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("jwt_literal", re.compile(r"\beyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
SENSITIVE_QUERY_RE = re.compile(
    r"(?i)(token|secret|password|passwd|api[-_]?key|auth|jwt|session|cookie|code|"
    r"email|mail|phone|mobile|address|postal|zip|dob|birth|user[-_]?id|account[-_]?id)"
)
_EMAIL_VALUE_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_VALUE_RE = re.compile(r"^\+?[0-9][0-9\-\s().]{6,}[0-9]$")
_JWT_VALUE_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")


def _redact_url(url: str) -> str:
    parsed = urlsplit(url)
    query = [
        (
            key,
            "[REDACTED]"
            if (
                SENSITIVE_QUERY_RE.search(key)
                or _EMAIL_VALUE_RE.fullmatch(value)
                or _PHONE_VALUE_RE.fullmatch(value)
                or _JWT_VALUE_RE.fullmatch(value)
            )
            else value,
        )
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
    ]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))


class JsBundleAnalyzer:
    """Inspects in-scope JavaScript bundles for hidden API routes, exposed source maps, and hardcoded secrets."""

    def __init__(
        self,
        client: ScopedHttpClient,
        *,
        stage_id: str = "api_js_intelligence",
        check_dns: bool = True,
        on_outcome: Callable[[dict[str, Any]], None] | None = None,
        completed_outcomes: dict[tuple[str, str], dict[str, Any]] | None = None,
    ) -> None:
        self.client = client
        self.check_dns = check_dns
        self.budget_exhausted = False
        self.oversize_skipped = 0
        self.target_outcomes: list[dict[str, Any]] = []
        self.duplicate_aliases_skipped: list[dict[str, str]] = []
        self._scope_cache: dict[str, bool] = {}
        self.stage_id = stage_id
        self.on_outcome = on_outcome
        self.completed_outcomes = dict(completed_outcomes or {})

    @staticmethod
    def _has_unresolved_template(url: str) -> bool:
        path = urlsplit(url).path
        return "{" in path or "}" in path

    def _allowed(self, url: str) -> bool:
        if self._has_unresolved_template(url):
            return False
        cached = self._scope_cache.get(url)
        if cached is not None:
            return cached
        try:
            ok = self.client.scope_engine.evaluate_url(url, check_dns=self.check_dns).allowed
        except (TypeError, ValueError):
            ok = False
        self._scope_cache[url] = ok
        return ok

    def _record_outcome(
        self,
        url: str,
        *,
        status: str,
        attempted: bool,
        reason: str = "",
        http_status: int | None = None,
        task_type: str = "javascript_bundle",
        **details: Any,
    ) -> None:
        item: dict[str, Any] = {
            "url": _redact_url(url),
            "status": status,
            "attempted": attempted,
            "task_type": task_type,
        }
        if reason:
            item["reason"] = reason[:240]
        if http_status is not None:
            item["http_status"] = int(http_status)
        item.update(details)
        self.target_outcomes.append(item)
        if self.on_outcome is not None:
            self.on_outcome(item)

    @staticmethod
    def _duplicate_path_alias(url: str, known_urls: set[str]) -> str | None:
        """Find a duplicated adjacent path segment only when its canonical URL is known."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return None
        segments = parts.path.split("/")
        for index in range(1, len(segments) - 1):
            if segments[index] and segments[index] == segments[index + 1]:
                candidate_segments = segments[:index] + segments[index + 1:]
                candidate_path = "/".join(candidate_segments)
                candidate = parts._replace(path=candidate_path).geturl()
                if candidate in known_urls:
                    return candidate
        return None

    def discover_bundle_urls(self, html_page_urls: list[str], known_urls: list[str]) -> list[str]:
        bundles: list[str] = []
        seen: set[str] = set()
        known_url_set = set(known_urls)
        skipped_aliases: set[str] = set()
        recorded_exclusions: set[str] = set()

        def add_bundle(candidate: str) -> None:
            # Relative script src values resolved against an /assets/ page can
            # produce /assets/assets/<file>.js. Normalize that join artifact.
            original_candidate = candidate
            try:
                parts = urlsplit(candidate)
            except ValueError:
                return
            path_segments = parts.path.split("/")
            normalized_segments: list[str] = []
            for segment in path_segments:
                if segment == "assets" and normalized_segments and normalized_segments[-1] == "assets":
                    continue
                normalized_segments.append(segment)
            normalized_path = "/".join(normalized_segments)
            if normalized_path != parts.path:
                candidate = parts._replace(path=normalized_path).geturl()
                if original_candidate not in skipped_aliases:
                    skipped_aliases.add(original_candidate)
                    self.duplicate_aliases_skipped.append({
                        "url": _redact_url(original_candidate),
                        "canonical_url": _redact_url(candidate),
                        "reason": "duplicate assets path segment normalized before fetch",
                    })

            alias_of = self._duplicate_path_alias(candidate, known_url_set)
            if alias_of:
                if original_candidate not in skipped_aliases:
                    skipped_aliases.add(original_candidate)
                    self.duplicate_aliases_skipped.append({
                        "url": _redact_url(original_candidate),
                        "canonical_url": _redact_url(alias_of),
                        "reason": "duplicate adjacent path segment; canonical URL is independently present in inventory",
                    })
                return
            path_lower = urlsplit(candidate).path.lower()
            if not path_lower.endswith((".js", ".mjs")):
                return
            if self._has_unresolved_template(candidate):
                if candidate not in recorded_exclusions:
                    recorded_exclusions.add(candidate)
                    self._record_outcome(
                        candidate, status="skipped_invalid_template", attempted=False,
                        task_type="javascript_bundle",
                        reason="JavaScript bundle URL contains an unresolved path template",
                    )
                return
            if not self._allowed(candidate):
                if candidate not in recorded_exclusions:
                    recorded_exclusions.add(candidate)
                    self._record_outcome(
                        candidate, status="skipped_out_of_scope", attempted=False,
                        task_type="javascript_bundle",
                        reason="JavaScript bundle URL failed the active scope check",
                    )
                return
            if candidate not in seen:
                seen.add(candidate)
                bundles.append(candidate)

        for u in known_urls:
            add_bundle(u)

        for page_index, page_url in enumerate(html_page_urls):
            previous_html = self.completed_outcomes.get(("javascript_html_page", page_url))
            recovered_bundle_urls = previous_html.get("outcome", {}).get("discovered_bundle_urls", []) if previous_html else []
            if (previous_html and previous_html.get("state") in {"completed", "excluded"}
                    and isinstance(recovered_bundle_urls, list)
                    and not any("[REDACTED]" in str(url) for url in recovered_bundle_urls)):
                for recovered_url in recovered_bundle_urls:
                    if isinstance(recovered_url, str):
                        add_bundle(recovered_url)
                continue
            if self._has_unresolved_template(page_url):
                self._record_outcome(
                    page_url, status="skipped_invalid_template", attempted=False,
                    task_type="javascript_html_page",
                    reason="HTML page URL contains an unresolved path template",
                )
                continue
            if not self._allowed(page_url):
                self._record_outcome(
                    page_url, status="skipped_out_of_scope", attempted=False,
                    task_type="javascript_html_page",
                    reason="HTML page failed the active scope check",
                )
                continue
            try:
                resp = self.client.get(page_url, stage_id=self.stage_id)
            except ResourceLimitExceeded as exc:
                if is_oversize_error(exc):
                    self.oversize_skipped += 1
                    self._record_outcome(
                        page_url, status="oversize_response", attempted=True,
                        task_type="javascript_html_page",
                        reason=str(exc),
                    )
                    continue
                self.budget_exhausted = True
                self._record_outcome(
                    page_url, status="not_fetched_resource_budget", attempted=False,
                    task_type="javascript_html_page",
                    reason=str(exc),
                )
                for pending_url in html_page_urls[page_index + 1:]:
                    self._record_outcome(
                        pending_url, status="not_attempted_resource_budget",
                        task_type="javascript_html_page",
                        attempted=False, reason="Resource budget exhausted before HTML page fetch",
                    )
                break
            except PermissionError:
                self._record_outcome(
                    page_url, status="blocked_by_request_policy", attempted=False,
                    task_type="javascript_html_page",
                    reason="HTTP request policy rejected HTML page fetch",
                )
                continue
            except ScopeViolationError as exc:
                self._record_outcome(
                    page_url, status="blocked_by_scope", attempted=False,
                    task_type="javascript_html_page",
                    reason=str(exc),
                )
                continue
            except requests.RequestException as exc:
                self._record_outcome(
                    page_url, status="request_failed", attempted=True,
                    task_type="javascript_html_page",
                    reason=f"{type(exc).__name__}: {exc}",
                )
                continue
            if resp.status_code != 200 or "html" not in resp.headers.get("Content-Type", "").lower():
                self._record_outcome(
                    page_url,
                    status="not_html" if resp.status_code == 200 else "http_error",
                    attempted=True,
                    http_status=resp.status_code,
                    task_type="javascript_html_page",
                )
                continue
            script_matches = SCRIPT_SRC_RE.findall(resp.text)
            discovered_bundle_urls = []
            for match in script_matches:
                resolved = urljoin(page_url, match.strip()).split("#", 1)[0]
                if resolved not in discovered_bundle_urls:
                    discovered_bundle_urls.append(resolved)
                add_bundle(resolved)
            self._record_outcome(
                page_url, status="html_analyzed", attempted=True,
                http_status=resp.status_code, script_references=len(script_matches),
                discovered_bundle_urls=discovered_bundle_urls,
                task_type="javascript_html_page",
            )

        return bundles

    def analyze_bundles(
        self,
        bundle_urls: list[str],
    ) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
        bundle_records: list[dict[str, Any]] = []
        extracted_endpoints: list[str] = []
        seen_endpoints: set[str] = set()
        findings: list[dict[str, Any]] = []
        seen_service_workers: set[str] = set()

        selected_urls = bundle_urls

        def record_target(
            url: str,
            *,
            status: str,
            attempted: bool,
            reason: str = "",
            http_status: int | None = None,
            **details: Any,
        ) -> None:
            self._record_outcome(
                url, status=status, attempted=attempted,
                reason=reason, http_status=http_status, **details,
            )

        for target_index, js_url in enumerate(selected_urls):
            previous_bundle = self.completed_outcomes.get(("javascript_bundle", js_url))
            previous_outcome = previous_bundle.get("outcome", {}) if previous_bundle else {}
            if (previous_bundle and previous_bundle.get("state") == "completed"
                    and isinstance(previous_outcome.get("bundle_record"), dict)):
                bundle_records.append(previous_outcome["bundle_record"])
                extracted_endpoints.extend(
                    route for route in previous_outcome.get("extracted_routes", [])
                    if isinstance(route, str) and route not in seen_endpoints
                )
                seen_endpoints.update(previous_outcome.get("extracted_routes", []))
                findings.extend(
                    row for row in previous_outcome.get("findings", []) if isinstance(row, dict)
                )
                continue
            if self.budget_exhausted:
                for pending_url in selected_urls[target_index:]:
                    record_target(
                        pending_url, status="not_attempted_resource_budget",
                        attempted=False, reason="Resource budget exhausted before bundle fetch",
                    )
                break
            if self._has_unresolved_template(js_url):
                record_target(
                    js_url, status="skipped_invalid_template", attempted=False,
                    reason="URL contains an unresolved path template",
                )
                continue

            if not self._allowed(js_url):
                record_target(
                    js_url, status="skipped_out_of_scope", attempted=False,
                    reason="URL failed the active scope check",
                )
                continue


            try:
                resp = self.client.get(
                    js_url,
                    stage_id=self.stage_id,
                    allow_readonly_script_asset=True,
                )
            except PermissionError as exc:
                record_target(
                    js_url, status="blocked_by_request_policy", attempted=False,
                    reason=str(exc),
                )
                continue
            except ResourceLimitExceeded as exc:
                if is_oversize_error(exc):
                    self.oversize_skipped += 1
                    record_target(
                        js_url, status="oversize_response", attempted=True,
                        reason=str(exc),
                    )
                    continue

                self.budget_exhausted = True
                record_target(
                    js_url, status="not_fetched_resource_budget",
                    attempted=False, reason=str(exc),
                )
                for pending_url in selected_urls[target_index + 1:]:
                    record_target(
                        pending_url, status="not_attempted_resource_budget",
                        attempted=False, reason="Resource budget exhausted before bundle fetch",
                    )
                break

            except ScopeViolationError as exc:
                record_target(
                    js_url, status="blocked_by_scope", attempted=False,
                    reason=str(exc),
                )
                continue
            except requests.RequestException as exc:
                record_target(
                    js_url, status="request_failed", attempted=True,
                    reason=f"{type(exc).__name__}: {exc}",
                )
                continue

            if resp.status_code != 200:
                record_target(
                    js_url, status="http_error", attempted=True,
                    reason=f"JavaScript bundle returned HTTP {resp.status_code}",
                    http_status=resp.status_code,
                )
                continue

            bundle_findings_start = len(findings)
            raw_bytes = resp.content or b""
            code = raw_bytes.decode("utf-8", errors="replace")
            bundle_sha256 = hashlib.sha256(raw_bytes).hexdigest()

            origin = f"{urlsplit(js_url).scheme}://{urlsplit(js_url).netloc}"
            local_routes: list[str] = []
            for rel_or_abs in API_PATH_RE.findall(code):
                candidate = rel_or_abs if rel_or_abs.startswith(("http://", "https://")) else urljoin(origin, rel_or_abs)
                if not self._allowed(candidate):
                    continue
                if candidate not in local_routes:
                    local_routes.append(candidate)
                if candidate not in seen_endpoints:
                    seen_endpoints.add(candidate)
                    extracted_endpoints.append(candidate)
            for route in extract_routes(code):
                candidate = route if route.startswith(("http://", "https://")) else urljoin(origin, route)
                if not self._allowed(candidate):
                    continue
                if candidate not in local_routes:
                    local_routes.append(candidate)
                if candidate not in seen_endpoints:
                    seen_endpoints.add(candidate)
                    extracted_endpoints.append(candidate)

            # Service workers stay blocked in Playwright because they can intercept
            # requests outside page.route(). Analyze registration intent and worker
            # scripts through the same scope-aware HTTP client instead.
            service_worker_records: list[dict[str, Any]] = []
            registrations = SERVICE_WORKER_REGISTER_RE.findall(code)
            for worker_index, registration in enumerate(registrations):
                worker_url = urljoin(js_url, registration.strip())
                if worker_url in seen_service_workers:
                    continue
                seen_service_workers.add(worker_url)
                if not self._allowed(worker_url):
                    service_worker_records.append({
                        "script_url": _redact_url(worker_url),
                        "status": "blocked_by_scope",
                        "sha256": "", "size_bytes": 0, "extracted_routes": [],
                    })
                    self._record_outcome(
                        worker_url, status="blocked_by_scope", attempted=False,
                        task_type="service_worker",
                        reason="Service worker script failed the active scope check",
                    )
                    continue
                worker_record: dict[str, Any] = {
                    "script_url": _redact_url(worker_url),
                    "status": "not_fetched",
                    "sha256": "",
                    "size_bytes": 0,
                    "extracted_routes": [],
                }
                try:
                    worker_resp = self.client.get(
                        worker_url,
                        stage_id=self.stage_id,
                        allow_readonly_script_asset=True,
                    )
                    worker_bytes = worker_resp.content or b""
                    if worker_resp.status_code != 200:
                        worker_record["status"] = f"http_{worker_resp.status_code}"
                    else:
                        worker_code = worker_bytes.decode("utf-8", errors="replace")
                        worker_record.update({
                            "status": "analyzed",
                            "sha256": hashlib.sha256(worker_bytes).hexdigest(),
                            "size_bytes": len(worker_bytes),
                        })
                        worker_routes: list[str] = []
                        worker_parts = urlsplit(worker_url)
                        worker_origin = f"{worker_parts.scheme}://{worker_parts.netloc}"
                        for route_match in API_PATH_RE.findall(worker_code):
                            candidate = route_match if route_match.startswith(("http://", "https://")) else urljoin(worker_origin, route_match)
                            if self._allowed(candidate) and candidate not in worker_routes:
                                worker_routes.append(candidate)
                                if candidate not in seen_endpoints:
                                    seen_endpoints.add(candidate)
                                    extracted_endpoints.append(candidate)
                        for route_match in extract_routes(worker_code):
                            candidate = route_match if route_match.startswith(("http://", "https://")) else urljoin(worker_origin, route_match)
                            if self._allowed(candidate) and candidate not in worker_routes:
                                worker_routes.append(candidate)
                                if candidate not in seen_endpoints:
                                    seen_endpoints.add(candidate)
                                    extracted_endpoints.append(candidate)
                        worker_record["extracted_routes"] = [_redact_url(item) for item in worker_routes]
                        for candidate in worker_routes:
                            if candidate not in local_routes:
                                local_routes.append(candidate)
                except PermissionError as exc:
                    worker_record["status"] = "blocked_by_request_policy"
                    worker_record["reason"] = str(exc)[:240]
                except ResourceLimitExceeded as exc:
                    if is_oversize_error(exc):
                        self.oversize_skipped += 1
                        worker_record["status"] = "oversize_skipped"
                    else:
                        worker_record["status"] = "resource_budget"
                        self.budget_exhausted = True
                except (ScopeViolationError, requests.RequestException):
                    worker_record["status"] = "request_failed"
                service_worker_records.append(worker_record)
                worker_status = str(worker_record.get("status") or "unknown")
                outcome_status = (
                    "analyzed" if worker_status == "analyzed"
                    else "not_found" if worker_status == "http_404"
                    else "oversize_response" if worker_status == "oversize_skipped"
                    else "pending_resume" if worker_status == "resource_budget"
                    else "blocked_by_request_policy" if worker_status == "blocked_by_request_policy"
                    else "request_failed" if worker_status == "request_failed"
                    else "http_error"
                )
                self._record_outcome(
                    worker_url, status=outcome_status,
                    attempted=worker_status not in {"blocked_by_request_policy"},
                    reason=str(worker_record.get("reason") or ""),
                    task_type="service_worker",
                )
                if worker_status == "resource_budget":
                    for pending_registration in registrations[worker_index + 1:]:
                        pending_worker_url = urljoin(js_url, pending_registration.strip())
                        self._record_outcome(
                            pending_worker_url, status="pending_resume", attempted=False,
                            task_type="service_worker",
                            reason="Resource budget exhausted before service worker fetch",
                        )
                    break

            # Redacted secret indicators (never store raw secret values in output artifacts)
            secret_matches: list[dict[str, Any]] = []
            for label, pattern in SECRET_PATTERNS:
                hits = pattern.findall(code)
                if hits:
                    secret_matches.append(
                        {
                            "indicator_type": label,
                            "match_count": len(hits),
                            "redacted_preview": "[REDACTED]",
                        }
                    )
                    findings.append(
                        {
                            "category": "hardcoded_secret_in_js",
                            "severity": "INFO",
                            "url": _redact_url(js_url),
                            "title": f"Unverified secret-like pattern ({label}) in JavaScript bundle",
                            "details": f"Matched {len(hits)} occurrence(s) of {label}; value redacted. Validity and impact not established.",
                        }
                    )

            # Fetch and inspect the actual source map. A successful HEAD/GET alone
            # is not a vulnerability: embedded source content is the meaningful exposure.
            source_map_url = ""
            map_match = SOURCE_MAP_RE.search(code)
            if map_match:
                map_ref = map_match.group(1).strip().strip("\\\"'`")
                if not map_ref.startswith("data:"):
                    source_map_url = urljoin(js_url, map_ref)
            if not source_map_url:
                js_parts = urlsplit(js_url)
                source_map_url = urlunsplit((
                    js_parts.scheme, js_parts.netloc, js_parts.path + ".map", "", ""
                ))

            source_map_exposed = False
            source_map_content_exposed = False
            source_map_metadata: dict[str, Any] = {}
            try:
                if not self._allowed(source_map_url):
                    raise ScopeViolationError("Out-of-scope source map")
                map_resp = self.client.get(source_map_url, stage_id=self.stage_id)
                map_bytes = map_resp.content or b""
                if (
                    map_resp.status_code == 200
                    and (
                        "json" in map_resp.headers.get("Content-Type", "").lower()
                        or map_bytes.lstrip().startswith(b"{")
                    )
                ):
                    import json
                    parsed_map = json.loads(map_bytes.decode("utf-8", errors="replace"))
                    if isinstance(parsed_map, dict) and isinstance(parsed_map.get("sources"), list):
                        source_map_exposed = True
                        sources = [
                            str(item)
                            for item in parsed_map["sources"]
                            if isinstance(item, str)
                        ]
                        embedded = parsed_map.get("sourcesContent")
                        embedded_count = (
                            sum(1 for item in embedded if isinstance(item, str) and item)
                            if isinstance(embedded, list)
                            else 0
                        )
                        source_map_content_exposed = embedded_count > 0
                        source_map_metadata = {
                            "sources_count": len(parsed_map["sources"]),
                            "embedded_sources_count": embedded_count,
                            "sources_preview": [item.rsplit("/", 1)[-1] for item in sources[:20]],
                            "source_root_present": bool(parsed_map.get("sourceRoot")),
                        }
                        if source_map_content_exposed:
                            findings.append({
                                "category": "source_map_source_content_exposed",
                                "severity": "LOW",
                                "url": _redact_url(source_map_url),
                                "title": "JavaScript source map contains embedded source code",
                                "details": (
                                    f"The source map embeds source content for {embedded_count} source file(s). "
                                    "No source contents are copied into the finding; review the files for "
                                    "sensitive implementation details or secrets."
                                ),
                            })
                else:
                    map_status = "not_found" if map_resp.status_code == 404 else (
                        "unsupported_content" if map_resp.status_code == 200 else "http_error"
                    )
                    self._record_outcome(
                        source_map_url, status=map_status, attempted=True,
                        http_status=map_resp.status_code,
                        task_type="source_map",
                    )
            except PermissionError as exc:
                source_map_exposed = False
                source_map_content_exposed = False
                source_map_metadata = {
                    "status": "blocked_by_request_policy",
                    "reason": str(exc)[:240],
                }
                self._record_outcome(
                    source_map_url, status="blocked_by_request_policy", attempted=False,
                    task_type="source_map",
                    reason=str(exc),
                )
            except ResourceLimitExceeded as exc:
                # Source maps are routinely larger than the response cap; that is not a stage failure.
                source_map_exposed = False
                source_map_content_exposed = False
                if is_oversize_error(exc):
                    self.oversize_skipped += 1
                    self._record_outcome(
                        source_map_url, status="oversize_response", attempted=True,
                        task_type="source_map",
                        reason=str(exc),
                    )
                else:
                    self.budget_exhausted = True
                    self._record_outcome(
                        source_map_url, status="pending_resume", attempted=False,
                        task_type="source_map",
                        reason=str(exc),
                    )
            except ScopeViolationError as exc:
                source_map_exposed = False
                source_map_content_exposed = False
                source_map_metadata = {"status": "blocked_by_scope", "reason": str(exc)[:240]}
                self._record_outcome(
                    source_map_url, status="blocked_by_scope", attempted=False,
                    task_type="source_map",
                    reason=str(exc),
                )
            except requests.RequestException as exc:
                source_map_exposed = False
                source_map_content_exposed = False
                source_map_metadata = {"status": "request_failed", "reason": f"{type(exc).__name__}: {exc}"[:240]}
                self._record_outcome(
                    source_map_url, status="request_failed", attempted=True,
                    task_type="source_map",
                    reason=f"{type(exc).__name__}: {exc}",
                )
            except (ValueError, UnicodeError) as exc:
                source_map_exposed = False
                source_map_content_exposed = False
                source_map_metadata = {"status": "unsupported_or_malformed", "reason": str(exc)[:240]}
                self._record_outcome(
                    source_map_url, status="unsupported_or_malformed", attempted=True,
                    task_type="source_map",
                    reason=str(exc),
                )

            bundle_record = {
                "url": _redact_url(js_url),
                "sha256": bundle_sha256,
                "size_bytes": len(raw_bytes),
                "source_map_url": _redact_url(source_map_url) if source_map_url else "",
                "source_map_exposed": source_map_exposed,
                "source_map_content_exposed": source_map_content_exposed,
                "source_map_metadata": source_map_metadata,
                "extracted_routes_count": len(local_routes),
                "extracted_routes": [_redact_url(route) for route in local_routes],
                "secret_indicators": secret_matches,
                "service_worker_registrations": service_worker_records,
            }
            bundle_records.append(bundle_record)
            record_target(
                js_url,
                status="analyzed",
                attempted=True,
                http_status=resp.status_code,
                bundle_record=bundle_record,
                extracted_routes=list(local_routes),
                findings=findings[bundle_findings_start:],
            )

        return bundle_records, extracted_endpoints, findings
