"""Response differential, redirect, WAF and rate-limit analysis."""
from __future__ import annotations
import logging

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

from security_analyzer.integrations.proxy.http_models import HTTPRequest, HTTPResponse

_WAF_MARKERS = {
    "cloudflare": (re.compile(r"cloudflare", re.I), re.compile(r"cf-ray", re.I)),
    "akamai": (re.compile(r"akamai", re.I), re.compile(r"akamai-", re.I)),
    "imperva": (re.compile(r"imperva|incapsula", re.I), re.compile(r"incap_ses|visid_incap", re.I)),
    "aws_waf": (re.compile(r"request blocked", re.I), re.compile(r"x-amzn-waf", re.I)),
    "generic_waf": (re.compile(r"web application firewall|security policy violation|access denied", re.I),),
}
_RATE_LIMIT_HEADERS = {"retry-after", "x-ratelimit-limit", "x-ratelimit-remaining",
                       "x-rate-limit-limit", "x-rate-limit-remaining", "ratelimit"}
_VOLATILE = re.compile(r"(?is)<(script|style)\b.*?</\1>|<!--.*?-->|(?<=>)\s+|(?<=\s)\s+")


def _headers_lower(headers: dict[str, str]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, min(86400.0, float(value)))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(value)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return max(0.0, min(86400.0, (parsed - datetime.now(timezone.utc)).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return None


def _normalized_body(body: bytes) -> str:
    text = body.decode("utf-8", errors="replace")
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
    text = re.sub(r"<!--.*?-->", " ", text)
    text = re.sub(r">([^<]*)<", lambda match: ">" + match.group(1).strip() + "<", text)
    text = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", "<UUID>", text, flags=re.I)
    text = re.sub(r"\b\d{10,13}\b", "<TIMESTAMP>", text)
    return " ".join(text.split())[:2_000_000]


@dataclass(frozen=True, slots=True)
class ResponseAnalysis:
    status_code: int
    content_type: str
    body_bytes: int
    body_sha256: str
    redirect: dict[str, Any]
    rate_limit: dict[str, Any]
    waf: dict[str, Any]
    security_headers: dict[str, bool]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code, "content_type": self.content_type,
            "body_bytes": self.body_bytes, "body_sha256": self.body_sha256,
            "redirect": self.redirect, "rate_limit": self.rate_limit,
            "waf": self.waf, "security_headers": self.security_headers,
        }


class ResponseAnalyzer:
    SECURITY_HEADERS = {
        "strict-transport-security": "hsts",
        "content-security-policy": "csp",
        "x-content-type-options": "nosniff",
        "referrer-policy": "referrer_policy",
        "permissions-policy": "permissions_policy",
    }

    def analyze(self, request: HTTPRequest, response: HTTPResponse,
                *, scope_check=None) -> ResponseAnalysis:
        headers = _headers_lower(response.headers)
        location = headers.get("location")
        redirect_target = urljoin(request.url, location) if location else None
        redirect = {
            "is_redirect": 300 <= response.status_code < 400,
            "status_code": response.status_code if 300 <= response.status_code < 400 else None,
            "target": None, "target_in_scope": None,
        }
        if redirect_target:
            try:
                if scope_check:
                    scope_check(redirect_target)
                else:
                    origin_a, origin_b = urlsplit(request.url), urlsplit(redirect_target)
                    if (origin_a.scheme, origin_a.hostname, origin_a.port) != (
                        origin_b.scheme, origin_b.hostname, origin_b.port
                    ):
                        raise PermissionError("Cross-origin redirect requires scope validation")
                redirect["target"] = self._safe_location(redirect_target)
                redirect["target_in_scope"] = True
            except Exception:
                redirect["target"] = "[OUT_OF_SCOPE_OR_UNVERIFIED]"
                redirect["target_in_scope"] = False

        markers: list[str] = []
        header_blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
        body_text = response.body[:512_000].decode("utf-8", errors="replace")
        for name, patterns in _WAF_MARKERS.items():
            if any(pattern.search(header_blob) or pattern.search(body_text) for pattern in patterns):
                markers.append(name)
        rate_headers = {key: headers[key][:128] for key in _RATE_LIMIT_HEADERS if key in headers}
        rate_limited = response.status_code == 429 or (
            response.status_code == 503 and bool(rate_headers)
        ) or bool(rate_headers and rate_headers.get("x-ratelimit-remaining") == "0")
        rate_limit = {
            "detected": rate_limited, "status_code": response.status_code if rate_limited else None,
            "headers": rate_headers, "retry_after_seconds": _retry_after(headers.get("retry-after")),
        }
        return ResponseAnalysis(
            status_code=response.status_code,
            content_type=headers.get("content-type", "")[:256],
            body_bytes=len(response.body), body_sha256=response.body_sha256,
            redirect=redirect, rate_limit=rate_limit,
            waf={"detected": bool(markers), "indicators": markers},
            security_headers={label: bool(headers.get(name))
                             for name, label in self.SECURITY_HEADERS.items()},
        )

    @staticmethod
    def _safe_location(url: str) -> str:
        parsed = urlsplit(url)
        return parsed._replace(query="[REDACTED]" if parsed.query else "",
                               fragment="").geturl()[:2048]

    def compare(self, baseline: HTTPResponse, candidate: HTTPResponse) -> dict[str, Any]:
        left = _normalized_body(baseline.body)
        right = _normalized_body(candidate.body)
        left_hash = hashlib.sha256(left.encode()).hexdigest()
        right_hash = hashlib.sha256(right.encode()).hexdigest()
        left_tokens, right_tokens = set(left.split()), set(right.split())
        union = left_tokens | right_tokens
        similarity = len(left_tokens & right_tokens) / len(union) if union else 1.0
        left_headers, right_headers = _headers_lower(baseline.headers), _headers_lower(candidate.headers)
        changed_headers = sorted(
            key for key in set(left_headers) | set(right_headers)
            if left_headers.get(key) != right_headers.get(key)
        )
        return {
            "status_changed": baseline.status_code != candidate.status_code,
            "baseline_status": baseline.status_code,
            "candidate_status": candidate.status_code,
            "body_changed": left_hash != right_hash,
            "normalized_body_similarity": round(similarity, 4),
            "baseline_body_sha256": baseline.body_sha256,
            "candidate_body_sha256": candidate.body_sha256,
            "changed_headers": changed_headers[:100],
            "baseline_bytes": len(baseline.body), "candidate_bytes": len(candidate.body),
        }

    def analyze_redirect_chain(self, start_url: str, hops: list[dict[str, Any]], *, scope_check=None) -> dict[str, Any]:
        if not isinstance(hops, list) or len(hops) > 10:
            raise ValueError("Redirect chain must contain at most 10 hops")
        current = start_url
        output = []
        for index, hop in enumerate(hops):
            if not isinstance(hop, dict):
                raise ValueError("Redirect hop must be an object")
            status = hop.get("status_code")
            location = hop.get("location")
            if type(status) is not int or not 300 <= status < 400:
                raise ValueError("Each redirect hop must have a 3xx status")
            if not isinstance(location, str) or len(location) > 4096:
                raise ValueError("Each redirect hop requires a bounded Location")
            target = urljoin(current, location)
            in_scope = False
            try:
                if scope_check:
                    scope_check(target)
                else:
                    left, right = urlsplit(current), urlsplit(target)
                    if (left.scheme, left.hostname, left.port) != (right.scheme, right.hostname, right.port):
                        raise PermissionError("Cross-origin redirect requires scope validation")
                in_scope = True
            except Exception:
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
            output.append({
                "index": index, "status_code": status,
                "source": self._safe_location(current),
                "target": self._safe_location(target) if in_scope else "[OUT_OF_SCOPE_OR_UNVERIFIED]",
                "in_scope": in_scope,
                "cross_origin": urlsplit(current).netloc.lower() != urlsplit(target).netloc.lower(),
            })
            if not in_scope:
                break
            current = target
        return {
            "hops": output, "hop_count": len(output),
            "chain_complete": bool(output) and len(output) == len(hops) and output[-1]["in_scope"],
            "stopped_on_scope_boundary": bool(output) and not output[-1]["in_scope"],
        }
