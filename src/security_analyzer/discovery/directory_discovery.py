from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import logging
import os
import sqlite3
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import requests

from security_analyzer.core.assessment_mode import get_assessment_mode
from security_analyzer.core.egress import is_trusted_scope_proxy
from security_analyzer.core.exceptions import ScopeViolationError
from security_analyzer.core.finding_classifier import classify_all
from security_analyzer.core.orchestrator import ExecutionContext
from security_analyzer.core.resource_governor import ResourceLimitExceeded
from security_analyzer.core.stage_registry import StageDefinition, StageResult, StageStatus
from security_analyzer.discovery.endpoint_normalizer import EndpointNormalizer
from security_analyzer.discovery.inventory_store import UnifiedEndpointInventory
from security_analyzer.runtime.binary_resolver import scanner_binary
from security_analyzer.runtime.result_merge import make_item
from security_analyzer.utils.http_client import ScopedHttpClient

BUILTIN_COMMON_PATHS: tuple[str, ...] = (
    "robots.txt",
    "sitemap.xml",
    ".well-known/security.txt",
    ".well-known/openid-configuration",
    "openapi.json",
    "swagger.json",
    "v2/api-docs",
    "v3/api-docs",
    "swagger-ui.html",
    "graphql",
    "api",
    "api/v1",
    "api/v2",
    "api/health",
    "health",
    "status",
    "metrics",
    "login",
    "auth/login",
    "register",
    "admin",
    "dashboard",
    "config.json",
    "manifest.json",
    ".git/HEAD",
    ".env",
    "actuator",
    "actuator/health",
    "api-docs",
    "swagger/index.html",
    "server-status",
)

STATIC_EXTENSIONS: tuple[str, ...] = (
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov",
)

INTERESTING_STATUS_CODES: set[int] = {200, 201, 202, 204, 301, 302, 307, 308, 401, 403, 405}


def _persist_directory_tool_hit(workspace, scan_id: str, hit: dict[str, Any]) -> None:
    """Durably checkpoint each validated tool hit before the process can be stopped."""
    checkpoint = workspace.resolve_path("discovery/directory_tool_hits.jsonl")
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    record = {"scan_id": str(scan_id), "hit": hit}
    with checkpoint.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def _load_directory_tool_hits(workspace, scan_id: str, scope_engine, check_dns: bool) -> list[dict[str, Any]]:
    """Restore checkpointed findings, revalidating scope before reuse."""
    checkpoint = workspace.resolve_path("discovery/directory_tool_hits.jsonl")
    if not checkpoint.is_file():
        return []

    restored: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int | None]] = set()
    with checkpoint.open("r", encoding="utf-8", errors="replace") as stream:
        for raw_line in stream:
            try:
                envelope = json.loads(raw_line)
                if not isinstance(envelope, dict) or envelope.get("scan_id") != str(scan_id):
                    continue
                hit = envelope.get("hit")
                if not isinstance(hit, dict):
                    continue
                url = str(hit.get("url") or "").strip()
                source = str(hit.get("source") or "directory_resume")
                if not url:
                    continue
                decision = scope_engine.evaluate_url(url, check_dns=check_dns)
                if not decision.allowed:
                    continue
                status = hit.get("status_code")
                status_code = int(status) if status is not None else None
                key = (decision.normalized_url, source, status_code)
                if key in seen:
                    continue
                seen.add(key)
                restored.append({
                    "url": decision.normalized_url,
                    "status_code": status_code,
                    "content_length": int(hit.get("content_length") or 0),
                    "content_type": str(hit.get("content_type") or "")[:256],
                    "source": source,
                })
            except (json.JSONDecodeError, TypeError, ValueError, OSError):
                continue
    return restored


class DirectoryTaskLedger:
    """Private SQLite ledger for idempotent Stage 09 task resume.

    A task becomes terminal only after the stage artifact is committed. A crash
    before that point leaves in-progress work eligible for replay.
    """

    RELATIVE_PATH = "discovery/directory_task_ledger.sqlite3"

    def __init__(self, workspace, target_fingerprint: str) -> None:
        self.scan_id = str(workspace.scan_id)
        self.target_fingerprint = str(target_fingerprint or "")
        self.attempt_id = uuid.uuid4().hex
        self.path = workspace.resolve_path(self.RELATIVE_PATH)
        if self.path.is_symlink():
            raise ValueError("directory task ledger must not be a symlink")
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            os.chmod(self.path.parent, 0o700)
        self.connection = sqlite3.connect(self.path, timeout=30)
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o600)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute(
            """CREATE TABLE IF NOT EXISTS directory_tasks (
                scan_id TEXT NOT NULL,
                target_fingerprint TEXT NOT NULL,
                hostname TEXT NOT NULL,
                path TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                state TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                status_code INTEGER,
                reason TEXT NOT NULL DEFAULT '',
                updated_at REAL NOT NULL,
                PRIMARY KEY (scan_id, target_fingerprint, hostname, path)
            )"""
        )
        self.connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_directory_tasks_state "
            "ON directory_tasks(scan_id, target_fingerprint, state)"
        )
        self.connection.execute(
            """UPDATE directory_tasks SET state='pending', reason='recovered after interrupted stage attempt', updated_at=?
               WHERE scan_id=? AND target_fingerprint=? AND state='in_progress'""",
            (time.time(), self.scan_id, self.target_fingerprint),
        )
        self.connection.commit()

    def state(self, hostname: str, path: str) -> str | None:
        row = self.connection.execute(
            "SELECT state FROM directory_tasks WHERE scan_id=? AND target_fingerprint=? AND hostname=? AND path=?",
            (self.scan_id, self.target_fingerprint, hostname, path),
        ).fetchone()
        return str(row[0]) if row else None

    def is_terminal(self, hostname: str, path: str) -> bool:
        return self.state(hostname, path) in {"completed", "failed"}

    def mark(
        self, hostname: str, path: str, state: str, *,
        status_code: int | None = None, reason: str = "",
    ) -> None:
        if state not in {"in_progress", "pending", "failed", "completed"}:
            raise ValueError(f"invalid directory task state: {state}")
        self.connection.execute(
            """INSERT INTO directory_tasks
               (scan_id, target_fingerprint, hostname, path, attempt_id, state, attempts, status_code, reason, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
               ON CONFLICT(scan_id, target_fingerprint, hostname, path) DO UPDATE SET
                 attempt_id=excluded.attempt_id, state=excluded.state, attempts=directory_tasks.attempts+1,
                 status_code=excluded.status_code, reason=excluded.reason, updated_at=excluded.updated_at""",
            (self.scan_id, self.target_fingerprint, hostname, path, self.attempt_id, state,
             status_code, str(reason or "")[:500], time.time()),
        )
        self.connection.commit()

    def mark_many(self, hostname: str, paths: list[str], state: str, *, reason: str = "") -> None:
        for path in paths:
            self.mark(hostname, path, state, reason=reason)

    def mark_pending_if_open(self, hostname: str, paths: list[str], *, reason: str) -> None:
        for path in paths:
            if not self.is_terminal(hostname, path):
                self.mark(hostname, path, "pending", reason=reason)

    def commit_successful(self) -> None:
        self.connection.execute(
            """UPDATE directory_tasks SET state='completed', updated_at=?
               WHERE scan_id=? AND target_fingerprint=? AND attempt_id=? AND state='in_progress'""",
            (time.time(), self.scan_id, self.target_fingerprint, self.attempt_id),
        )
        self.connection.commit()

    def summary(self) -> dict[str, int]:
        rows = self.connection.execute(
            """SELECT state, COUNT(*) FROM directory_tasks
               WHERE scan_id=? AND target_fingerprint=? GROUP BY state""",
            (self.scan_id, self.target_fingerprint),
        ).fetchall()
        result = {"in_progress": 0, "completed": 0, "failed": 0, "pending": 0}
        result.update({str(state): int(count) for state, count in rows})
        return result

    def close(self) -> None:
        self.connection.close()


def _allocate_host_candidate_budget(remaining: int, hosts_remaining: int) -> int:
    """Distribute the remaining stage candidate budget fairly across hosts."""
    if remaining <= 0 or hosts_remaining <= 0:
        return 0
    return (remaining + hosts_remaining - 1) // hosts_remaining


def _stage_deadline_expired(deadline: float) -> bool:
    """Return whether the directory stage has exhausted its monotonic deadline."""
    return time.monotonic() >= deadline


def _is_host_transport_failure(exc: BaseException) -> bool:
    """Only transport failures open the host circuit; HTTP status codes do not."""
    return isinstance(exc, (requests.Timeout, requests.ConnectionError))


def _is_recoverable_scope_resolution_failure(reason: str) -> bool:
    text = str(reason or "").lower()
    return "dns resolution failed" in text or "no valid ip addresses resolved" in text


def _host_budget_seconds(stage_deadline: float, hosts_remaining: int, configured_cap: int) -> float:
    """Reserve a fair slice of remaining stage time for each remaining host."""
    remaining = max(0.0, stage_deadline - time.monotonic())
    if remaining <= 0 or hosts_remaining <= 0:
        return 0.0
    fair_share = remaining / hosts_remaining
    return max(0.0, min(float(max(1, configured_cap)), fair_share))


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.strip().lower() == "localhost"


def _is_local_scope_proxy(proxy_url: str) -> bool:
    """Compatibility wrapper for the shared trusted-proxy policy."""
    return is_trusted_scope_proxy(proxy_url)


def _proxy_env(proxy_url: str) -> dict[str, str]:
    env = os.environ.copy()
    env.update({
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": "localhost,127.0.0.1,::1",
        "no_proxy": "localhost,127.0.0.1,::1",
    })
    return env


def _is_static_asset(url: str) -> bool:
    path = (urlsplit(url).path or "").lower()
    return path.endswith(STATIC_EXTENSIONS)


def _load_wordlist(
    configured_path: str | None,
    *,
    stats: dict[str, Any] | None = None,
) -> list[str]:
    if configured_path:
        wl_file = Path(configured_path)
        if wl_file.is_file():
            words: list[str] = []
            seen: set[str] = set()
            with wl_file.open("r", encoding="utf-8", errors="replace") as stream:
                for raw_line in stream:
                    item = raw_line.strip().lstrip("/")
                    if (
                        not item
                        or item.startswith("#")
                        or "\\" in item
                        or "\x00" in item
                        or "://" in item
                        or "?" in item
                        or "#" in item
                        or any(part in {".", ".."} for part in item.split("/"))
                        or item in seen
                    ):
                        continue
                    seen.add(item)
                    words.append(item)
            if stats is not None:
                stats.update({
                    "valid_unique_entries_loaded": len(words),
                    "truncated_entries_minimum": 0,
                    "truncation_count_exact": 1,
                })
            if words:
                return words
    builtin = list(dict.fromkeys(BUILTIN_COMMON_PATHS))
    selected = builtin
    if stats is not None:
        stats.update({
            "valid_unique_entries_loaded": len(selected),
            "truncated_entries_minimum": 0,
            "truncation_count_exact": 1,
        })
    return selected


def _run_katana(
    base_url: str,
    *,
    proxy_url: str,
    scope_engine,
    coverage,
    stage_id: str,
    check_dns: bool,
    max_threads: int,
    timeout_sec: int,
    governor,
) -> tuple[list[dict[str, Any]], str]:
    binary = scanner_binary("katana")
    if not binary:
        return [], "katana is not installed"

    # Stage and scan governors already bound this process. Preserve the
    # configured limits instead of imposing a second 20 rps / 10 worker /
    # 180 second ceiling inside the crawler adapter.
    rate = max(1, int(getattr(governor, "requests_per_host_per_sec", 5)))
    concurrency = max(1, min(int(max_threads), int(getattr(governor, "max_concurrent_requests", max_threads))))
    crawl_duration = max(1, int(timeout_sec))

    cmd = [
        binary,
        "-u", base_url,
        "-d", "0",  # no crawl-depth ceiling; scope and deduplication bound the frontier
        "-jc",
        "-c", str(concurrency),
        "-rl", str(rate),
        "-ct", f"{crawl_duration}s",
        "-fs", "fqdn",  # stay on this host; otherwise every host re-crawls the whole root domain
        "-proxy", proxy_url,
        "-silent",
        "-nc",
    ]
    hits: list[dict[str, Any]] = []
    def consume_line(raw_line: str) -> None:
        candidate = raw_line.strip()
        if not candidate.startswith(("http://", "https://")) or _is_static_asset(candidate):
            return
        decision = scope_engine.evaluate_url(candidate, check_dns=check_dns)
        if not decision.allowed:
            return
        hits.append({"url": decision.normalized_url, "status_code": None,
                     "content_length": 0, "content_type": "", "source": "katana"})
    try:
        proc = governor.run_process(
            cmd,
            timeout_sec=timeout_sec,
            env=_proxy_env(proxy_url),
            stdout_line_callback=consume_line,
            capture_stdout=False,
        )
        tool_error = ""
        if proc.timed_out:
            tool_error = f"katana exceeded its time budget ({timeout_sec}s); partial results kept"
        elif proc.output_truncated:
            tool_error = "katana output exceeded the configured process-output limit; partial results kept"
        elif proc.returncode != 0:
            return [], f"katana exited with status {proc.returncode}"

    except ResourceLimitExceeded:
        return hits, f"katana stopped by scan-wide resource budget ({timeout_sec}s)"
    except OSError as exc:
        return hits, f"katana could not run ({type(exc).__name__})"
    return hits, tool_error


def _run_gau(
    root_domains: list[str],
    *,
    proxy_url: str,
    scope_engine,
    coverage,
    stage_id: str,
    check_dns: bool,
    max_urls: int,
    timeout_sec: int,
    governor,
) -> tuple[list[dict[str, Any]], str]:
    binary = scanner_binary("gau")
    if not binary:
        return [], "gau is not installed"
    if not root_domains:
        return [], "No root domains configured for gau"

    cmd = [
        binary,
        "--subs",
        "--threads", "3",
        "--proxy", proxy_url,
    ]
    hits: list[dict[str, Any]] = []
    def consume_line(raw_line: str) -> None:
        candidate = raw_line.strip()
        if not candidate.startswith(("http://", "https://")) or _is_static_asset(candidate):
            return
        decision = scope_engine.evaluate_url(candidate, check_dns=check_dns)
        if not decision.allowed:
            return
        hits.append({"url": decision.normalized_url, "status_code": None,
                     "content_length": 0, "content_type": "", "source": "gau"})
    try:
        proc = governor.run_process(
            cmd,
            timeout_sec=timeout_sec,
            env=_proxy_env(proxy_url),
            input_text="\n".join(root_domains) + "\n",
            stdout_line_callback=consume_line,
            capture_stdout=False,
        )
        tool_error = ""
        if proc.timed_out:
            tool_error = f"gau exceeded its time budget ({timeout_sec}s); partial results kept"
        elif proc.output_truncated:
            tool_error = "gau output exceeded the configured process-output limit; partial results kept"
        elif proc.returncode != 0:
            return [], f"gau exited with status {proc.returncode}"

    except ResourceLimitExceeded:
        return hits, f"gau stopped by scan-wide resource budget ({timeout_sec}s)"
    except OSError as exc:
        return hits, f"gau could not run ({type(exc).__name__})"
    return hits, tool_error


def _run_waybackurls(
    hosts: list[str],
    *,
    proxy_url: str,
    scope_engine,
    coverage,
    stage_id: str,
    check_dns: bool,
    max_urls: int,
    timeout_sec: int,
    governor,
) -> tuple[list[dict[str, Any]], str]:
    binary = scanner_binary("waybackurls")
    if not binary:
        return [], "waybackurls is not installed"
    if not hosts:
        return [], "No hosts available for waybackurls"

    cmd = [binary, "-no-subs"] if len(hosts) > 1 else [binary]
    hits: list[dict[str, Any]] = []
    def consume_line(raw_line: str) -> None:
        candidate = raw_line.strip()
        if not candidate.startswith(("http://", "https://")) or _is_static_asset(candidate):
            return
        decision = scope_engine.evaluate_url(candidate, check_dns=check_dns)
        if not decision.allowed:
            return
        hits.append({"url": decision.normalized_url, "status_code": None,
                     "content_length": 0, "content_type": "", "source": "waybackurls"})
    try:
        proc = governor.run_process(
            cmd,
            timeout_sec=timeout_sec,
            env=_proxy_env(proxy_url),
            input_text="\n".join(hosts) + "\n",
            stdout_line_callback=consume_line,
            capture_stdout=False,
        )
        tool_error = ""
        if proc.timed_out:
            tool_error = f"waybackurls exceeded its time budget ({timeout_sec}s); partial results kept"
        elif proc.output_truncated:
            tool_error = "waybackurls output exceeded the configured process-output limit; partial results kept"
        elif proc.returncode != 0:
            return [], f"waybackurls exited with status {proc.returncode}"

    except ResourceLimitExceeded:
        return hits, f"waybackurls stopped by scan-wide resource budget ({timeout_sec}s)"
    except OSError as exc:
        return hits, f"waybackurls could not run ({type(exc).__name__})"
    return hits, tool_error


def _run_feroxbuster(
    base_url: str,
    words: list[str],
    *,
    workspace,
    proxy_url: str,
    scope_engine,
    coverage,
    stage_id: str,
    check_dns: bool,
    max_threads: int,
    timeout_sec: int,
    governor,
    on_hit: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    binary = scanner_binary("feroxbuster")
    if not binary:
        return [], "feroxbuster is not installed"

    allowed_words = [
        word
        for word in words
        if scope_engine.evaluate_url(urljoin(base_url.rstrip("/") + "/", word), check_dns=check_dns).allowed
    ]
    if not allowed_words:
        return [], "No wordlist candidates remained in scope for feroxbuster"

    host_tag = hashlib.sha256(base_url.encode("utf-8")).hexdigest()[:12]
    wl_path = workspace.resolve_path(f"discovery/_ferox_wordlist_{host_tag}.txt")
    wl_path.write_text("\n".join(allowed_words) + "\n", encoding="utf-8")

    rate = max(1, int(getattr(governor, "requests_per_host_per_sec", 5)))
    threads = max(1, min(int(max_threads), int(getattr(governor, "max_concurrent_requests", max_threads))))
    cmd = [
        binary,
        "-u", base_url.rstrip("/"),
        "-w", str(wl_path),
        "--proxy", proxy_url,
        "--auto-tune",
        "--no-recursion",
        "--silent",
        "--json",
        "-t", str(threads),
        "--rate-limit", str(rate),
        "--time-limit", f"{max(1, int(timeout_sec))}s",
    ]
    hits: list[dict[str, Any]] = []
    def consume_line(raw_line: str) -> None:
        line = raw_line.strip()
        if not line:
            return
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return
        if not isinstance(obj, dict) or obj.get("type") != "response":
            return
        hit_url = str(obj.get("url", "")).strip()
        status = int(obj.get("status", 0))
        if hit_url and status in INTERESTING_STATUS_CODES:
            decision = scope_engine.evaluate_url(hit_url, check_dns=check_dns)
            if not decision.allowed:
                return
            hit = {"url": decision.normalized_url, "status_code": status,
                   "content_length": int(obj.get("content_length", 0)),
                   "content_type": str(obj.get("content_type", ""))[:256],
                   "source": "feroxbuster"}
            hits.append(hit)
            if on_hit is not None:
                on_hit(hit)
    from riftavyr_local import private_directory

    try:
        proc = governor.run_process(
            cmd,
            timeout_sec=timeout_sec,
            cwd=private_directory(workspace.scan_dir, "runtime_data", "checkpoints"),
            env=_proxy_env(proxy_url),
            stdout_line_callback=consume_line,
            capture_stdout=False,
        )
        tool_error = ""
        if proc.timed_out or getattr(proc, "inactivity_timed_out", False):
            tool_error = f"feroxbuster timed out after {timeout_sec}s; validated partial results preserved"
        elif getattr(proc, "cancelled", False):
            tool_error = "feroxbuster was cancelled; validated partial results preserved"
        elif proc.output_truncated:
            tool_error = "feroxbuster diagnostic output was truncated; validated streamed results preserved"
        elif proc.returncode != 0:
            tool_error = f"feroxbuster exited with status {proc.returncode}; validated partial results preserved"

        # Only claim coverage when the run was complete.
        if coverage is not None and not tool_error:
            for word in allowed_words:
                candidate = urljoin(base_url.rstrip("/") + "/", word)
                decision = scope_engine.evaluate_url(candidate, check_dns=check_dns)
                if decision.allowed:
                    coverage.record_target_tested(stage_id, decision.normalized_url)
    except ResourceLimitExceeded as exc:
        return hits, f"feroxbuster could not acquire execution resources: {exc}; validated partial results preserved"
    except OSError as exc:
        return hits, f"feroxbuster could not run ({type(exc).__name__}); validated partial results preserved"
    finally:
        wl_path.unlink(missing_ok=True)
    return hits, tool_error


def _run_ffuf(
    base_url: str,
    words: list[str],
    *,
    workspace,
    scope_engine,
    coverage,
    stage_id: str,
    check_dns: bool,
    max_threads: int,
    timeout_sec: int = 180,
    governor=None,
    on_hit: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[list[dict[str, Any]], int, str]:
    binary = scanner_binary("ffuf")
    if not binary:
        return [], 0, "ffuf is not installed"

    proxy_url = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
    enforced = os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1"
    if not enforced or not _is_local_scope_proxy(proxy_url):
        return [], 0, "ffuf skipped: enforced local scope-aware proxy is unavailable"
    if governor is None:
        return [], 0, "ffuf skipped: shared ResourceGovernor is unavailable"

    allowed_words: list[str] = []
    skipped = 0
    for word in words:
        candidate = urljoin(base_url.rstrip("/") + "/", word)
        decision = scope_engine.evaluate_url(candidate, check_dns=check_dns)
        if decision.allowed:
            allowed_words.append(word)
        else:
            skipped += 1
    if not allowed_words:
        return [], skipped, "No wordlist candidates remained in scope"

    host_tag = hashlib.sha256(base_url.encode("utf-8")).hexdigest()[:12]
    wl_path = workspace.resolve_path(f"discovery/_ffuf_wordlist_{host_tag}.txt")
    wl_path.write_text("\n".join(allowed_words) + "\n", encoding="utf-8")
    fuzz_target = base_url.rstrip("/") + "/FUZZ"

    configured_rate = max(1, int(getattr(governor, "requests_per_host_per_sec", 5)))
    configured_concurrency = max(1, int(getattr(governor, "max_concurrent_requests", 1)))
    rate = configured_rate
    threads = max(1, min(int(max_threads), configured_concurrency))

    cmd = [
        binary,
        "-u", fuzz_target,
        "-w", str(wl_path),
        "-x", proxy_url,
        "-mc", "200,201,202,204,301,302,307,308,401,403,405",
        "-json",
        "-s",
        "-noninteractive",
        "-ac",  # auto-calibrate: filters wildcard / soft-404 responses (SPAs answer 200 to everything)
        "-t", str(threads),
        "-rate", str(rate),
    ]
    hits: list[dict[str, Any]] = []
    def consume_line(line: str) -> None:
        line = line.strip()
        if not line:
            return
        try:
            obj = json.loads(line)
            if not isinstance(obj, dict):
                return
            hit_url = str(obj.get("url", "")).strip()
            status = int(obj.get("status", 0))
            if hit_url and status:
                decision = scope_engine.evaluate_url(hit_url, check_dns=check_dns)
                if not decision.allowed:
                    if coverage is not None:
                        coverage.record_skipped_check(stage_id, "directory_url", decision.reason)
                    return
                hit = {"url": decision.normalized_url, "status_code": status,
                       "content_length": int(obj.get("length", 0)),
                       "content_type": str(obj.get("content-type", ""))[:256],
                       "source": "ffuf"}
                hits.append(hit)
                if on_hit is not None:
                    on_hit(hit)
        except (json.JSONDecodeError, ValueError, TypeError):
            return
    try:
        proc = governor.run_process(
            cmd,
            timeout_sec=timeout_sec,
            cwd=workspace.project_root,
            env=_proxy_env(proxy_url),
            stdout_line_callback=consume_line,
            capture_stdout=False,
        )
        tool_error = ""
        if proc.timed_out or getattr(proc, "inactivity_timed_out", False):
            tool_error = f"ffuf timed out after {timeout_sec}s; validated partial results preserved"
        elif getattr(proc, "cancelled", False):
            tool_error = "ffuf was cancelled; validated partial results preserved"
        elif proc.output_truncated:
            tool_error = "ffuf diagnostic output was truncated; validated streamed results preserved"
        elif proc.returncode != 0:
            tool_error = f"ffuf exited with status {proc.returncode}; validated partial results preserved"

        if coverage is not None and not tool_error:
            for word in allowed_words:
                candidate = urljoin(base_url.rstrip("/") + "/", word)
                decision = scope_engine.evaluate_url(candidate, check_dns=check_dns)
                if decision.allowed:
                    coverage.record_target_tested(stage_id, decision.normalized_url)
    except ResourceLimitExceeded as exc:
        return hits, skipped, f"ffuf could not acquire execution resources: {exc}; validated partial results preserved"
    except OSError as exc:
        return hits, skipped, f"ffuf could not run ({type(exc).__name__}); validated partial results preserved"
    finally:
        wl_path.unlink(missing_ok=True)

    return hits, skipped, tool_error


def _body_fingerprint(content: bytes | None) -> tuple[int, str]:
    data = content or b""
    return len(data), hashlib.sha1(data).hexdigest()[:16]  # noqa: S324


def _probe_soft_404_baseline(client, base_url: str, stage_id: str, check_dns_decision) -> dict[str, Any] | None:
    """Request a random, surely-nonexistent path. If it does not return 404/410, the site
    answers every path (SPA / catch-all) and identical-looking hits are false positives."""
    probe = urljoin(base_url.rstrip("/") + "/", f"sa-baseline-{uuid.uuid4().hex[:12]}")
    decision = check_dns_decision(probe)
    if not decision.allowed:
        return None
    try:
        resp = client.get(decision.normalized_url, stage_id=stage_id, allow_redirects=False)
    except (ScopeViolationError, requests.RequestException, ResourceLimitExceeded):
        return None
    if resp.status_code in {404, 410}:
        return None
    length, digest = _body_fingerprint(resp.content)
    return {"status": resp.status_code, "length": length, "digest": digest}


def _probe_host_liveness(client, url: str, stage_id: str) -> tuple[bool, str]:
    """One cheap request to decide whether a host answers at all.

    Any HTTP response (even 403/404/5xx) proves the host is alive. Only transport
    failures (timeout / connection error) mark it unreachable. Never raises.
    """
    try:
        client.get(url, stage_id=stage_id, allow_redirects=False)
        return True, ""
    except ResourceLimitExceeded:
        return True, ""  # governor limits are handled by the main loop, not a host problem
    except (ScopeViolationError, requests.RequestException) as exc:
        if _is_host_transport_failure(exc):
            return False, type(exc).__name__
        return True, ""


def _is_soft_404(baseline: dict[str, Any] | None, status: int, content: bytes | None) -> bool:
    if baseline is None or status != baseline["status"]:
        return False
    length, digest = _body_fingerprint(content)
    if digest == baseline["digest"]:
        return True
    # Dynamic catch-all pages differ slightly (nonces, timestamps): compare size within 3%.
    base_len = baseline["length"]
    return base_len > 0 and abs(length - base_len) <= max(32, int(base_len * 0.03))


def run_directory_discovery(ctx: ExecutionContext, stage_def: StageDefinition) -> StageResult:
    """`dns_intelligence_validation`: Discovers directories and API paths within authorized scope using TLS-verified probing."""
    subdomains_art = ctx.upstream_artifacts["domain_enumeration"]["discovery/subdomains.json"]
    hosts = subdomains_art.get("hosts", [])

    limits = ctx.config.get("limits", {})
    timeouts = ctx.config.get("timeouts", {})
    check_dns = bool(ctx.config.get("scope", {}).get("check_dns", True))
    configured_wl = ctx.config.get("wordlists", {}).get("directories")
    wordlist_stats: dict[str, int] = {}
    words = _load_wordlist(configured_wl, stats=wordlist_stats)
    target_policy = getattr(ctx.scope_engine, "policy", None)
    target_fingerprint_fn = getattr(target_policy, "fingerprint", None)
    target_fingerprint = str(target_fingerprint_fn()) if callable(target_fingerprint_fn) else ""
    task_ledger = DirectoryTaskLedger(ctx.workspace, target_fingerprint)

    inventory = UnifiedEndpointInventory(ctx.workspace)
    normalizer = EndpointNormalizer(
        ctx.scope_engine,
        ctx.coverage,
        check_dns=check_dns,
    )
    # Per-request timeouts remain as hang detection; there is no stage or host
    # deadline that truncates the eligible host/path frontier.
    directory_connect_timeout = max(0.1, float(timeouts.get("directory_connect_sec", 5)))
    directory_read_timeout = max(0.1, float(timeouts.get("directory_read_sec", 8)))
    client = ScopedHttpClient(
        ctx.scope_engine,
        coverage=ctx.coverage,
        connect_timeout=directory_connect_timeout,
        read_timeout=directory_read_timeout,
        max_redirects=int(timeouts.get("max_redirects", 5)),
        check_dns=check_dns,
        governor=ctx.resource_governor,
        assessment_mode=get_assessment_mode(ctx.config),
    )

    discovered_paths: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    tested_count = 0
    skipped_count = 0
    partial_reasons: list[str] = []
    tools_used: set[str] = set()

    def emit_progress(percent: int, message: str, completed: int = 0, total: int = 0) -> None:
        callback = getattr(ctx, "progress_callback", None)
        if callable(callback):
            try:
                callback({
                    "progress_percent": max(0, min(99, int(percent))),
                    "message": message[:180],
                    "completed": max(0, int(completed)),
                    "total": max(0, int(total)),
                })
            except Exception:
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)

    planned_candidates = max(1, len(hosts) * len(words))
    emit_progress(
        1,
        f"Directory discovery initialized: {len(hosts)} host(s), {len(words)} word(s); preparing scoped checks",
        0,
        planned_candidates,
    )

    ffuf_available = scanner_binary("ffuf") is not None
    proxy_url = os.environ.get("SECURITY_ANALYZER_PROXY", "").strip()
    egress_enforced = (
        os.environ.get("SECURITY_ANALYZER_EGRESS_ENFORCED") == "1"
        and _is_local_scope_proxy(proxy_url)
    )
    info_notes: list[str] = []
    unreachable_hosts: list[dict[str, Any]] = []
    if ffuf_available and not egress_enforced:
        # By design the scoped Python prober is used instead; this is not a coverage gap.
        info_notes.append(
            "ffuf not used: external egress enforcement is not confirmed; scoped HTTP probes were used instead"
        )
    use_ffuf_globally = ffuf_available and egress_enforced
    request_failures = 0
    failure_types: dict[str, int] = {}
    host_failures: list[dict[str, Any]] = []
    host_failure_threshold = max(1, int(limits.get("directory_host_failure_threshold", 3)))

    seed_parts = urlsplit(ctx.target)
    seed_scheme = seed_parts.scheme or "https"
    seed_port = seed_parts.port or (443 if seed_scheme == "https" else 80)
    dir_scan_timeout = int(timeouts.get("directory_scan_sec", 180))
    max_concurrency = int(limits.get("max_concurrent_requests", 10))

    raw_hits: list[dict[str, Any]] = []
    try:
        prior_payload = ctx.workspace.read_json("discovery/directories.json")
        if prior_payload.get("scan_id") == ctx.workspace.scan_id:
            for prior_path in prior_payload.get("paths", []):
                if not isinstance(prior_path, dict) or not prior_path.get("url"):
                    continue
                prior_decision = ctx.scope_engine.evaluate_url(
                    str(prior_path["url"]), check_dns=check_dns
                )
                if prior_decision.allowed:
                    raw_hits.append({
                        "url": prior_decision.normalized_url,
                        "status_code": prior_path.get("status_code"),
                        "content_length": prior_path.get("content_length", 0),
                        "content_type": prior_path.get("content_type", ""),
                        "source": prior_path.get("source", "directory_resume"),
                    })
    except (FileNotFoundError, TypeError, ValueError):
        pass
    raw_hits.extend(_load_directory_tool_hits(
        ctx.workspace,
        ctx.workspace.scan_id,
        ctx.scope_engine,
        check_dns,
    ))
    if configured_wl and not Path(str(configured_wl)).is_file():
        partial_reasons.append(
            f"Configured wordlist {configured_wl!r} was not found; only the small built-in path list was used"
        )

    # Passive archive URL discovery (gau & waybackurls) when external egress proxy & governor are active
    non_loopback_hosts = [
        str(entry.get("hostname", "")).strip().lower().rstrip(".")
        for entry in hosts
        if str(entry.get("hostname", "")).strip()
        and not _is_loopback_host(str(entry.get("hostname", "")).strip())
    ]
    if egress_enforced and ctx.resource_governor is not None and non_loopback_hosts:
        allowed_domains = sorted(ctx.scope_engine.policy.allowed_domains)
        if allowed_domains:
            gau_timeout = max(1, int(timeouts.get("gau_sec", min(dir_scan_timeout, 120))))
            emit_progress(2, f"Passive discovery: GAU running (budget {gau_timeout}s)", 0, planned_candidates)
            gau_hits, gau_err = _run_gau(
                allowed_domains,
                proxy_url=proxy_url,
                scope_engine=ctx.scope_engine,
                coverage=ctx.coverage,
                stage_id=stage_def.stage_id,
                check_dns=check_dns,
                max_urls=None,
                timeout_sec=gau_timeout,
                governor=ctx.resource_governor,
            )
            if gau_hits:
                tools_used.add("gau")
                raw_hits.extend(gau_hits)
            if gau_err:
                ctx.coverage.record_skipped_check(stage_def.stage_id, "gau", gau_err)
            emit_progress(3, f"Passive discovery: GAU finished ({len(gau_hits)} URL(s))", 0, planned_candidates)

        wb_timeout = max(1, int(timeouts.get("waybackurls_sec", min(dir_scan_timeout, 120))))
        emit_progress(3, f"Passive discovery: Waybackurls running (budget {wb_timeout}s)", 0, planned_candidates)
        wb_hits, wb_err = _run_waybackurls(
            non_loopback_hosts,
            proxy_url=proxy_url,
            scope_engine=ctx.scope_engine,
            coverage=ctx.coverage,
            stage_id=stage_def.stage_id,
            check_dns=check_dns,
            max_urls=None,
            timeout_sec=wb_timeout,
            governor=ctx.resource_governor,
        )
        if wb_hits:
            tools_used.add("waybackurls")
            raw_hits.extend(wb_hits)
        if wb_err:
            ctx.coverage.record_skipped_check(stage_def.stage_id, "waybackurls", wb_err)
        emit_progress(4, f"Passive discovery: Waybackurls finished ({len(wb_hits)} URL(s))", 0, planned_candidates)

    processed_candidates = 0
    stop_all_hosts = False
    work_truncated = False
    emit_progress(5, f"Active directory discovery starting across {len(hosts)} host(s)", 0, planned_candidates)
    completed_candidates = 0

    pending_tasks: list[dict[str, str]] = []
    for host_index, host_entry in enumerate(hosts, start=1):
        base_url = str(host_entry.get("url", "")).strip()
        if not base_url:
            hostname = str(host_entry.get("hostname", "")).strip().lower().rstrip(".")
            if not hostname:
                continue
            host_for_url = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
            default_port = 443 if seed_scheme == "https" else 80
            authority = host_for_url if seed_port == default_port else f"{host_for_url}:{seed_port}"
            base_url = f"{seed_scheme}://{authority}/"

        try:
            is_loopback_target = ipaddress.ip_address(urlsplit(base_url).hostname or "").is_loopback
        except ValueError:
            is_loopback_target = (urlsplit(base_url).hostname or "").strip().lower() == "localhost"
        use_external_active = egress_enforced and not is_loopback_target and ctx.resource_governor is not None
        use_ffuf = use_ffuf_globally and not is_loopback_target
        host_name = (urlsplit(base_url).hostname or str(host_entry.get("hostname", "unknown"))).lower()
        parsed_host = urlsplit(base_url)
        host_task_key = f"{parsed_host.scheme.lower()}://{parsed_host.netloc.lower()}"
        consecutive_transport_failures = 0
        host_progress = min(94, 5 + int((host_index - 1) * 90 / max(1, len(hosts))))
        emit_progress(
            host_progress,
            f"Host {host_index}/{len(hosts)} {host_name}: preparing discovery",
            completed_candidates,
            planned_candidates,
        )

        terminal_states = [task_ledger.state(host_task_key, word) for word in words]
        terminal_count = sum(state in {"completed", "failed"} for state in terminal_states)
        if words and terminal_count == len(words):
            tested_count += sum(state == "completed" for state in terminal_states)
            skipped_count += sum(state == "failed" for state in terminal_states)
            completed_candidates += len(words)
            continue

        if not is_loopback_target:
            client.timeout = (directory_connect_timeout, directory_read_timeout)
            alive_decision = ctx.scope_engine.evaluate_url(base_url, check_dns=check_dns)
            if alive_decision.allowed:
                alive, alive_err = _probe_host_liveness(client, alive_decision.normalized_url, stage_def.stage_id)
                if not alive:
                    unreachable_hosts.append({
                        "hostname": host_name,
                        "origin": base_url,
                        "reason": alive_err or "transport_failure",
                    })
                    open_words = [word for word in words if not task_ledger.is_terminal(host_task_key, word)]
                    task_ledger.mark_pending_if_open(
                        host_task_key, open_words, reason="host unavailable before path scan"
                    )
                    pending_tasks.extend({"hostname": host_name, "path": word} for word in open_words)
                    host_failures.append({
                        "hostname": host_name,
                        "reason": "host_unavailable_before_path_scan",
                        "paths_pending_for_resume": len(open_words),
                    })
                    info_notes.append(
                        f"{host_name}: host did not respond ({alive_err}); recorded as an unreachable coverage gap and not probed"
                    )
                    emit_progress(
                        min(95, 5 + int(host_index * 90 / max(1, len(hosts)))),
                        f"Host {host_index}/{len(hosts)} {host_name}: unreachable, skipping",
                        completed_candidates,
                        planned_candidates,
                    )
                    continue

        if use_external_active:
            katana_timeout = max(1, int(timeouts.get("katana_sec", min(dir_scan_timeout, 120))))
            emit_progress(host_progress, f"Host {host_index}/{len(hosts)} {host_name}: Katana running (budget {katana_timeout}s)", completed_candidates, planned_candidates)
            katana_hits, katana_err = _run_katana(
                base_url,
                proxy_url=proxy_url,
                scope_engine=ctx.scope_engine,
                coverage=ctx.coverage,
                stage_id=stage_def.stage_id,
                check_dns=check_dns,
                max_threads=max_concurrency,
                timeout_sec=katana_timeout,
                governor=ctx.resource_governor,
            )
            if katana_hits:
                tools_used.add("katana")
                raw_hits.extend(katana_hits)
            if katana_err:
                ctx.coverage.record_skipped_check(stage_def.stage_id, "katana", katana_err)
            emit_progress(host_progress, f"Host {host_index}/{len(hosts)} {host_name}: Katana finished ({len(katana_hits)} URL(s))", completed_candidates, planned_candidates)

        # Deduplicate only completed Stage 09 tasks. A URL discovered by a passive
        # or crawler source is not proof that this wordlist task was actively tested.
        deduped_words: list[str] = []
        for word in words:
            prior_state = task_ledger.state(host_task_key, word)
            if prior_state in {"completed", "failed"}:
                if prior_state == "completed":
                    tested_count += 1
                else:
                    skipped_count += 1
                completed_candidates += 1
                continue
            deduped_words.append(word)

        host_words = deduped_words
        processed_candidates += len(host_words)
        emit_progress(
            host_progress,
            f"Host {host_index}/{len(hosts)} {host_name}: starting {len(host_words)} path check(s)",
            completed_candidates,
            planned_candidates,
        )
        if not host_words:
            emit_progress(
                min(95, 5 + int(host_index * 90 / max(1, len(hosts)))),
                f"Host {host_index}/{len(hosts)} {host_name}: no new paths after deduplication",
                completed_candidates,
                planned_candidates,
            )
            continue

        ferox_completed = False
        if use_external_active:
            ferox_timeout = max(1, int(timeouts.get("feroxbuster_sec", dir_scan_timeout)))
            emit_progress(host_progress, f"Host {host_index}/{len(hosts)} {host_name}: Feroxbuster running on {len(host_words)} path(s) (budget {ferox_timeout}s)", completed_candidates, planned_candidates)
            ferox_hits, ferox_err = _run_feroxbuster(
                base_url,
                host_words,
                workspace=ctx.workspace,
                proxy_url=proxy_url,
                scope_engine=ctx.scope_engine,
                coverage=ctx.coverage,
                stage_id=stage_def.stage_id,
                check_dns=check_dns,
                max_threads=max_concurrency,
                timeout_sec=ferox_timeout,
                governor=ctx.resource_governor,
                on_hit=lambda hit: _persist_directory_tool_hit(
                    ctx.workspace, ctx.workspace.scan_id, hit
                ),
            )
            if not ferox_err:
                ferox_completed = True
                tools_used.add("feroxbuster")
                raw_hits.extend(ferox_hits)
                tested_count += len(host_words)
                for completed_word in host_words:
                    task_ledger.mark(host_task_key, completed_word, "in_progress",
                                     reason="Feroxbuster completed configured wordlist")
            else:
                if ferox_hits:
                    tools_used.add("feroxbuster")
                    raw_hits.extend(ferox_hits)
                partial_reasons.append(f"{host_name}: {ferox_err}")
                ctx.coverage.record_skipped_check(stage_def.stage_id, "feroxbuster", ferox_err)

        if ferox_completed:
            completed_candidates += len(host_words)
            emit_progress(
                min(95, 5 + int(host_index * 90 / max(1, len(hosts)))),
                f"Host {host_index}/{len(hosts)} {host_name}: Feroxbuster completed ({len(ferox_hits)} finding(s))",
                completed_candidates,
                planned_candidates,
            )
            continue

        use_ffuf_host = use_ffuf
        if use_ffuf_host:
            ffuf_timeout = max(1, dir_scan_timeout)
            emit_progress(host_progress, f"Host {host_index}/{len(hosts)} {host_name}: FFUF running on {len(host_words)} path(s) (budget {ffuf_timeout}s)", completed_candidates, planned_candidates)
            ffuf_hits, skipped, ffuf_error = _run_ffuf(
                base_url,
                host_words,
                workspace=ctx.workspace,
                scope_engine=ctx.scope_engine,
                coverage=ctx.coverage,
                stage_id=stage_def.stage_id,
                check_dns=check_dns,
                max_threads=max_concurrency,
                timeout_sec=ffuf_timeout,
                governor=ctx.resource_governor,
                on_hit=lambda hit: _persist_directory_tool_hit(
                    ctx.workspace, ctx.workspace.scan_id, hit
                ),
            )
            if ffuf_hits:
                tools_used.add("ffuf")
                raw_hits.extend(ffuf_hits)
            skipped_count += skipped
            if ffuf_error:
                info_notes.append(f"FFUF fallback: {ffuf_error}")
                # A failed optional external fuzzer must not discard this host's
                # eligible wordlist. Fall back to the scoped HTTP prober below.
                use_ffuf_host = False
            else:
                tools_used.add("ffuf")
                tested_count += max(0, len(host_words) - skipped)
                for completed_word in host_words:
                    task_ledger.mark(host_task_key, completed_word, "in_progress",
                                     reason="FFUF completed configured wordlist")
        if not use_ffuf_host:
            emit_progress(
                host_progress,
                f"Host {host_index}/{len(hosts)} {host_name}: checking soft-404 baseline",
                completed_candidates,
                planned_candidates,
            )
            client.timeout = (directory_connect_timeout, directory_read_timeout)
            baseline = _probe_soft_404_baseline(
                client,
                base_url,
                stage_def.stage_id,
                lambda u: ctx.scope_engine.evaluate_url(u, check_dns=check_dns),
            )
            if baseline is not None:
                info_notes.append(
                    f"{base_url}: catch-all/soft-404 behaviour detected (random path returned HTTP "
                    f"{baseline['status']}); matching responses were ignored"
                )
            for word_index, word in enumerate(host_words):
                # Per-operation timeout is retained; no stage/host deadline truncates work.
                client.timeout = (directory_connect_timeout, directory_read_timeout)
                completed_candidates += 1
                candidate = urljoin(base_url.rstrip("/") + "/", word)
                emit_progress(
                    min(94, 5 + int(completed_candidates * 90 / max(1, planned_candidates))),
                    f"Host {host_index}/{len(hosts)} {host_name}: probing path {word_index + 1}/{len(host_words)} ({word})",
                    completed_candidates,
                    planned_candidates,
                )
                decision = ctx.scope_engine.evaluate_url(
                    candidate,
                    check_dns=check_dns,
                )
                if not decision.allowed:
                    if _is_recoverable_scope_resolution_failure(decision.reason):
                        task_ledger.mark(host_task_key, word, "pending", reason=decision.reason)
                        pending_tasks.append({"hostname": host_name, "path": word})
                        partial_reasons.append(f"{host_name}/{word}: DNS resolution unavailable; task retained for resume")
                    else:
                        task_ledger.mark(host_task_key, word, "failed", reason=decision.reason)
                        skipped_count += 1
                        completed_candidates += 1
                    continue
                try:
                    try:
                        # Redirects are findings, not something to chase (SSO/login hops
                        # leave scope and would otherwise be miscounted as failures).
                        response = client.get(
                            decision.normalized_url,
                            stage_id=stage_def.stage_id,
                            allow_redirects=False,
                        )
                    except requests.RequestException as first_exc:
                        if not _is_host_transport_failure(first_exc) and not isinstance(
                            first_exc, requests.exceptions.ChunkedEncodingError
                        ):
                            raise
                        # One quick retry: WAF resets / rate-limit drops are usually transient.
                        time.sleep(0.3)
                        response = client.get(
                            decision.normalized_url,
                            stage_id=stage_def.stage_id,
                            allow_redirects=False,
                        )
                except ResourceLimitExceeded as exc:
                    remaining_for_host = len(host_words) - word_index
                    pending_words = host_words[word_index:]
                    task_ledger.mark_pending_if_open(
                        host_task_key, pending_words, reason=f"resource governor: {exc}"
                    )
                    pending_tasks.extend({"hostname": host_name, "path": pending_word} for pending_word in pending_words)
                    for later_host in hosts[host_index:]:
                        later_name = str(later_host.get("hostname") or urlsplit(str(later_host.get("url") or "")).hostname or "unknown")
                        later_url = str(later_host.get("url") or "")
                        if not later_url:
                            later_host_name = str(later_host.get("hostname", "")).strip().lower().rstrip(".")
                            later_host_name = (
                                f"[{later_host_name}]"
                                if ":" in later_host_name and not later_host_name.startswith("[")
                                else later_host_name
                            )
                            default_port = 443 if seed_scheme == "https" else 80
                            later_authority = (
                                later_host_name if seed_port == default_port
                                else f"{later_host_name}:{seed_port}"
                            )
                            later_url = f"{seed_scheme}://{later_authority}/"
                        later_parsed = urlsplit(later_url)
                        later_key = (
                            f"{later_parsed.scheme.lower()}://{later_parsed.netloc.lower()}"
                            if later_parsed.scheme and later_parsed.netloc else later_name
                        )
                        later_words = [item for item in words if not task_ledger.is_terminal(later_key, item)]
                        task_ledger.mark_pending_if_open(
                            later_key, later_words, reason="earlier host exhausted a resource safeguard"
                        )
                        pending_tasks.extend({"hostname": later_name, "path": item} for item in later_words)
                    partial_reasons.append(
                        f"Directory probing stopped by scan-wide resource governor: {exc}"
                    )
                    ctx.coverage.record_skipped_check(
                        stage_def.stage_id, "http_resource_budget", str(exc)
                    )
                    stop_all_hosts = True
                    work_truncated = True
                    break
                except ScopeViolationError as exc:
                    if _is_recoverable_scope_resolution_failure(str(exc)):
                        task_ledger.mark(host_task_key, word, "pending", reason=str(exc))
                        pending_tasks.append({"hostname": host_name, "path": word})
                        partial_reasons.append(f"{host_name}/{word}: DNS resolution unavailable; task retained for resume")
                    else:
                        task_ledger.mark(host_task_key, word, "failed", reason=str(exc))
                        skipped_count += 1
                        completed_candidates += 1
                    continue
                except requests.RequestException as exc:
                    task_ledger.mark(host_task_key, word, "failed", reason=type(exc).__name__)
                    tested_count += 1
                    request_failures += 1
                    failure_types[type(exc).__name__] = failure_types.get(type(exc).__name__, 0) + 1
                    ctx.coverage.record_request_failure(
                        stage_def.stage_id,
                        decision.normalized_url,
                        type(exc).__name__,
                    )
                    if _is_host_transport_failure(exc):
                        consecutive_transport_failures += 1
                        if consecutive_transport_failures >= host_failure_threshold:
                            remaining_for_host = len(host_words) - word_index - 1
                            remaining_words = host_words[word_index + 1:]
                            task_ledger.mark_pending_if_open(
                                host_task_key, remaining_words, reason="host transport circuit opened"
                            )
                            pending_tasks.extend({"hostname": host_name, "path": pending_word} for pending_word in remaining_words)
                            host_failures.append({
                                "hostname": host_name,
                                "reason": "consecutive_transport_failures",
                                "failure_count": consecutive_transport_failures,
                                "paths_pending_for_resume": max(0, remaining_for_host),
                            })
                            partial_reasons.append(
                                f"{host_name}: stopped after {consecutive_transport_failures} consecutive connection/read timeouts; remaining paths retained for resume"
                            )
                            ctx.coverage.record_skipped_check(
                                stage_def.stage_id, f"directory_host_unavailable:{host_name}",
                                f"host circuit opened after {consecutive_transport_failures} consecutive transport failures; pending paths retained"
                            )
                            break
                    continue

                tested_count += 1
                consecutive_transport_failures = 0
                task_ledger.mark(
                    host_task_key, word, "in_progress", status_code=response.status_code,
                    reason="scoped HTTP probe completed",
                )
                ctx.coverage.record_target_tested(
                    stage_def.stage_id,
                    decision.normalized_url,
                    status_code=response.status_code,
                )
                if _is_soft_404(baseline, response.status_code, response.content):
                    continue
                if response.status_code in INTERESTING_STATUS_CODES:
                    raw_hits.append({
                        "url": decision.normalized_url,
                        "status_code": response.status_code,
                        "content_length": len(response.content or b""),
                        "content_type": response.headers.get("Content-Type", ""),
                        "source": "scoped_http_dir_probe",
                    })

        emit_progress(
            min(95, 5 + int(host_index * 90 / max(1, len(hosts)))),
            f"Directory discovery completed host {host_index}/{len(hosts)}",
            host_index,
            len(hosts),
        )
        if stop_all_hosts:
            break

    for hit in raw_hits:
        ep = normalizer.normalize(
            hit["url"],
            method="GET",
            source=hit["source"],
            stage_id=stage_def.stage_id,
            status_code=hit["status_code"],
            content_type=hit.get("content_type", ""),
            reachable=True if hit["status_code"] is not None else None,
            evidence_ref="discovery/directories.json",
        )
        if ep is None:
            skipped_count += 1
            continue
        inventory.upsert_endpoint(ep)
        if ep.url in seen_urls:
            # Same URL from several tools: keep the entry, but prefer one that has a verified status.
            for existing in discovered_paths:
                if existing["url"] != ep.url:
                    continue
                sources = existing.setdefault("sources", [existing.get("source", "unknown")])
                if hit["source"] not in sources:
                    sources.append(hit["source"])
                if existing["status_code"] is None and hit["status_code"] is not None:
                    existing["status_code"] = hit["status_code"]
                    existing["content_length"] = hit.get("content_length", 0)
                    existing["content_type"] = hit.get("content_type", "")
                    existing["source"] = hit["source"]
                break
        if ep.url not in seen_urls:
            seen_urls.add(ep.url)
            discovered_paths.append({
                "endpoint_id": ep.endpoint_id,
                "url": ep.url,
                "path": ep.path,
                "status_code": hit["status_code"],
                "content_length": hit.get("content_length", 0),
                "content_type": hit.get("content_type", ""),
                "source": hit["source"],
                "sources": [hit["source"]],
            })

    if not hosts:
        partial_reasons.append("No upstream hosts were available for directory discovery")
    if not words:
        partial_reasons.append("Directory wordlist is empty; no path targets were tested")

    if not ffuf_available:
        ctx.coverage.record_skipped_check(
            stage_def.stage_id,
            "ffuf",
            "ffuf binary not installed; fell back to bounded scoped HTTP directory probe",
        )
    elif not egress_enforced:
        # Intentional security fallback: scoped Python probes remain active.
        pass
    elif any(
        _is_loopback_host(
            (urlsplit(str(entry.get("url", ""))).hostname or str(entry.get("hostname", ""))).strip()
        )
        for entry in hosts
    ):
        ctx.coverage.record_skipped_check(
            stage_def.stage_id,
            "ffuf",
            "Skipped external fuzzer for loopback target; used scoped HTTP probes",
        )

    pre_convergence_paths = list(discovered_paths)

    def _is_fuzzable_directory(url: str) -> bool:
        # Only directory-like URLs make sense as recursion bases; fuzzing under a file
        # (e.g. /.well-known/x/.env.example/FUZZ) just manufactures junk work.
        last = (urlsplit(url).path or "/").rstrip("/").rsplit("/", 1)[-1]
        return "." not in last or last.startswith(".well-known")

    baseline = []
    for path_record in discovered_paths:
        if not _is_fuzzable_directory(str(path_record.get("url") or "")):
            continue
        item = make_item("directory", {"url": path_record.get("url"),
                                        "status": path_record.get("status_code"),
                                        "source": path_record.get("source", "directory_baseline")})
        if item is not None:
            baseline.append((str(path_record.get("source") or "directory_baseline"), item))
    convergence, cumulative = ctx.run_stage_convergence(
        stage=stage_def.stage_id, kind="directory", baseline=baseline,
        followup_tools=("ffuf", "dirsearch", "feroxbuster", "gau", "waybackurls"),
        baseline_failure="; ".join(partial_reasons),
    )
    canonical_paths: list[dict[str, Any]] = []
    for record in cumulative.snapshot()["items"]:
        data = dict(record.get("data") or {})
        url = str(data.get("url") or record.get("identity") or "")
        if not url:
            continue
        source_rows = record.get("sources") or []
        source_names = list(dict.fromkeys(
            str(row.get("tool")) for row in source_rows
            if isinstance(row, dict) and row.get("tool")
        ))
        last_source = source_rows[-1] if source_rows and isinstance(source_rows[-1], dict) else {}
        source = str(last_source.get("tool") or data.get("source") or "convergence")
        if source not in source_names:
            source_names.append(source)
        decision_ep = normalizer.normalize(
            url, method="GET", source=source, stage_id=stage_def.stage_id,
            status_code=data.get("status"), evidence_ref="discovery/directories.json",
        )
        if decision_ep is None:
            continue
        inventory.upsert_endpoint(decision_ep)
        canonical_paths.append({
            "endpoint_id": decision_ep.endpoint_id, "url": decision_ep.url, "path": decision_ep.path,
            "status_code": data.get("status"), "content_length": data.get("content_length", 0),
            "content_type": data.get("content_type", ""), "source": source,
            "sources": source_names,
        })
    canonical_by_url = {row["url"]: row for row in canonical_paths}
    for prior_row in pre_convergence_paths:
        prior_url = prior_row.get("url")
        if not prior_url:
            continue
        canonical_row = canonical_by_url.get(prior_url)
        if canonical_row is None:
            canonical_paths.append(prior_row)
            canonical_by_url[prior_url] = prior_row
            continue
        sources = canonical_row.setdefault("sources", [canonical_row.get("source", "unknown")])
        for source_name in prior_row.get("sources", [prior_row.get("source", "unknown")]):
            if source_name and source_name not in sources:
                sources.append(source_name)
        if canonical_row.get("status_code") is None and prior_row.get("status_code") is not None:
            canonical_row.update({
                "status_code": prior_row.get("status_code"),
                "content_length": prior_row.get("content_length", 0),
                "content_type": prior_row.get("content_type", ""),
                "source": prior_row.get("source", canonical_row.get("source")),
            })
    discovered_paths = canonical_paths
    # URL-only crawler output is inventory until a scoped HEAD confirms it.
    # Verify every URL-only discovery record; each HEAD operation has its own timeout.
    verified_count = 0
    for record in discovered_paths:
        if record.get("status_code") is not None:
            record.setdefault("verified", True)
            continue
        verified_count += 1
        try:
            response = client.request("HEAD", str(record["url"]), stage_id=stage_def.stage_id,
                                      allow_redirects=False)
            record["status_code"] = int(response.status_code)
            record["content_type"] = response.headers.get("content-type", "")
            try:
                record["content_length"] = int(response.headers.get("content-length", 0) or 0)
            except (TypeError, ValueError):
                record["content_length"] = 0
            record["verified"] = True
        except (ScopeViolationError, requests.RequestException, ResourceLimitExceeded, ValueError, PermissionError):
            record["verified"] = False
            host = str(urlsplit(str(record.get("url") or "")).hostname or "unknown")
            path = str(urlsplit(str(record.get("url") or "")).path or "/")
            pending_tasks.append({"hostname": host, "path": path})
            partial_reasons.append(f"{record.get('url')}: URL verification remains pending")
    tools_used.update(str(p.get("source")) for p in discovered_paths if p.get("source"))
    if convergence.state == "budget_exhausted":
        partial_reasons.append(f"Directory convergence stopped before exhaustion: {convergence.reason}")
    elif convergence.state != "converged":
        partial_reasons.append(f"Convergence {convergence.state}: {convergence.reason}")

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scan_id": ctx.workspace.scan_id,
        "stage_id": stage_def.stage_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "wordlist_size": len(words),
        "wordlist_coverage": wordlist_stats,
        "tools_used": sorted(tools_used),
        "request_failures": request_failures,
        "host_failures": host_failures,
        "host_failure_threshold": host_failure_threshold,
        "bounded_partial": bool(host_failures) and not work_truncated,
        "targets_tested": tested_count,
        "targets_skipped": skipped_count,
        "paths": discovered_paths,
        "canonical_findings": classify_all(cumulative.snapshot()["items"], "directory_discovery"),
        "convergence": convergence.to_dict(),
        "notes": partial_reasons,
        "info_notes": info_notes,
        "unreachable_hosts": unreachable_hosts,
        "pending_tasks": pending_tasks,
        "pending_followup_tasks": convergence.unfinished,
        "task_ledger_path": DirectoryTaskLedger.RELATIVE_PATH,
        "task_ledger": task_ledger.summary(),
        "resume_policy": "retry pending/failed/interrupted tasks; reuse committed tasks under the same scan and scope fingerprint",
    }
    from security_analyzer.core.stage_quality import attach_quality, build_directory_quality  # stage-quality hook
    attach_quality(payload, build_directory_quality)  # stage-quality hook
    ctx.workspace.write_json_atomic("discovery/directories.json", payload)
    # Only now are this attempt's successful tasks terminal: the evidence artifact
    # containing their results is durable. A crash before this point replays them.
    task_ledger.commit_successful()
    task_ledger_summary = task_ledger.summary()
    payload["task_ledger"] = task_ledger_summary
    ctx.workspace.write_json_atomic("discovery/directories.json", payload)
    task_ledger.close()
    resumable_work = bool(
        pending_tasks or convergence.unfinished
        or task_ledger_summary.get("pending", 0)
        or task_ledger_summary.get("failed", 0)
        or task_ledger_summary.get("in_progress", 0)
    )
    inventory.save(stage_id=stage_def.stage_id)

    # A Python fallback is useful coverage, but it does not make the optional
    # FFUF capability available. Keep the stage PARTIAL so reports disclose the
    # missing scanner rather than presenting the stage as fully complete.
    status = (
        StageStatus.PARTIAL
        if partial_reasons or pending_tasks or request_failures or tested_count == 0
        else StageStatus.SUCCESS
    )
    emit_progress(
        100,
        f"Directory discovery finished: {len(discovered_paths)} in-scope path(s) across {len(hosts)} host(s)",
        planned_candidates,
        planned_candidates,
    )
    return StageResult(
        stage_id=stage_def.stage_id,
        status=status,
        summary=(
            f"Discovered {len(discovered_paths)} in-scope path(s) across {len(hosts)} host(s)"
            + (
                f" | PARTIAL because: {'; '.join(partial_reasons)[:600]}"
                if status == StageStatus.PARTIAL and partial_reasons else ""
            )
            + (
                f" | request_failures={request_failures} by type: {dict(failure_types)}"
                if request_failures else ""
            )
        ),
        artifacts=["discovery/directories.json", "inventory/unified_endpoints.json", "inventory/contributions/directory_discovery.json"],
        reusable_partial=(
            status == StageStatus.PARTIAL
            and resumable_work
        ),
        metrics={
            "targets_total": tested_count + skipped_count,
            "hosts_unreachable": len(unreachable_hosts),
            "targets_tested": tested_count,
            "targets_skipped": skipped_count,
            "request_failures": request_failures,
            "host_failures": len(host_failures),
        },
    )
