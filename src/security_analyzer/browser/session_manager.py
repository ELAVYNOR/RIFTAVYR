"""Thread-affine Playwright session lifecycle for agent browser calls."""
from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import logging
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.browser.browser_manager import ScopedBrowserManager
from security_analyzer.browser.console_monitor import ConsoleMonitor
from security_analyzer.browser.dom_inspector import DOMInspector
from security_analyzer.browser.interaction_engine import InteractionEngine
from security_analyzer.browser.network_capture import NetworkCapture, redact_url_all_query_values
from security_analyzer.browser.route_discovery import RouteDiscovery
from security_analyzer.browser.screenshot_capture import ScreenshotCapture
from security_analyzer.core.egress import policy_is_lab_only


class BrowserSessionManager:
    """One isolated browser context per scan-agent pair, confined to locked scope."""

    def __init__(self, *, scope_engine: Any, workspace: Any, target: str, agent_id: str,
                 browser_config: dict[str, Any] | None = None, resource_governor: Any = None,
                 proxy_server: str | None = None, identity_id: str = "anonymous",
                 auth_headers: dict[str, str] | None = None, auth_origins: set[str] | None = None,
                 session_storage_by_origin: dict[str, dict[str, str]] | None = None,
                 storage_state: dict[str, Any] | None = None) -> None:
        self.scope_engine, self.workspace, self.target = scope_engine, workspace, target
        self.agent_id = str(agent_id or "unknown")[:100]
        self.identity_id = str(identity_id or "anonymous")[:100]
        self.auth_headers = dict(auth_headers or {})
        self.auth_origins = set(auth_origins or ())
        self.session_storage_by_origin = dict(session_storage_by_origin or {})
        self.storage_state = storage_state
        self.config = dict(browser_config or {})
        mode = self.config.get("assessment_mode")
        if mode is None:
            from security_analyzer.core.config_validation import load_assessment_mode
            settings_path = Path(getattr(workspace, "project_root", Path.cwd())) / "config" / "settings.yaml"
            mode = load_assessment_mode(settings_path if settings_path.is_file() else None)
        if mode not in {"active", "inactive"}:
            raise ValueError("assessment.mode must be 'active' or 'inactive'")
        self.assessment_mode = mode
        self.safe_mode = mode == "active"
        # Ignore stale per-feature flags: assessment.mode is the sole authority.
        self.config["allow_state_changing_requests"] = not self.safe_mode
        self.config["allow_websocket"] = not self.safe_mode
        self.config["block_destructive_get"] = self.safe_mode
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="riftavyr-browser")
        self.lock = threading.RLock()
        self.manager = None
        self.page = None
        self.artifact_dir = f"browser/agent/{hashlib.sha256((self.agent_id + chr(0) + self.identity_id).encode()).hexdigest()[:24]}"
        self.network = NetworkCapture(workspace=workspace, relative_path=f"{self.artifact_dir}/network_exchanges.jsonl")
        self.dom = DOMInspector()
        self.interactions = InteractionEngine()
        self.console = ConsoleMonitor(workspace,
                                      relative_path=f"{self.artifact_dir}/console.json")
        self.screenshots = ScreenshotCapture(workspace,
                                             relative_dir=f"{self.artifact_dir}/screenshots")
        self.route_discovery = RouteDiscovery()
        self.closed = False
        self._proxy_recorded_ids: set[str] = set()
        self.resource_governor = resource_governor
        self.proxy_server = proxy_server

    def _submit(self, fn, *args, **kwargs):
        if self.closed:
            raise RuntimeError("Browser session is closed")
        return self.executor.submit(fn, *args, **kwargs).result(
            timeout=float(self.config.get(
                "agent_operation_timeout_sec",
                max(60, (int(self.config.get("navigation_timeout_ms", 45000)) *
                         (int(self.config.get("navigation_retries", 1)) + 1) / 1000.0) + 15),
            ))
        )

    @staticmethod
    def _validate_web_url(url: str) -> None:
        parsed = urlsplit(str(url or ""))
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ValueError("Browser navigation requires an absolute HTTP(S) URL without embedded credentials")

    def _start(self):
        self._validate_web_url(self.target)
        decision = self.scope_engine.evaluate_url(self.target, check_dns=True)
        if not decision.allowed:
            raise PermissionError(f"Browser target rejected by scope: {decision.reason}")
        self.manager = ScopedBrowserManager(
            self.scope_engine, stage_id="agent_browser", headless=bool(self.config.get("headless", True)),
            browser_type=str(self.config.get("browser_type", "chromium")),
            resource_governor=self.resource_governor, lab_mode=policy_is_lab_only(self.scope_engine.policy),
            check_dns=True, block_resource_types=list(self.config.get("block_resource_types", ["media", "font"])),
            proxy_server=self.proxy_server, auth_headers=self.auth_headers,
            auth_origins=self.auth_origins, session_storage_by_origin=self.session_storage_by_origin,
            storage_state=self.storage_state,
            allow_state_changing_requests=not self.safe_mode,
            allow_websocket=not self.safe_mode,
            block_destructive_get=self.safe_mode,
            viewport_width=int((self.config.get("viewport") or {}).get("width", 1366)),
            viewport_height=int((self.config.get("viewport") or {}).get("height", 768)),
        )
        try:
            self.manager.__enter__()
            self.page = self.manager.new_page(timeout_ms=int(self.config.get("navigation_timeout_ms", 45000)))
            self.network.attach(self.page)
            self.console.attach(self.page)
        except Exception:
            if self.manager is not None:
                try:
                    self.manager.__exit__(None, None, None)
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
                self.manager = None
            raise
        return {"status": "started", "url": redact_url_all_query_values(self.target), "agent_id": self.agent_id}

    def start(self):
        return self._submit(self._start)

    def _navigate(self, url: str):
        self._validate_web_url(url)
        from security_analyzer.utils.request_safety import is_destructive_request
        if self.safe_mode and is_destructive_request(url, method="GET"):
            raise PermissionError("Potentially state-changing GET navigation is blocked while assessment.mode is active")
        decision = self.scope_engine.evaluate_url(url, check_dns=True)
        if not decision.allowed:
            raise PermissionError(f"Navigation rejected by scope: {decision.reason}")
        timeout_ms = int(self.config.get("navigation_timeout_ms", 45000))
        retries = int(self.config.get("navigation_retries", 1))
        backoff_ms = int(self.config.get("navigation_retry_backoff_ms", 750))
        response = None
        last_error = None
        for attempt in range(retries + 1):
            try:
                response = self.page.goto(
                    decision.normalized_url,
                    wait_until="domcontentloaded",
                    timeout=timeout_ms,
                )
                last_error = None
                break
            except Exception as exc:  # noqa: BLE001
                message = str(exc).lower()
                retryable = any(token in message for token in (
                    "err_network_changed", "err_connection_reset",
                    "err_connection_closed", "timeout", "timeouterror",
                ))
                if not retryable or attempt >= retries:
                    last_error = exc
                    break
                try:
                    self.page.close()
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed non-fatal page-close error", exc_info=True)
                self.page = self.manager.new_page(timeout_ms=timeout_ms)
                self.network.attach(self.page)
                self.console.attach(self.page)
                if backoff_ms:
                    time.sleep(backoff_ms / 1000.0)
        if last_error is not None:
            raise last_error
        return {"status": "ok", "url": redact_url_all_query_values(str(self.page.url)),
                "http_status": response.status if response else None,
                "title": str(self.page.title())[:200]}

    def navigate(self, url: str): return self._submit(self._navigate, url)
    def inspect(self): return self._submit(self._inspect)
    def _persist(self, name: str, payload: Any) -> None:
        self.workspace.write_json_atomic(f"{self.artifact_dir}/{name}.json", payload)

    def _inspect(self):
        result = self.dom.inspect(self.page)
        discovered = self.route_discovery.extract_from_page(self.page, str(self.page.url))
        result["route_discovery"] = {
            "links": [redact_url_all_query_values(url) for url in discovered.get("links", [])],
            "skipped_mutating_links": [redact_url_all_query_values(url) for url in discovered.get("skipped_mutating_links", [])],
            "spa_routes": [redact_url_all_query_values(url) for url in discovered.get("spa_routes", [])],
            "forms": [{"action_url": redact_url_all_query_values(form.action_url), "method": form.method,
                       "input_names": form.input_names, "is_potentially_mutating": form.is_potentially_mutating}
                      for form in discovered.get("forms", [])],
        }
        self._persist("dom", result)
        return result
    def interact(self, action: str, selector: str = "", value: str = ""):
        return self._submit(
            self.interactions.execute, self.page, action, selector, value,
            safe_mode=self.safe_mode,
        )
    def dom_canary(self, marker: str): return self._submit(self._dom_canary, marker)
    def _dom_canary(self, marker: str):
        result = self.dom.run_inert_hash_canary(self.page, marker)
        self._persist("dom_xss_canary", result)
        return result
    def storage(self): return self._submit(self._storage)
    def _storage(self):
        result = self.dom.inspect_storage(self.page)
        self._persist("storage_metadata", result)
        return result
    def network(self): return self._submit(self._network)
    def _network(self):
        exchanges = []
        for exchange in self.network.exchanges():
            row = exchange.to_dict()
            row["url"] = redact_url_all_query_values(str(row.get("url") or ""))
            row["sanitized_url"] = redact_url_all_query_values(str(row.get("sanitized_url") or ""))
            exchanges.append(row)
        websockets = self.network.websockets()
        for item in websockets:
            item["url"] = redact_url_all_query_values(str(item.get("url") or ""))
        result = {"http_exchanges": exchanges, "websockets": websockets}
        result["proxy_correlation"] = self._record_proxy_metadata(exchanges)
        self._persist("network", result)
        return result

    def _record_proxy_metadata(self, exchanges: list[dict[str, Any]]) -> dict[str, Any]:
        """Publish privacy-minimized browser exchange metadata to RIFTAVYR proxy history."""
        from urllib.parse import urlsplit

        from security_analyzer.integrations.factory import build_proxy_service
        service = build_proxy_service(self.workspace)
        recorded = 0
        error = None
        try:
            try:
                asyncio.run(service.connect())
            except Exception as exc:  # noqa: BLE001
                # Native history recording is local and does not require Burp
                # connectivity; preserve it even when the optional bridge is down.
                error = type(exc).__name__
            for row in exchanges:
                request_id = str(row.get("exchange_id") or "")
                if not request_id or request_id in self._proxy_recorded_ids:
                    continue
                url = str(row.get("sanitized_url") or row.get("url") or "")
                parsed = urlsplit(url)
                service.record_browser_exchange(
                    request_id=request_id, host=parsed.hostname,
                    status_code=row.get("status_code"), url=url,
                    method=str(row.get("method") or "GET"),
                )
                self._proxy_recorded_ids.add(request_id)
                recorded += 1
        except Exception as exc:  # noqa: BLE001
            error = error or type(exc).__name__
        finally:
            try:
                asyncio.run(service.close())
            except Exception:
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
        return {"recorded_new_exchanges": recorded,
                "provider": getattr(service, "configured_provider", "unknown"),
                "error": error}
    def screenshot(self):
        return self._submit(self.screenshots.capture, self.page, str(self.page.url))
    def console_events(self): return self._submit(self._console_events)
    def _console_events(self):
        result = [x.to_dict() for x in self.console._events[-200:]]
        self.console.save(stage_id="agent_browser")
        return result

    def _close(self):
        try:
            if self.manager is not None:
                self.manager.__exit__(None, None, None)
        finally:
            self.manager = None
            self.page = None

    def close(self):
        if self.closed: return {"status": "closed"}  # noqa: E701
        try:
            if self.executor:
                self.executor.submit(self._close).result(timeout=15)
        finally:
            self.closed = True
            self.executor.shutdown(wait=True, cancel_futures=True)
        return {"status": "closed"}
