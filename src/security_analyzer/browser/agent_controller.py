"""Agent-facing controller coordinating isolated, scope-locked browser sessions."""
from __future__ import annotations

import hashlib
import logging
import threading
from pathlib import Path
from typing import Any

import yaml

from security_analyzer.browser.session_manager import BrowserSessionManager


class AgentBrowserController:
    """Owns browser sessions for a single scan context; never widens scope."""
    def __init__(self, context: dict[str, Any], scope_engine: Any) -> None:
        self.context = context
        self.scope_engine = scope_engine
        self.workspace = context.get("workspace")
        if self.workspace is None:
            raise RuntimeError("Agent browser requires an active RIFTAVYR workspace")
        self._sessions: dict[str, BrowserSessionManager] = context.setdefault("_riftavyr_browser_sessions", {})
        self._lock = context.setdefault("_riftavyr_browser_sessions_lock", threading.RLock())
        self._condition = context.setdefault("_riftavyr_browser_sessions_condition", threading.Condition(self._lock))

    @staticmethod
    def _key(agent_id: str, identity_id: str = "anonymous") -> str:
        return hashlib.sha256(f"{agent_id}\0{identity_id}".encode()).hexdigest()[:24]

    def get_or_start(self, agent_id: str, target: str, identity_id: str = "anonymous") -> BrowserSessionManager:
        key = self._key(agent_id, identity_id)
        with self._lock:
            session = self._sessions.get(key)
            if session and not session.closed:
                return session
            if session and session.closed:
                self._sessions.pop(key, None)
                self._condition.notify_all()
            config = dict(self.context.get("browser_config") or {})
            loaded: dict = {}
            settings_path = Path(self.workspace.project_root) / "config" / "settings.yaml"
            mode = self.context.get("assessment_mode")
            if mode is None:
                from security_analyzer.core.config_validation import load_assessment_mode
                mode = load_assessment_mode(settings_path if settings_path.is_file() else None)
            if mode not in {"active", "inactive"}:
                raise ValueError("assessment.mode must be 'active' or 'inactive'")
            safe_mode = mode == "active"
            config["assessment_mode"] = mode
            config["allow_state_changing_requests"] = not safe_mode
            config["allow_websocket"] = not safe_mode
            config["block_destructive_get"] = safe_mode
            if settings_path.is_file():
                settings = yaml.safe_load(settings_path.read_text(encoding="utf-8")) or {}
                if isinstance(settings, dict) and isinstance(settings.get("browser"), dict):
                    loaded = settings["browser"]
            if not loaded:
                config_path = Path(self.workspace.project_root) / "config" / "browser.yaml"
                if config_path.is_file():
                    loaded = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
            if loaded:
                if not isinstance(loaded, dict):
                    raise ValueError("browser configuration must be a mapping")
                # The root settings own limits; browser.yaml owns browser-specific
                # proxy configuration, matching `http_probing`'s merge behavior.
                if "proxy" in loaded:
                    config["proxy"] = loaded["proxy"]
                for key in ("agent_operation_timeout_sec",):
                    if key in loaded and key not in config:
                        config[key] = loaded[key]
            # These values are concurrency safeguards, not coverage quotas. Wait
            # for a slot instead of rejecting a configured agent/identity task.
            max_sessions = max(1, int(config.get("max_agent_browser_sessions", 5)))
            max_per_agent = max(1, int(config.get("max_agent_browser_sessions_per_agent", 2)))
            while True:
                agent_sessions = [item for item in self._sessions.values() if item.agent_id == str(agent_id)]
                if len(self._sessions) < max_sessions and len(agent_sessions) < max_per_agent:
                    break
                self._condition.wait(timeout=0.25)
            proxy_server = self.context.get("browser_proxy_server")
            proxy_cfg = config.get("proxy") or {}
            if not proxy_server and isinstance(proxy_cfg, dict) and proxy_cfg.get("enabled"):
                from security_analyzer.integrations.proxy.config import ProxyConfig
                proxy_settings = ProxyConfig.from_env()
                if proxy_settings.use_burp():
                    proxy_server = str(proxy_cfg.get("listener") or proxy_settings.burp_listener)
            auth_headers, auth_origins, session_storage, storage_state = {}, set(), {}, None
            auth_manager = self.context.get("auth_manager")
            if identity_id != "anonymous":
                if auth_manager is None or identity_id not in auth_manager.list_identities():
                    raise PermissionError("Requested browser identity is not configured for this scan")
                from types import SimpleNamespace

                from security_analyzer.browser.application_crawler import _identity_browser_settings
                identity_context = auth_manager.get_context(identity_id)
                profile = auth_manager.profiles.get(identity_id)
                auth_ctx = SimpleNamespace(target=target, scope_engine=self.scope_engine)
                auth_headers, auth_origins, session_storage, storage_state = _identity_browser_settings(
                    auth_ctx, identity_id, identity_context, profile, check_dns=True
                )
                if not auth_origins:
                    raise PermissionError("Identity has no valid in-scope browser origin")
            session = BrowserSessionManager(scope_engine=self.scope_engine, workspace=self.workspace,
                target=target, agent_id=agent_id, identity_id=identity_id, browser_config=config,
                resource_governor=self.context.get("resource_governor"), proxy_server=proxy_server,
                auth_headers=auth_headers, auth_origins=auth_origins,
                session_storage_by_origin=session_storage, storage_state=storage_state)
            try:
                session.start()
            except Exception:
                try:
                    session.close()
                except Exception:
                    logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
                raise
            self._sessions[key] = session
            return session

    def close_agent(self, agent_id: str, identity_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            keys = [key for key, session in self._sessions.items()
                    if session.agent_id == str(agent_id) and (identity_id is None or session.identity_id == identity_id)]
            sessions = [self._sessions.pop(key) for key in keys]
        for session in sessions:
            session.close()
        with self._condition:
            self._condition.notify_all()
        return {"status": "closed", "sessions_closed": len(sessions)} if sessions else {"status": "not_open"}

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            try: session.close()  # noqa: E701
            except Exception:
                logging.getLogger(__name__).debug("Suppressed non-fatal error; behaviour unchanged", exc_info=True)
        with self._condition:
            self._condition.notify_all()
