"""Allowlisted Playwright interactions; no arbitrary JavaScript or form submission."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from security_analyzer.utils.request_safety import is_destructive_request

_SELECTOR_RE = re.compile(r"^(?:#[A-Za-z][\w-]{0,80}|\.[A-Za-z][\w-]{0,80}|\[name=['\"][A-Za-z0-9_.:-]{1,80}['\"]\]|\[data-testid=['\"][A-Za-z0-9_.:-]{1,80}['\"]\]|text=[^\r\n]{1,100}|role=[a-z-]+\[name=['\"][^\r\n]{1,100}['\"]\])$")

class InteractionEngine:
    """Perform constrained form preparation and navigation-safe element interactions."""

    @staticmethod
    def validate_selector(selector: str) -> str:
        if not isinstance(selector, str) or len(selector) > 180 or not _SELECTOR_RE.fullmatch(selector.strip()):
            raise ValueError("Selector rejected; use a simple id, class, name, data-testid, text or role selector")
        return selector.strip()

    def execute(
        self, page: Any, action: str, selector: str = "", value: str = "", *,
        safe_mode: bool = True,
    ) -> dict[str, Any]:
        """Execute a constrained browser action under the authoritative assessment mode.

        Safe mode blocks form submission and potentially state-changing clicks. In
        inactive mode those interactions are available, but arbitrary JavaScript,
        non-web navigation, and out-of-scope requests remain unavailable.
        """
        action = str(action or "").lower()
        if action == "wait":
            page.wait_for_load_state("domcontentloaded", timeout=10000)
            return {"status": "ok", "action": action}
        if action == "back":
            page.go_back(wait_until="domcontentloaded", timeout=10000)
            return {"status": "ok", "action": action}
        if action == "forward":
            page.go_forward(wait_until="domcontentloaded", timeout=10000)
            return {"status": "ok", "action": action}
        if action == "submit":
            if safe_mode:
                raise PermissionError("Form submission is blocked while assessment.mode is active")
            selector = self.validate_selector(selector)
            locator = page.locator(selector).first
            tag = str(locator.evaluate("el => el.tagName.toLowerCase()"))
            if tag == "form":
                locator.evaluate(
                    "form => { if (!(form instanceof HTMLFormElement)) throw new Error('not a form'); form.requestSubmit(); }"
                )
            elif tag in {"button", "input"}:
                input_type = str(locator.get_attribute("type") or "").lower()
                if tag == "button" and input_type not in {"", "submit"}:
                    raise PermissionError("submit requires a form or submit control")
                if tag == "input" and input_type != "submit":
                    raise PermissionError("submit requires a form or submit control")
                locator.click(timeout=5000)
            else:
                raise PermissionError("submit requires a form or submit control")
            return {"status": "ok", "action": action, "selector": selector, "submitted": True}
        selector = self.validate_selector(selector)
        locator = page.locator(selector).first
        if action == "fill":
            if len(value) > 2048:
                raise ValueError("Input value exceeds 2048 characters")
            locator.fill(value, timeout=5000)
            return {"status": "ok", "action": action, "selector": selector, "value_written": True}
        if action == "select":
            if len(value) > 256:
                raise ValueError("Select value exceeds 256 characters")
            locator.select_option(value=value, timeout=5000)
            return {"status": "ok", "action": action, "selector": selector, "value_written": True}
        if action == "click":
            tag = str(locator.evaluate("el => el.tagName.toLowerCase()"))
            role = str(locator.get_attribute("role") or "").lower()
            expanded = locator.get_attribute("aria-expanded")
            href = locator.get_attribute("href")
            label = str(locator.inner_text(timeout=2000) or "")[:120]
            if tag == "a" and href:
                parsed = urlsplit(str(href))
                if parsed.scheme not in {"", "http", "https"}:
                    raise PermissionError("Non-web navigation is blocked")
                if safe_mode and is_destructive_request(str(href), method="GET", label_hint=label):
                    raise PermissionError("Potentially state-changing navigation is blocked while assessment.mode is active")
            elif safe_mode and not (
                tag == "button" and (expanded in {"true", "false"} or role in {"tab", "menuitem"})
            ):
                raise PermissionError("Only safe links and explicitly disclosed tabs/menus can be clicked while assessment.mode is active")
            elif not safe_mode and tag not in {"button", "input", "select", "div", "span", "a"}:
                raise PermissionError("Unsupported interactive element")
            locator.click(timeout=5000)
            return {"status": "ok", "action": action, "selector": selector}
        if action in {"check", "uncheck"}:
            input_type = str(locator.get_attribute("type") or "").lower()
            if input_type not in {"checkbox", "radio"}:
                raise PermissionError("Only checkbox/radio state can be changed")
            (locator.check if action == "check" else locator.uncheck)(timeout=5000)
            return {"status": "ok", "action": action, "selector": selector, "submitted": False}
        raise ValueError("Unsupported browser interaction")
