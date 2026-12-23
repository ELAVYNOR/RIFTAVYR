"""Bounded, secret-aware DOM and client-framework inspection."""
from __future__ import annotations

from typing import Any

from security_analyzer.browser.network_capture import redact_url_all_query_values

_DOM_SNAPSHOT = r"""() => {
 const clean = (v, _n) => String(v || '').replace(/[\r\n\t]+/g,' ');
 const sensitive = /password|token|secret|auth|session|cookie|email|phone|mobile|address|ssn|credit|card/i;
 const inputs = Array.from(document.querySelectorAll('input,textarea,select')).map(e => ({
   tag:e.tagName.toLowerCase(), type:clean(e.getAttribute('type'),32), name:sensitive.test(e.name||'')?'[SENSITIVE_NAME]':clean(e.name,100),
   id:sensitive.test(e.id||'')?'[SENSITIVE_ID]':clean(e.id,100), required:!!e.required, disabled:!!e.disabled,
   autocomplete:clean(e.autocomplete,60), options:e.tagName==='SELECT'?e.options.length:undefined
 }));
 const forms = Array.from(document.forms).map(f => ({
   action:clean(f.action,500), method:clean(f.method||'GET',12).toUpperCase(),
   inputs:Array.from(f.querySelectorAll('input[name],textarea[name],select[name]')).map(e=>clean(e.name,100))
 }));
 const links = Array.from(document.querySelectorAll('a[href]')).map(a=>({href:clean(a.href,700),text:clean(a.innerText||a.getAttribute('aria-label'),100)}));
 const buttons = Array.from(document.querySelectorAll('button,[role=button],input[type=submit],input[type=button]')).map(e=>({tag:e.tagName.toLowerCase(),role:clean(e.getAttribute('role'),32),text:clean(e.innerText||e.value||e.getAttribute('aria-label'),100),type:clean(e.type,32),disabled:!!e.disabled}));
 const scriptNodes = Array.from(document.scripts);
 const scripts = scriptNodes.map(s=>({src:s.src?clean(s.src,500):'[inline]',type:clean(s.type,50),async:!!s.async,defer:!!s.defer}));
 const inlineScriptText = scriptNodes.filter(s=>!s.src).map(s=>(s.textContent||''));
 const metas = Array.from(document.querySelectorAll('meta[name],meta[property]')).map(m=>({name:clean(m.name||m.getAttribute('property'),100),content:sensitive.test(m.name||m.getAttribute('property')||'')?'[REDACTED]':clean(m.content,200)}));
 const text = clean(document.body?.innerText||'',3000);
 const html = document.documentElement?.outerHTML || '';
 const frameworks = [];
 if (window.__REACT_DEVTOOLS_GLOBAL_HOOK__ || document.querySelector('[data-reactroot],#__next')) frameworks.push('react');
 if (window.ng || document.querySelector('[ng-version],[ng-app]')) frameworks.push('angular');
 if (window.__VUE__ || document.querySelector('[data-v-app],#app[data-v-app]')) frameworks.push('vue');
 if (window.__NEXT_DATA__) frameworks.push('nextjs');
 if (window.__NUXT__) frameworks.push('nuxt');
 if (window.__remixContext) frameworks.push('remix');
 return {url:location.href,title:document.title,readyState:document.readyState,frameworks:[...new Set(frameworks)],
   inputs,forms,links,buttons,scripts,inlineScriptText,metas,text,htmlLength:html.length,hasGraphql:/graphql/i.test(html),
   route:location.pathname,hash:location.hash};
}"""

class DOMInspector:
    """Extract structural metadata only; form values and storage values are never returned."""

    def inspect(self, page: Any) -> dict[str, Any]:
        raw = page.evaluate(_DOM_SNAPSHOT)
        if not isinstance(raw, dict):
            raise RuntimeError("Browser DOM inspection returned an invalid result")
        url = str(raw.get("url") or "")
        raw["url"] = redact_url_all_query_values(url)
        from security_analyzer.utils.redaction import scrub_text
        raw["title"] = scrub_text(str(raw.get("title") or ""))[:200]
        raw["links"] = [
            {**row, "href": redact_url_all_query_values(str(row.get("href") or ""))}
            for row in raw.get("links", []) if isinstance(row, dict)
        ]
        raw["forms"] = [
            {**row, "action": redact_url_all_query_values(str(row.get("action") or ""))}
            for row in raw.get("forms", []) if isinstance(row, dict)
        ]
        raw["scripts"] = [
            {**row, "src": redact_url_all_query_values(str(row.get("src") or ""))}
            for row in raw.get("scripts", []) if isinstance(row, dict)
        ]
        text_value = str(raw.get("text") or "")
        import re
        text_value = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", text_value)
        text_value = re.sub(r"\bBearer\s+[A-Za-z0-9._~+/-]{8,}={0,2}", "[REDACTED_TOKEN]", text_value, flags=re.I)
        text_value = re.sub(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "[REDACTED_TOKEN]", text_value)
        text_value = re.sub(r"\+?[0-9][0-9\-\s().]{7,}[0-9]", "[REDACTED_PHONE]", text_value)
        from security_analyzer.utils.redaction import scrub_text
        raw["text"] = scrub_text(text_value)
        sink_patterns = {
            "innerHTML": r"\.innerHTML\s*=",
            "outerHTML": r"\.outerHTML\s*=",
            "insertAdjacentHTML": r"insertAdjacentHTML\s*\(",
            "document.write": r"document\.write\s*\(",
            "eval": r"\beval\s*\(",
            "Function": r"new\s+Function\s*\(",
        }
        import re
        indicators = []
        for index, source in enumerate(raw.pop("inlineScriptText", [])):
            if not isinstance(source, str):
                continue
            for sink, pattern in sink_patterns.items():
                if re.search(pattern, source):
                    indicators.append({"script_index": index, "sink": sink, "status": "source_sink_candidate"})
        raw["dom_xss_sink_candidates"] = indicators
        raw["dom_xss_status"] = "candidate_only" if indicators else "not_observed_in_inline_scripts"
        return raw

    def inspect_storage(self, page: Any) -> dict[str, Any]:
        """Return storage key names and cookie security flags, never values."""
        data = page.evaluate("""() => ({
          localStorageKeys:Object.keys(localStorage),
          sessionStorageKeys:Object.keys(sessionStorage),
          indexedDBSupported:!!window.indexedDB,
          cookieNames:document.cookie.split(';').map(x=>x.trim().split('=')[0]).filter(Boolean)
        })""")
        cookies = page.context.cookies()
        safe_cookies = [{"name": str(c.get("name", ""))[:100], "domain": str(c.get("domain", ""))[:200],
                         "httpOnly": bool(c.get("httpOnly")), "secure": bool(c.get("secure")),
                         "sameSite": str(c.get("sameSite", ""))[:20], "expires": c.get("expires")}
                        for c in cookies]
        return {**(data if isinstance(data, dict) else {}), "cookies": safe_cookies,
                "values_exposed": False}

    def run_inert_hash_canary(self, page: Any, marker: str) -> dict[str, Any]:
        """Test hash-to-DOM handling with a non-executable custom element marker.

        This detects unsafe HTML insertion only. It never executes JavaScript and
        cannot establish an exploitable XSS finding by itself.
        """
        if not isinstance(marker, str) or not marker.isalnum() or not 8 <= len(marker) <= 40:
            raise ValueError("DOM canary marker must be 8-40 alphanumeric characters")
        result = page.evaluate("""(marker) => {
          const original = location.hash;
          const tag = `<qv-canary data-qv=\"${marker}\">${marker}</qv-canary>`;
          location.hash = encodeURIComponent(tag);
          return new Promise(resolve => setTimeout(() => {
            const node = document.querySelector(`qv-canary[data-qv=\"${marker}\"]`);
            const text = (document.body?.innerText || '').includes(marker);
            const html = !!node;
            location.hash = original;
            resolve({element_inserted: html, marker_visible_as_text: text, original_hash_restored: true});
          }, 250));
        }""", marker)
        inserted = bool(result.get("element_inserted")) if isinstance(result, dict) else False
        return {
            "status": "candidate" if inserted else "no_signal",
            "signal": "inert_custom_element_inserted" if inserted else "no_inert_element_observed",
            "javascript_executed": False,
            "confirmed_xss": False,
            "details": result if isinstance(result, dict) else {},
        }
