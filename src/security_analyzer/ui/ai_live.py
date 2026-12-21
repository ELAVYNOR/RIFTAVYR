"""Live terminal dashboard for the AI stages (loads only when an AI stage starts).

All numbers come from real events: orchestrator stage/progress events, QITO
gateway hooks and provider responses. Nothing is simulated or interpolated.
The dashboard is read-only: it never calls tools, models, approvals or scope.
"""
from __future__ import annotations

import re
import threading
import time
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, TextIO

from security_analyzer.ui.events import fmt_duration, style_text
from security_analyzer.ui.sanitize import sanitize_display_text

AI_STAGES: tuple[tuple[str, str], ...] = (
    ("ai_agent_investigation", "AI INVESTIGATION"),
    ("ai_triage", "AI TRIAGE"),
    ("remediation", "REMEDIATION"),
    ("ai_final_review", "FINAL AI REVIEW"),
)
AGENT_ENGINE_STAGES = frozenset({"ai_agent_investigation", "remediation"})
AI_STAGE_IDS = frozenset(sid for sid, _ in AI_STAGES)
TERMINAL = {"SUCCESS", "PARTIAL", "FAILED", "SKIPPED"}
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_STALE_SEC = 900.0


def _char_width(ch: str) -> int:
    """Best-effort terminal column width for one character (no wcwidth dependency).

    len() counts Unicode code points, not terminal columns. Several glyphs this
    dashboard uses (box-drawing doubles, some status/spinner symbols under common
    terminal fonts) are ambiguous- or full-width and can occupy 2 columns even
    though they are 1 code point. Undercounting here makes a printed line land on
    the terminal's last column with no room left over, which some terminals then
    soft-wrap -- producing an extra physical row the redraw logic doesn't know
    about, whose leftovers survive the next erase-and-redraw as stray fragments.
    """
    if unicodedata.combining(ch):
        return 0
    eaw = unicodedata.east_asian_width(ch)
    return 2 if eaw in ("W", "F") else 1


def _vlen(text: str) -> int:
    return sum(_char_width(ch) for ch in _ANSI.sub("", text))


def _fit(text: str, width: int) -> str:
    """Pad/truncate to a visible *column* width, ANSI-safe."""
    n = _vlen(text)
    if n <= width:
        return text + " " * (width - n)
    out, seen, i = [], 0, 0
    limit = max(0, width - 1)  # reserve 1 column for the ellipsis
    while i < len(text) and seen < limit:
        m = _ANSI.match(text, i)
        if m:
            out.append(m.group())
            i = m.end()
            continue
        ch = text[i]
        w = _char_width(ch)
        if seen + w > limit:
            break
        out.append(ch)
        seen += w
        i += 1
    pad = max(0, width - 1 - seen)
    return "".join(out) + "…\033[0m" + " " * pad


def _num(value: int | float) -> str:
    v = float(value)
    if v >= 1_000_000:
        return f"{v / 1_000_000:.2f}M"
    if v >= 10_000:
        return f"{v / 1000:.1f}k"
    return f"{int(v):,}"


def resolve_identity(provider: str, model: str, host: str, configured: str = "") -> tuple[str, str]:
    """Real vendor + model: api.meta.ai -> ("meta", "meta/<model>") even over an OpenAI-style route."""
    try:
        from security_analyzer.core.ai_provider_registry import PROVIDERS
    except Exception:  # noqa: BLE001
        PROVIDERS = {}
    label, h = "", (host or "").lower()
    for key, spec in PROVIDERS.items():
        if h and h in spec.hosts:
            label = key
            break
    if not label:
        generic = (provider or "").lower() in ("", "openai", "custom")
        label = (configured if generic and configured else provider) or configured
    bare = model or ""
    for spec in PROVIDERS.values():
        pref = spec.litellm_prefix
        if pref and bare.startswith(pref):
            bare = bare[len(pref):]
    if label and bare and not bare.startswith(label + "/"):
        bare = f"{label}/{bare}"
    return label, bare


@dataclass
class StageState:
    sid: str
    title: str
    number: int = 0
    enabled: bool = False
    status: str = "PENDING"
    percent: float = 0.0
    message: str = ""
    started: float = 0.0
    ended: float = 0.0
    calls: int = 0
    in_flight: int = 0
    errors: int = 0
    tok_original: int = 0
    tok_sent: int = 0
    tok_in: int = 0
    tok_out: int = 0
    last_req: float = 0.0
    last_resp: float = 0.0
    qito_busy: int = 0
    # A probe may return the legacy (done, total) tuple, or the richer status-
    # breakdown dict from AdaptiveInvestigationPlanner.progress_detail(); both
    # shapes are handled in snapshot().
    probe: Callable[[], dict[str, int] | tuple[int, int] | None] | None = None


@dataclass
class ModelState:
    provider: str = ""
    model: str = ""
    host: str = ""
    calls: int = 0
    errors: int = 0
    last_ok: bool | None = None
    last_status: int | None = None
    last_ms: int = 0
    last_error: str = ""
    in_flight: int = 0
    tok_in: int = 0
    tok_out: int = 0
    cost: float = 0.0
    cost_known: bool = False
    last_resp: float = 0.0


class AiLiveBus:
    """Thread-safe live state. Every publish is a no-op until activated."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.wake = threading.Event()
        self.observer: Callable[[], None] | None = None
        self.reset()

    def _changed(self) -> None:
        self.wake.set()
        observer = self.observer
        if callable(observer):
            try:
                observer()
            except Exception:  # noqa: BLE001 - display must never affect scanning
                pass

    def reset(self) -> None:
        with self._lock:
            self.active = False
            self.safe_mode = True
            self.t0 = 0.0
            self.stages = {sid: StageState(sid, title) for sid, title in AI_STAGES}
            self.model = ModelState()
            self.configured_provider = ""
            self.model_hooked = False
            self.qito_requests = 0
            self.qito_cache_hits = 0
            self.qito_busy_until = 0.0
            self.qito_stage = ""

    # -- configuration / lifecycle -------------------------------------------------
    def configure(self, *, enabled: dict[str, int], assessment_mode: str,
                  provider: str = "", model: str = "", host: str = "") -> None:
        with self._lock:
            for sid, st in self.stages.items():
                st.enabled = sid in enabled
                st.number = int(enabled.get(sid, 0))
            # assessment.mode "active" == safe mode ON; unknown values stay safe.
            self.safe_mode = str(assessment_mode).lower() != "inactive"
            self.configured_provider = provider or self.configured_provider
            self.model.host = host or self.model.host
            self.model.provider, self.model.model = resolve_identity(
                provider or self.model.provider, model or self.model.model, self.model.host,
                self.configured_provider)

    def activate(self) -> bool:
        with self._lock:
            if self.active:
                return False
            self.active = True
            self.t0 = time.monotonic()
        self._attach_sink()
        return True

    def deactivate(self) -> None:
        with self._lock:
            self.active = False
            self.observer = None
        self._detach_sink()
        self._changed()

    def all_done(self) -> bool:
        with self._lock:
            live = [s for s in self.stages.values() if s.enabled]
            return bool(live) and all(s.status in TERMINAL for s in live)

    # -- orchestrator events ----------------------------------------------------------
    def stage_status(self, sid: str, status: str, message: str = "") -> None:
        with self._lock:
            st = self.stages.get(sid)
            if st is None:
                return
            st.enabled = True
            st.status = status
            if message:
                st.message = message
            now = time.monotonic()
            if status == "RUNNING":
                st.started, st.percent = now, 0.0
            elif status in TERMINAL:
                st.ended = now
                st.in_flight = st.qito_busy = 0
                if status == "SUCCESS":
                    st.percent = 100.0
                self._recount_flight()
        self._changed()

    def progress(self, sid: str, percent: float, message: str = "") -> None:
        with self._lock:
            st = self.stages.get(sid)
            if st is None or not self.active:
                return
            st.percent = round(max(0.0, min(100.0, float(percent))), 1)
            if message:
                st.message = message
        self._changed()

    def set_probe(self, sid: str,
                  probe: Callable[[], dict[str, int] | tuple[int, int] | None] | None) -> None:
        with self._lock:
            if sid in self.stages:
                self.stages[sid].probe = probe

    # -- QITO + model hooks (called from gateway / providers) -----------------------
    def _resolve(self, hint: str = "") -> StageState | None:
        running = [s for s in self.stages.values() if s.status == "RUNNING"]
        for s in running:
            if s.sid == hint:
                return s
        awaiting_reply = [s for s in running if s.in_flight > 0]
        return awaiting_reply[-1] if awaiting_reply else (running[-1] if running else None)

    def _recount_flight(self) -> None:
        self.model.in_flight = sum(s.in_flight for s in self.stages.values())

    def qito_begin(self, hint: str = "") -> str:
        """Stage -> QITO: a prompt entered the optimizer. Returns the owning stage id."""
        with self._lock:
            st = self._resolve(hint) if self.active else None
            if st is None:
                return ""
            st.qito_busy += 1
            self.qito_stage = st.sid
        self._changed()
        return st.sid

    def qito_end(self, sid: str, stats: dict[str, Any] | None, *, dispatches: bool = True) -> None:
        """QITO -> AI: optimized prompt leaves for the model."""
        if not sid:
            return
        stats = stats or {}
        with self._lock:
            st = self.stages.get(sid)
            if st is None:
                return
            st.qito_busy = max(0, st.qito_busy - 1)
            self.qito_requests += 1
            if stats.get("cached"):
                self.qito_cache_hits += 1
            original = int(stats.get("original_tokens") or 0)
            sent = int(stats.get("input_tokens") or 0)
            st.tok_original += original
            st.tok_sent += sent
            if dispatches and not (self.model_hooked and sid in AGENT_ENGINE_STAGES):
                st.in_flight += 1
                st.calls += 1
                st.last_req = time.monotonic()
                self._recount_flight()
        self._changed()

    def response(self, hint: str = "", *, ok: bool = True, provider: str = "", model: str = "",
                 host: str = "", input_tokens: int | None = None, output_tokens: int | None = None,
                 cost: float | None = None, duration_ms: int = 0, status_code: int | None = None,
                 error: str = "") -> None:
        """AI -> QITO -> stage: a provider reply (or failure) arrived."""
        with self._lock:
            if not self.active:
                return
            st = self._resolve(hint)
            now = time.monotonic()
            m = self.model
            m.host = host or m.host
            m.provider, m.model = resolve_identity(provider or m.provider, model or m.model,
                                                   m.host, self.configured_provider)
            m.calls += 1
            m.last_ok, m.last_status, m.last_ms, m.last_resp = ok, status_code, int(duration_ms), now
            m.last_error = "" if ok else (error or "request failed")[:80]
            if not ok:
                m.errors += 1
            m.tok_in += int(input_tokens or 0)
            m.tok_out += int(output_tokens or 0)
            if cost is not None:
                m.cost += float(cost)
                m.cost_known = True
            if st is not None:
                st.last_resp = now
                st.tok_in += int(input_tokens or 0)
                st.tok_out += int(output_tokens or 0)
                st.errors += 0 if ok else 1
                if st.in_flight:
                    st.in_flight -= 1
            self._recount_flight()
        self._changed()

    def llm_begin(self) -> None:
        """A model request left the agent engine (hooked at the model layer)."""
        with self._lock:
            if not self.active:
                return
            self.model_hooked = True
            st = self._resolve("")
            if st is not None:
                st.calls += 1
                st.in_flight += 1
                st.last_req = time.monotonic()
                self._recount_flight()
        self._changed()

    def llm_end(self, mdl: Any, ok: bool, usage: Any = None, exc: BaseException | None = None,
                started: float = 0.0) -> None:
        self.response(
            "", ok=ok, provider=str(getattr(mdl, "_provider", "") or ""),
            model=str(getattr(mdl, "_model_name", "") or ""), host=str(getattr(mdl, "_host", "") or ""),
            input_tokens=getattr(usage, "input_tokens", None),
            output_tokens=getattr(usage, "output_tokens", None),
            duration_ms=int((time.monotonic() - started) * 1000) if started else 0,
            error=type(exc).__name__ if exc is not None else "")

    def _hook_models(self) -> None:
        """Count every agent-engine model request at the model layer (route independent)."""
        try:
            from ai_agent.engine.agent_engine.llm import request_log as rl
        except Exception:  # noqa: BLE001 - agent engine is optional
            return
        cls = rl.RequestLoggingModel
        if getattr(cls, "_riftavyr_live_orig", None):
            return
        orig_get, orig_stream = cls.get_response, cls.stream_response
        bus = self

        async def get_response(mdl, *a, **k):
            bus.llm_begin()
            t0, resp, err = time.monotonic(), None, None
            try:
                resp = await orig_get(mdl, *a, **k)
                return resp
            except BaseException as exc:  # noqa: BLE001
                err = exc
                raise
            finally:
                bus.llm_end(mdl, err is None, getattr(resp, "usage", None), err, t0)

        async def stream_response(mdl, *a, **k):
            bus.llm_begin()
            t0, usage, err = time.monotonic(), None, None
            try:
                async for ev in orig_stream(mdl, *a, **k):
                    u = getattr(getattr(ev, "response", None), "usage", None)
                    if u is not None:
                        usage = u
                    yield ev
            except BaseException as exc:  # noqa: BLE001
                err = exc
                raise
            finally:
                bus.llm_end(mdl, err is None, usage, err, t0)

        cls._riftavyr_live_orig = (orig_get, orig_stream)
        cls.get_response, cls.stream_response = get_response, stream_response

    def _unhook_models(self) -> None:
        try:
            from ai_agent.engine.agent_engine.llm import request_log as rl
            cls = rl.RequestLoggingModel
            orig = getattr(cls, "_riftavyr_live_orig", None)
            if orig:
                cls.get_response, cls.stream_response = orig
                del cls._riftavyr_live_orig
        except Exception:  # noqa: BLE001
            pass
        self.model_hooked = False

    def _on_llm_event(self, event: Any) -> None:
        if self.model_hooked and getattr(event, "agent_id", None):
            return  # agent-engine request is already counted by its model hook
        try:
            self.response(
                "", ok=getattr(event, "outcome", "") == "success",
                provider=str(getattr(event, "provider", "") or ""),
                model=str(getattr(event, "model", "") or ""),
                host=str(getattr(event, "api_host", "") or ""),
                input_tokens=getattr(event, "input_tokens", None),
                output_tokens=getattr(event, "output_tokens", None),
                cost=getattr(event, "cost_usd", None),
                duration_ms=int(getattr(event, "duration_ms", 0) or 0),
                status_code=getattr(event, "status_code", None),
                error=str(getattr(event, "error_type", "") or ""),
            )
        except Exception:  # noqa: BLE001 - display must never break a model call
            pass

    def _attach_sink(self) -> None:
        try:
            from ai_agent.engine.agent_engine.llm import request_log
            request_log.register_sink(self._on_llm_event)
        except Exception:  # noqa: BLE001 - agent engine is optional
            pass
        self._hook_models()

    def _detach_sink(self) -> None:
        try:
            from ai_agent.engine.agent_engine.llm import request_log
            request_log.unregister_sink(self._on_llm_event)
        except Exception:  # noqa: BLE001
            pass
        self._unhook_models()

    # -- read side --------------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            # Drop in-flight requests that never got a reply (e.g. QITO-only compaction).
            for st in self.stages.values():
                if st.in_flight and st.last_req and now - st.last_req > _STALE_SEC:
                    st.in_flight = 0
            self._recount_flight()
            stages = []
            for sid, _ in AI_STAGES:
                st = self.stages[sid]
                pct, extra, indeterminate = st.percent, "", False
                if st.status == "RUNNING" and st.probe is not None:
                    try:
                        counts = st.probe()
                    except Exception:  # noqa: BLE001
                        counts = None
                    if isinstance(counts, dict):
                        total = counts.get("total", 0)
                        completed = counts.get("completed", 0)
                        running = counts.get("running", 0)
                        failed = counts.get("failed", 0) + counts.get("blocked", 0) + counts.get("cancelled", 0)
                        skipped = counts.get("skipped", 0)
                        pending = counts.get("planned", 0)
                        if total > 0:
                            # Real, event-derived progress: a task only moves this number
                            # when its status actually transitions (see mark_status /
                            # mark_dispatched). No timers, no artificial increments.
                            terminal = completed + failed + skipped
                            pct = max(pct, min(99.9, round(100.0 * terminal / total, 1)))
                            parts = [f"{completed} done"]
                            if running:
                                parts.append(f"{running} running")
                            if failed:
                                parts.append(f"{failed} failed")
                            if skipped:
                                parts.append(f"{skipped} skipped")
                            if pending:
                                parts.append(f"{pending} pending")
                            extra = f"tasks {terminal}/{total} \u00b7 " + ", ".join(parts)
                        elif running or completed:
                            # Tasks are active but the total isn't known/stable yet
                            # (e.g. dynamic planning still discovering work).
                            indeterminate = True
                            extra = f"tasks {completed} done \u00b7 {running} running \u00b7 total pending"
                        else:
                            indeterminate = True
                    elif counts and counts[1] > 0:
                        pct = max(pct, min(99.9, round(100.0 * counts[0] / counts[1], 1)))
                        extra = f"tasks {counts[0]}/{counts[1]}"
                    elif counts is None:
                        indeterminate = True
                end = st.ended or now
                stages.append({
                    "sid": sid, "title": st.title, "number": st.number, "enabled": st.enabled,
                    "status": st.status, "percent": pct, "message": st.message, "extra": extra,
                    "indeterminate": indeterminate,
                    "elapsed": (end - st.started) if st.started else 0.0,
                    "calls": st.calls, "in_flight": st.in_flight, "errors": st.errors,
                    "tok_original": st.tok_original, "tok_sent": st.tok_sent,
                    "tok_in": st.tok_in, "tok_out": st.tok_out,
                    "qito_busy": st.qito_busy,
                    "req_age": now - st.last_req if st.last_req else 1e9,
                    "resp_age": now - st.last_resp if st.last_resp else 1e9,
                })
            m = self.model
            orig = sum(s["tok_original"] for s in stages)
            sent = sum(s["tok_sent"] for s in stages)
            return {
                "safe_mode": self.safe_mode, "elapsed": now - self.t0 if self.t0 else 0.0,
                "stages": stages,
                "qito": {"requests": self.qito_requests, "cache_hits": self.qito_cache_hits,
                         "original": orig, "sent": sent, "saved": max(0, orig - sent),
                         "busy": sum(s["qito_busy"] for s in stages), "stage": self.qito_stage},
                "model": {"provider": m.provider, "model": m.model, "host": m.host,
                          "calls": m.calls, "errors": m.errors, "last_ok": m.last_ok,
                          "last_status": m.last_status, "last_ms": m.last_ms,
                          "last_error": m.last_error, "in_flight": m.in_flight,
                          "tok_in": m.tok_in, "tok_out": m.tok_out, "cost": m.cost,
                          "cost_known": m.cost_known,
                          "resp_age": now - m.last_resp if m.last_resp else 1e9},
            }


BUS = AiLiveBus()


def report_progress(ctx: Any, percent: float, message: str = "") -> None:
    """Stage-side helper: publish a real checkpoint (never raises)."""
    try:
        callback = getattr(ctx, "progress_callback", None)
        if callable(callback):
            callback({
                "progress_percent": round(max(0.0, min(99.9, float(percent))), 1),
                "message": sanitize_display_text(str(message), limit=120),
            })
    except Exception:  # noqa: BLE001 - progress is display only
        pass


# =============================== rendering ==============================================
class Painter:
    def __init__(self, *, unicode_ok: bool, color_ok: bool) -> None:
        self.u, self.c = unicode_ok, color_ok
        self.h = "─" if unicode_ok else "-"
        self.full, self.empty = ("█", "░") if unicode_ok else ("#", ".")

    def s(self, text: str, code: str) -> str:
        return style_text(text, code, color_ok=self.c)

    def bar(self, pct: int, width: int, code: str) -> str:
        filled = round(width * pct / 100)
        return self.s(self.full * filled, code) + self.s(self.empty * (width - filled), "2")

    def box(self, title: str, rows: list[str], width: int, code: str, *, heavy: bool = False) -> list[str]:
        if self.u:
            tl, tr, bl, br, hz, vt = ("╔", "╗", "╚", "╝", "═", "║") if heavy else ("╭", "╮", "╰", "╯", "─", "│")
        else:
            tl = tr = bl = br = "+"
            hz, vt = "-", "|"
        inner = width - 2
        label = f" {title} "
        out = [self.s(tl + hz, code) + self.s(label, "1;" + code)
               + self.s(hz * max(0, inner - 1 - _vlen(label)) + tr, code)]
        for row in rows:
            out.append(self.s(vt, code) + _fit(" " + row, inner) + self.s(vt, code))
        out.append(self.s(bl + hz * inner + br, code))
        return out


_STATUS_STYLE = {
    "RUNNING": ("●", "1;36"), "SUCCESS": ("✔", "32"), "PARTIAL": ("⚠", "33"),
    "FAILED": ("✖", "1;31"), "SKIPPED": ("⊘", "33"), "PENDING": ("○", "2"),
}
_ASCII_ICON = {"●": "*", "✔": "+", "⚠": "!", "✖": "x", "⊘": "-", "○": "."}


def _stage_rows(p: Painter, s: dict[str, Any], frame: int, inner: int) -> list[str]:
    if not s["enabled"]:
        return [p.s("OFF — not part of this run", "2"), "", "", "", "", ""]
    icon, code = _STATUS_STYLE.get(s["status"], _STATUS_STYLE["PENDING"])
    if not p.u:
        icon = _ASCII_ICON.get(icon, icon)
    if s["status"] == "RUNNING":
        spin = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if p.u else "|/-\\"
        icon = spin[frame % len(spin)]
    state = "WAITING" if s["status"] == "PENDING" else s["status"]
    head = f"{p.s(icon + ' ' + state, code)}"
    clock = fmt_duration(s["elapsed"]) if s["elapsed"] else "--"
    head += " " * max(1, inner - 2 - _vlen(head) - len(clock)) + p.s(clock, "2")
    barw = max(8, inner - 9)
    if s.get("indeterminate") and s["status"] == "RUNNING":
        # Real work is happening (calls/in-flight > 0) but no stable total task
        # count exists yet to compute a meaningful percentage against. Showing a
        # literal frozen "0.0%" here would misreport a stall; show activity
        # instead of a fabricated number.
        pulse = "·" * (frame % max(1, barw))
        bar = p.s(pulse + "·", "2") + p.s(" ".ljust(barw - len(pulse) - 1), "2") + p.s("  active", "1")
    else:
        bar = p.bar(s["percent"], barw, code) + p.s(f" {s['percent']:5.1f}%", "1")
    flow = f"calls {s['calls']} · in-flight {s['in_flight']}" + (f" · err {s['errors']}" if s["errors"] else "")
    tok = f"tok ↑{_num(s['tok_in'] or s['tok_sent'])} ↓{_num(s['tok_out'])}" if p.u else \
        f"tok in {_num(s['tok_in'] or s['tok_sent'])} out {_num(s['tok_out'])}"
    note = s["extra"] or s["message"] or ""
    return [head, bar, flow, tok, p.s(note[: inner - 2], "2"), ""]


def _arrow(p: Painter, width: int, side: str, s: dict[str, Any], frame: int) -> str:
    """Connector between a stage and QITO. Lit only by real, recent events."""
    req_right = side == "left"          # request travels toward QITO
    sending = s["qito_busy"] > 0 or s["in_flight"] > 0 or s["req_age"] < 0.6
    replying = s["resp_age"] < 0.9
    if not p.u:
        glyph_req = ">" if req_right else "<"
        glyph_rsp = "<" if req_right else ">"
        if replying:
            return p.s((glyph_rsp * width), "1;32")
        if sending:
            return p.s(("=" * (width - 1) + glyph_req) if req_right else (glyph_req + "=" * (width - 1)), "1;36")
        return p.s("-" * width, "2")
    if replying:
        body = ("◀" + "━" * (width - 1)) if req_right else ("━" * (width - 1) + "▶")
        return p.s(body, "1;32")
    if sending:
        cells = [("━" if (i + frame) % 3 else "╸") for i in range(width - 1)]
        body = ("".join(cells) + "▶") if req_right else ("◀" + "".join(cells))
        return p.s(body, "1;36")
    return p.s("─" * width, "2")


def _qito_rows(p: Painter, d: dict[str, Any], frame: int, inner: int) -> list[str]:
    q = d["qito"]
    orig, sent = q["original"], q["sent"]
    pct = int(100 * q["saved"] / orig) if orig else 0
    busy = q["busy"] > 0
    state = p.s(("◐◓◑◒"[frame % 4] if p.u else "~") + " OPTIMIZING", "1;35") if busy else \
        p.s(("● " if p.u else "* ") + "READY", "35" if q["requests"] else "2")
    rows = [state, "",
            f"requests  {q['requests']:>7}",
            f"original  {_num(orig):>7}",
            f"sent      {_num(sent):>7}",
            p.s(f"saved     {_num(q['saved']):>7}", "1;32") + p.s(f" {pct}%", "32"),
            f"cache hit {q['cache_hits']:>7}", "",
            p.s("compress · dedupe", "2"), p.s("redact · budget", "2")]
    return [r[: inner] if _vlen(r) <= inner else r for r in rows]


def _model_rows(p: Painter, d: dict[str, Any], frame: int, inner: int) -> list[str]:
    m = d["model"]
    if m["in_flight"] > 0:
        state = p.s(("◉ " if p.u else "* ") + "REQUEST IN FLIGHT", "1;36")
    elif m["last_ok"] is False:
        state = p.s(("✖ " if p.u else "x ") + "ERROR " + (m["last_error"] or ""), "1;31")
    elif m["last_ok"]:
        state = p.s(("● " if p.u else "* ") + "CONNECTED", "1;32")
    elif m["model"]:
        state = p.s(("○ " if p.u else ". ") + "READY — no call yet", "33")
    else:
        state = p.s(("○ " if p.u else ". ") + "NO MODEL CONFIGURED", "2")
    ident = " · ".join(x for x in (m["provider"], m["model"], m["host"]) if x) or "-"
    last = "-"
    if m["last_ok"] is not None:
        code = m["last_status"] if m["last_status"] else ("OK" if m["last_ok"] else "ERR")
        last = f"{code} in {m['last_ms'] / 1000:.2f}s"
    cost = f"${m['cost']:.4f}" if m["cost_known"] else "n/a"
    return [state + "   " + p.s(ident, "2"),
            f"last reply {last} · calls {m['calls']} · errors {m['errors']}",
            f"tokens  in {m['tok_in']:,}  out {m['tok_out']:,}  · cost {cost}"]


def _vflow(p: Painter, d: dict[str, Any], frame: int, width: int) -> list[str]:
    """QITO <-> AI pipe: down while a request is in flight, up right after a reply."""
    down = d["model"]["in_flight"] > 0
    up = d["model"]["resp_age"] < 0.9
    dn = p.s("▼" if p.u else "v", "1;36" if down else "2")
    upc = p.s("▲" if p.u else "^", "1;32" if up else "2")
    pipe = p.s("║" if p.u else "|", "1;36" if down else ("1;32" if up else "2"))
    label = "request → AI" if down else ("reply ← AI" if up else "idle")
    mid = " " * 3
    return [_center(f"{pipe}{mid}{pipe}", width),
            _center(f"{dn}{mid}{upc}  " + p.s(label, "2"), width)]


def _center(text: str, width: int) -> str:
    pad = max(0, (width - _vlen(text)) // 2)
    return " " * pad + text


def render_frame(d: dict[str, Any], *, frame: int, columns: int, unicode_ok: bool, color_ok: bool) -> list[str]:
    p = Painter(unicode_ok=unicode_ok, color_ok=color_ok)
    st = {s["sid"]: s for s in d["stages"]}
    head = (p.s("RIFTAVYR · AI PIPELINE", "1;36") + "  "
            + p.s(f"elapsed {fmt_duration(d['elapsed'])}", "2"))
    head = _fit(head, max(20, min(columns, 118))).rstrip()
    wide = columns >= 100
    if wide:
        bw, qw = 33, 24
        cw = max(5, (min(columns, 118) - 2 * bw - qw) // 2)
    else:
        bw = max(40, min(columns, 70))
        qw = cw = 0

    def stage_box(sid: str) -> list[str]:
        s = st[sid]
        title = f"STEP {s['number']} · {s['title']}" if s["number"] else s["title"]
        code = {"RUNNING": "36", "SUCCESS": "32", "PARTIAL": "33", "FAILED": "31"}.get(s["status"], "2")
        return p.box(title, _stage_rows(p, s, frame, bw - 2), bw, code)

    lines = ["", head, ""]
    if wide:
        left = stage_box("ai_agent_investigation") + stage_box("ai_triage")
        right = stage_box("remediation") + stage_box("ai_final_review")
        qrows = _qito_rows(p, d, frame, qw - 2)
        qbox = p.box("QITO", qrows + [""] * max(0, len(left) - 2 - len(qrows)), qw, "35", heavy=True)
        qbox = qbox[: len(left)]
        h = len(left) // 2
        rows_out = []
        for i in range(len(left)):
            lc = rc = " "
            lcw = rcw = cw
            row_in_box = i % h
            if row_in_box == 2:  # progress-bar row of each stage box
                sid_l = "ai_agent_investigation" if i < h else "ai_triage"
                sid_r = "remediation" if i < h else "ai_final_review"
                lc = _arrow(p, cw, "left", st[sid_l], frame)
                rc = _arrow(p, cw, "right", st[sid_r], frame)
            else:
                lc = " " * cw
                rc = " " * cw
            rows_out.append(left[i] + lc + qbox[i] + rc + right[i])
        lines += rows_out
        total_w = 2 * bw + qw + 2 * cw
        lines += _vflow(p, d, frame, total_w)
        mw = min(total_w, 84)
        lines += [" " * ((total_w - mw) // 2) + row for row in
                  p.box("AI MODEL", _model_rows(p, d, frame, mw - 2), mw, "33", heavy=True)]
    else:
        for sid, _ in AI_STAGES:
            lines += stage_box(sid)
        lines += p.box("QITO", _qito_rows(p, d, frame, bw - 2), bw, "35", heavy=True)
        lines += _vflow(p, d, frame, bw)
        lines += p.box("AI MODEL", _model_rows(p, d, frame, bw - 2), bw, "33", heavy=True)
    return lines


def render_mini(d: dict[str, Any], *, columns: int, unicode_ok: bool, color_ok: bool) -> list[str]:
    """Short frame (7 lines) for terminals too small for the full layout."""
    p = Painter(unicode_ok=unicode_ok, color_ok=color_ok)
    out = [p.s("RIFTAVYR · AI PIPELINE", "1;36") + "  " + p.s(f"elapsed {fmt_duration(d['elapsed'])}", "2")]
    for s in d["stages"]:
        if not s["enabled"]:
            continue
        title = f"STEP {s['number']} {s['title']}" if s["number"] else s["title"]
        extra = f" {s['extra']}" if s["extra"] else ""
        out.append(f"{title:<26} {s['status']:<8} {s['percent']:5.1f}% calls {s['calls']} "
                   f"fly {s['in_flight']} tok ↑{_num(s['tok_in'])} ↓{_num(s['tok_out'])}{extra}")
    q, m = d["qito"], d["model"]
    out.append(p.s("QITO ", "35") + f"req {q['requests']} orig {_num(q['original'])} "
               f"sent {_num(q['sent'])} saved {_num(q['saved'])}")
    link = "in-flight" if m["in_flight"] else ("ok" if m["last_ok"] else ("error" if m["last_ok"] is False else "idle"))
    out.append(p.s("MODEL ", "33") + f"{m['provider']} · {m['model']} · {m['host']} · {link} "
               f"calls {m['calls']} err {m['errors']} in {_num(m['tok_in'])} out {_num(m['tok_out'])}")
    return [_fit(ln, max(20, columns)).rstrip() for ln in out]


def snapshot_line(d: dict[str, Any]) -> str:
    """One plain line for non-TTY logs."""
    parts = [f"{s['title']} {s['status']} {s['percent']:.1f}%" for s in d["stages"] if s["enabled"]]
    q, m = d["qito"], d["model"]
    pct = int(100 * q["saved"] / q["original"]) if q["original"] else 0
    link = "in-flight" if m["in_flight"] else ("ok" if m["last_ok"] else ("error" if m["last_ok"] is False else "idle"))
    return (f"[AI] {' | '.join(parts)} | qito req={q['requests']} saved={_num(q['saved'])} ({pct}%)"
            f" | model {link} in={m['tok_in']} out={m['tok_out']}")


class AiLive:
    """Owns the render thread. Draws a frame only while an AI stage is active."""

    FPS = 2.0

    def __init__(self, stream: TextIO, *, unicode_ok: bool, color_ok: bool, is_tty: bool,
                 bus: AiLiveBus | None = None, columns: Callable[[], int] | None = None) -> None:
        import shutil
        self.stream, self.u, self.c, self.tty = stream, unicode_ok, color_ok, is_tty
        self.bus = bus or BUS
        self._cols = columns or (lambda: shutil.get_terminal_size((120, 30)).columns)
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._height = 0
        self._last_cols = 0
        self._last_rows = 0
        self._frame = 0
        self._last_line = ""
        self._cursor_hidden = False
        self.live = False
        self.bus.observer = self.note_text

    # -- event routing ---------------------------------------------------------------
    def on_pipeline_start(self, event: dict[str, Any]) -> None:
        # A progress object may be reused after a completed run deactivated its
        # observer. Reinstall it before resetting state for the next pipeline.
        self.bus.observer = self.note_text
        enabled = {s["stage_id"]: i for i, s in enumerate(event.get("stages") or [], start=1)
                   if s.get("stage_id") in AI_STAGE_IDS}
        ai = event.get("ai") if isinstance(event.get("ai"), dict) else {}
        self.bus.reset()
        self.bus.configure(enabled=enabled, assessment_mode=str(event.get("assessment_mode") or "active"),
                           provider=str(ai.get("provider") or ""), model=str(ai.get("model") or ""),
                           host=str(ai.get("host") or ""))

    def on_stage(self, sid: str, status: str, summary: str = "") -> None:
        if sid not in AI_STAGE_IDS:
            return
        if status == "RUNNING" and self.bus.activate():
            self._start()
        self.bus.stage_status(sid, status, sanitize_display_text(summary, limit=120))
        if status in TERMINAL and self.bus.all_done():
            self.finish()

    def on_progress(self, sid: str, percent: float, message: str) -> None:
        if sid in AI_STAGE_IDS:
            self.bus.progress(sid, percent, sanitize_display_text(message, limit=120))

    # -- drawing: inline at the bottom of the scrollback (no alternate screen, no clear) ----
    def _start(self) -> None:
        if not self.tty:
            return
        self.live = True
        self._height = 0
        self._stop.clear()
        try:
            self.stream.write("\033[?25l")
            self.stream.flush()
            self._cursor_hidden = True
        except (OSError, ValueError):
            self.live = False
            return
        self._thread = threading.Thread(target=self._loop, name="riftavyr-ai-live", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        interval = 1.0 / self.FPS
        while not self._stop.is_set():
            self.bus.wake.wait(timeout=interval)
            self.bus.wake.clear()
            self.draw()
            self._stop.wait(0.25)

    def _size(self) -> tuple[int, int]:
        import shutil
        try:
            rows = shutil.get_terminal_size((120, 40)).lines
        except OSError:
            rows = 40
        return max(10, self._cols() - 1), max(8, rows - 1)

    def _frame_lines(self) -> list[str]:
        cols, _ = self._size()
        return render_frame(self.bus.snapshot(), frame=self._frame, columns=cols,
                            unicode_ok=self.u, color_ok=self.c)

    def _erase(self, *, extra_margin: int = 0) -> str:
        height = self._height + max(0, extra_margin)
        return f"\033[{height}A\r\033[J" if height else ""

    def _paint(self, prefix: str = "") -> None:
        """Erase the previous frame, write `prefix` (scrollback text), draw the new frame."""
        self._frame += 1
        cols, rows = self._size()
        resized = self._height > 0 and (cols != self._last_cols or rows != self._last_rows)
        self._last_cols, self._last_rows = cols, rows
        lines = self._frame_lines()
        if len(lines) > rows - 1:  # never taller than the screen: cursor-up could not erase it
            lines = render_mini(self.bus.snapshot(), columns=cols, unicode_ok=self.u,
                                color_ok=self.c)[: max(1, rows - 1)]
        # A terminal resize between frames can mean the previous frame actually
        # occupied more (or fewer) physical rows than self._height recorded -- e.g.
        # a narrower width soft-wrapping a line the previous frame considered
        # single-row. Moving the cursor up by the stale logical height would then
        # land mid-frame instead of at its top, leaving fragments of the old frame
        # above the new one. A small bounded extra margin on the resize frame only
        # covers realistic wrap drift without risking cursor-up clamping at row 1
        # and erasing unrelated content above the dashboard.
        margin = min(rows, self._height // 4 + 4) if resized else 0
        self.stream.write(self._erase(extra_margin=margin) + prefix
                          + "".join(ln + "\033[K\n" for ln in lines))
        self.stream.flush()
        self._height = len(lines)

    def draw(self) -> None:
        if not self.live:
            return
        with self._lock:
            try:
                self._paint()
            except Exception:  # noqa: BLE001 - rendering must never affect the scan
                self.live = False
                self._show_cursor()

    def defer(self, line: str) -> bool:
        """Print a normal log line ABOVE the dashboard (into scrollback). True when handled."""
        if not self.live:
            return False
        with self._lock:
            try:
                self._paint(line + "\n")
            except Exception:  # noqa: BLE001
                self.live = False
                self._show_cursor()
                return False
        return True

    def _show_cursor(self) -> None:
        if not self._cursor_hidden:
            return
        try:
            self.stream.write("\033[?25h")
            self.stream.flush()
        except (OSError, ValueError):
            pass
        self._cursor_hidden = False

    def before_print(self) -> None:  # kept for API compatibility
        return

    def after_print(self) -> None:
        return

    def note_text(self) -> None:
        """Non-TTY: emit one line per real state change."""
        if self.tty or not self.bus.active:
            return
        with self._lock:
            line = snapshot_line(self.bus.snapshot())
            key = re.sub(r"in=\d+ out=\d+", "", line)
            if key != self._last_line:
                self._last_line = key
                try:
                    print(line, file=self.stream, flush=True)
                except (OSError, ValueError):
                    pass

    def finish(self) -> None:
        """Stop animating; the last frame stays in place in the scrollback."""
        if self.live:
            self._stop.set()
            if self._thread and self._thread is not threading.current_thread():
                self._thread.join(timeout=1.0)
            with self._lock:
                try:
                    self._paint()
                except Exception:  # noqa: BLE001
                    pass
                self.live = False
                self._height = 0
                self._show_cursor()
        self.bus.deactivate()

    close = finish