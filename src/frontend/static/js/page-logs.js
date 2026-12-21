import { h, clear } from "./dom.js";
import { badge, button, callout, card, demoBanner, emptyState, openDialog, pageHeader } from "./components.js";
import { formatTime } from "./format.js";
import { LOG_LEVELS, filterLogs, logsToText, pageFromEnd } from "./logs-logic.js";
import { CONNECTION } from "./live-state.js";
import { connectionText } from "./presentation.js";

const LEVEL_TONE = { debug: "neutral", info: "info", warn: "warning", error: "danger" };

async function copyText(text, count, notify) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      notify?.({ tone: "success", title: "Copied.", message: `${count} ${count === 1 ? "line" : "lines"} copied.` });
      return;
    }
  } catch { /* fall through to the manual copy dialog */ }
  const area = h("textarea", { class: "copy-area mono", readonly: true, rows: 8, "aria-label": "Log text to copy" }, text);
  const dialog = openDialog({ title: "Copy log text", body: [h("p", { class: "list__meta" }, "Automatic copy is not available here. Select the text below and copy it."), area] });
  area.focus(); area.select();
  return dialog;
}

export function liveLogsPage({ data, prefs, live, stream, notify, onCleanup }) {
  const view = { query: "", level: "", source: "", page: 1, paused: false, frozen: null, follow: prefs.logAutoScroll };
  const sources = data.components.map((c) => ({ id: c.id, name: c.name }));
  const current = () => (live ? live.logs() : data.logs.slice());
  const smooth = prefs.scrollBehavior === "smooth" && !prefs.reducedMotion;

  const status = h("div", { "aria-live": "polite" });
  const info = h("p", { class: "table-count", "aria-live": "polite" });
  const list = h("ul", { class: `log${prefs.logWrap ? " log--wrap" : ""}`, tabindex: "0", "aria-label": "Log events" });
  const empty = h("div", {});
  const pageInfo = h("span", { class: "pagination__info" });
  const older = button({ label: "Older", iconName: "chevronLeft", size: "sm", onClick: () => { view.page += 1; update(); } });
  const newer = button({ label: "Newer", iconName: "chevronRight", size: "sm", onClick: () => { view.page = Math.max(1, view.page - 1); update(); } });
  const pager = h("nav", { class: "pagination", "aria-label": "Log pages" }, older, pageInfo, newer);

  const search = h("input", { class: "input", type: "search", placeholder: "Search messages", "aria-label": "Search log messages", onInput: (e) => { view.query = e.target.value; view.page = 1; update(); } });
  const levelSel = h("select", { class: "select", "aria-label": "Filter by level", onChange: (e) => { view.level = e.target.value; view.page = 1; update(); } },
    h("option", { value: "" }, "All levels"), LOG_LEVELS.map((l) => h("option", { value: l }, l)));
  const sourceSel = h("select", { class: "select", "aria-label": "Filter by component", onChange: (e) => { view.source = e.target.value; view.page = 1; update(); } },
    h("option", { value: "" }, "All components"), sources.map((s) => h("option", { value: s.id }, s.name)));
  const pauseBtn = button({ label: "Pause view", iconName: "clock", onClick: () => togglePause() });
  const followBox = h("input", { type: "checkbox", checked: view.follow, onChange: (e) => { view.follow = e.target.checked; if (view.follow) { view.page = 1; } update(); } });
  const copyBtn = button({ label: "Copy visible text", onClick: () => { const rows = shownRows(); copyText(logsToText(rows, { showSource: prefs.logShowSource }), rows.length, notify); } });
  const clearBtn = button({ label: "Clear filters", variant: "ghost", onClick: () => { view.query = ""; view.level = ""; view.source = ""; view.page = 1; search.value = ""; levelSel.value = ""; sourceSel.value = ""; update(); } });

  let lastWindow = { rows: [] };
  const shownRows = () => lastWindow.rows;

  function togglePause() {
    view.paused = !view.paused;
    view.frozen = view.paused ? current() : null;
    update();
  }

  // Simulation controls change display data only. They cannot touch a real run.
  const streamBtns = {
    toggle: button({ label: "Start mock stream", variant: "primary", onClick: () => (stream.status().running ? stream.stop() : stream.start()) }),
    link: button({ label: "Simulate disconnect", onClick: () => (live.status().connection === CONNECTION.RECONNECTING ? stream.reconnect() : stream.disconnect()) }),
    stall: button({ label: "Simulate stall", onClick: () => stream.stall() }),
    run: button({ label: "Start new simulated run", onClick: () => stream.newRun() }),
    refresh: button({ label: "Full refresh", onClick: () => { if (!stream.refresh()) notify?.({ tone: "warning", title: "Refresh unavailable.", message: "Connect the mock stream first." }); } }),
  };
  const faults = h("input", { type: "checkbox", onChange: (e) => stream.setChaos(e.target.checked) });
  const controls = stream ? card({ title: "Mock stream", subtitle: "Simulation only. These controls change display data, never a real run.", body: h("div", {},
    h("div", { class: "toolbar" }, streamBtns.toggle, streamBtns.link, streamBtns.stall, streamBtns.run, streamBtns.refresh,
      h("label", { class: "choice" }, faults, h("span", {}, "Include faults (duplicates, reordering, bad messages)"))), status) }) : null;

  function update() {
    const s = live ? live.status() : { connection: CONNECTION.DISCONNECTED, counters: {}, retained: data.logs.length, maxLogs: data.logs.length, missingCount: 0, needsRefresh: false };
    const running = Boolean(stream?.status().running);
    const [tone, text] = connectionText(data.meta?.mode, s.connection);
    clear(status).append(callout({ tone, iconName: tone === "success" ? "check" : tone === "warning" ? "alert" : "info", title: text, message: null }),
      s.needsRefresh ? callout({ tone: "warning", iconName: "alert", title: `${s.missingCount} events were missed or belong to another run.`, message: "Use Full refresh to reload a consistent snapshot." }) : null);
    if (stream) {
      streamBtns.toggle.lastChild.textContent = running ? "Stop mock stream" : "Start mock stream";
      streamBtns.link.lastChild.textContent = s.connection === CONNECTION.RECONNECTING ? "Reconnect" : "Simulate disconnect";
      streamBtns.link.disabled = !running; streamBtns.run.disabled = !running; streamBtns.stall.disabled = !(running && s.connection === CONNECTION.CONNECTED && !stream.status().stalled);
      streamBtns.refresh.disabled = !(running && (s.connection === CONNECTION.CONNECTED || s.connection === CONNECTION.STALE));
      faults.checked = stream.status().chaos;
    }
    const source = view.paused ? view.frozen : current();
    const filtered = filterLogs(source, view);
    const windowed = pageFromEnd(filtered, view.page, prefs.logWindow);
    view.page = windowed.page; lastWindow = windowed;
    const frozenIds = view.paused ? new Set(view.frozen.map((r) => r.id)) : null;
    const missed = view.paused ? current().filter((r) => !frozenIds.has(r.id)).length : 0;

    clear(list);
    for (const row of windowed.rows) {
      list.append(h("li", { class: `log-row log-row--${row.level}` },
        h("time", { class: "log-row__time mono", datetime: row.ts }, formatTime(row.ts)),
        badge(row.level, { label: row.level, tone: LEVEL_TONE[row.level] }),
        prefs.logShowSource ? h("span", { class: "log-row__source" }, row.source) : null,
        h("span", { class: "log-row__msg" }, row.message)));
    }
    const noLogs = source.length === 0;
    list.hidden = filtered.length === 0;
    clear(empty).append(noLogs ? emptyState({ title: "No log events", message: "No events are recorded in this snapshot yet.", iconName: "logs" })
      : filtered.length === 0 ? emptyState({ title: "No entries match", message: "Try a different search or clear the filters.", iconName: "logs" }) : "");
    pager.hidden = windowed.pages <= 1;
    pageInfo.textContent = `Page ${windowed.page} of ${windowed.pages} (1 is newest)`;
    older.disabled = windowed.page >= windowed.pages; newer.disabled = windowed.page <= 1;
    const c = s.counters;
    info.textContent = `Showing ${windowed.rows.length} of ${filtered.length} matching. Retained ${s.retained} of ${s.maxLogs} (${c.dropped || 0} older dropped). Duplicates ${c.duplicates || 0}, out of order ${c.outOfOrder || 0}, malformed ${c.malformed || 0}.${view.paused ? ` View paused: ${missed} new ${missed === 1 ? "event" : "events"} not shown.` : ""}`;
    pauseBtn.lastChild.textContent = view.paused ? "Resume view" : "Pause view";
    followBox.checked = view.follow;
    copyBtn.disabled = windowed.rows.length === 0;
    clearBtn.hidden = !(view.query || view.level || view.source);
    if (view.follow && !view.paused && windowed.page === 1) {
      if (typeof list.scrollTo === "function") list.scrollTo({ top: list.scrollHeight, behavior: smooth ? "smooth" : "auto" }); else list.scrollTop = list.scrollHeight;
    }
  }

  const onScroll = () => {
    if (view.follow && list.scrollHeight - list.scrollTop - list.clientHeight > 40) { view.follow = false; followBox.checked = false; }
  };
  list.addEventListener("scroll", onScroll, { passive: true });
  const unsubs = [live?.subscribe(() => update()), stream?.subscribe(() => update())].filter(Boolean);
  onCleanup?.(() => { list.removeEventListener("scroll", onScroll); unsubs.forEach((fn) => fn()); });

  update();
  return h("div", { class: "page" },
    pageHeader({ title: "Live Logs", description: "Sanitized summary events. Pausing or filtering this view never affects anything that is running." }), demoBanner(data.meta),
    data.logSource ? callout({ tone: data.logSource.complete ? "info" : "neutral", iconName: "info", title: data.logSource.complete ? "Log source: complete" : "Log source: partial", message: data.logSource.label }) : null,
    controls,
    card({ title: "Events", body: h("div", {},
      h("div", { class: "toolbar" }, h("div", { class: "search" }, search), levelSel, sourceSel, pauseBtn, h("label", { class: "choice" }, followBox, h("span", {}, "Auto-scroll")), copyBtn, clearBtn),
      info, empty, list, h("div", { class: "table-foot" }, pager)) }));
}
