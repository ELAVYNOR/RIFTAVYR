import { h, icon, uid, clear, svgEl } from "./dom.js";
import { presentation } from "./presentation.js";
import { titleCase } from "./format.js";
import { paginate, queryRows } from "./tablelogic.js";

const TONES = {
  complete: "success", healthy: "success", success: "success", in_scope: "success",
  running: "info", info: "info", low: "info",
  pending: "neutral", idle: "neutral", triaged: "neutral", debug: "neutral", unknown: "neutral",
  skipped: "muted",
  warning: "warning", warn: "warning", degraded: "warning", medium: "warning", excluded: "warning",
  failed: "danger", error: "danger", unavailable: "danger", critical: "danger", high: "danger", open: "danger", out_of_scope: "danger",
};

export const toneFor = (status) => TONES[status] || "neutral";

export function badge(status, { label, tone } = {}) {
  return h("span", { class: `badge badge--${tone || toneFor(status)}` }, h("span", { class: "badge__dot", "aria-hidden": "true" }), label || titleCase(status));
}

export function button({ label, variant = "secondary", iconName, onClick, type = "button", ariaLabel, disabled = false, size }) {
  return h(
    "button",
    { type, class: `btn btn--${variant}${size ? ` btn--${size}` : ""}`, onClick, "aria-label": ariaLabel, disabled },
    iconName ? icon(iconName, { size: 16 }) : null,
    label ? h("span", {}, label) : null,
  );
}

export function iconButton({ iconName, label, onClick, pressed, expanded, controls }) {
  return h("button", {
    type: "button", class: "icon-btn", "aria-label": label, title: label, onClick,
    "aria-pressed": pressed === undefined ? null : String(pressed),
    "aria-expanded": expanded === undefined ? null : String(expanded),
    "aria-controls": controls,
  }, icon(iconName));
}

export function infoTip(text) {
  const id = uid("tip");
  return h("span", { class: "tip" },
    h("button", { type: "button", class: "tip__trigger", "aria-label": "More information", "aria-describedby": id }, icon("info", { size: 14 })),
    h("span", { role: "tooltip", id, class: "tip__bubble" }, text));
}

export function card({ title, subtitle, actions, body, className = "", headingLevel = 2 }) {
  const headingId = uid("card");
  return h("section", { class: `card ${className}`.trim(), "aria-labelledby": title ? headingId : null },
    title ? h("header", { class: "card__header" },
      h("div", {}, h(`h${headingLevel}`, { class: "card__title", id: headingId }, title), subtitle ? h("p", { class: "card__subtitle" }, subtitle) : null),
      actions ? h("div", { class: "card__actions" }, actions) : null) : null,
    h("div", { class: "card__body" }, body));
}

export function kpi({ label, value, hint, tip }) {
  return h("div", { class: "kpi" },
    h("p", { class: "kpi__label" }, label, tip ? infoTip(tip) : null),
    h("p", { class: "kpi__value" }, value),
    hint ? h("p", { class: "kpi__hint" }, hint) : null);
}

// value === null means there is no usable denominator: the bar is not filled and reads "unknown".
// Pass active: true for work that is in progress to show an indeterminate animation instead.
export function progressBar({ value, label, tone = "accent", showValue = true, active = false }) {
  const known = Number.isFinite(value);
  const pct = known ? Math.max(0, Math.min(100, Math.round(value))) : null;
  const fill = h("span", { class: `progress__fill progress__fill--${tone}${known ? "" : active ? " progress__fill--indeterminate" : " progress__fill--unknown"}` });
  if (known) fill.style.setProperty("width", `${pct}%`);
  const track = h("div", { class: "progress__track", role: "progressbar", "aria-label": label, "aria-valuemin": "0", "aria-valuemax": "100",
    "aria-valuenow": known ? String(pct) : null, "aria-valuetext": known ? `${pct}%` : active ? "In progress, amount unknown" : "Unknown" }, fill);
  return h("div", { class: "progress" }, track, showValue ? h("span", { class: "progress__value" }, known ? `${pct}%` : "\u2014") : null);
}

export function stackedBar({ segments, label }) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  const summary = segments.filter((s) => s.value > 0).map((s) => `${s.label} ${s.value}`).join(", ");
  const bar = h("div", { class: "stack", role: "img", "aria-label": `${label}: ${summary || "no data"}` });
  if (total === 0) bar.append(h("span", { class: "stack__seg stack__seg--empty" }));
  for (const seg of segments) {
    if (seg.value <= 0) continue;
    const el = h("span", { class: `stack__seg stack__seg--${seg.tone}` });
    el.style.setProperty("flex-grow", String(seg.value));
    bar.append(el);
  }
  const legend = h("ul", { class: "legend" }, segments.map((s) => h("li", { class: "legend__item" }, h("span", { class: `legend__swatch stack__seg--${s.tone}`, "aria-hidden": "true" }), `${s.label} `, h("strong", {}, String(s.value)))));
  return h("div", { class: "chart" }, bar, legend);
}

export function chartCard({ title, subtitle, segments, label }) {
  return card({ title, subtitle, className: "card--chart", body: stackedBar({ segments, label }) });
}

export function loadingState(label = "Loading data") {
  return h("div", { class: "state state--loading", role: "status", "aria-live": "polite" },
    h("span", { class: "spinner", "aria-hidden": "true" }),
    h("p", { class: "state__title" }, label),
    h("div", { class: "skeleton-grid", "aria-hidden": "true" }, [1, 2, 3, 4].map(() => h("span", { class: "skeleton" }))));
}

export function emptyState({ title, message, iconName = "inbox" }) {
  return h("div", { class: "state state--empty" }, h("span", { class: "state__icon", "aria-hidden": "true" }, icon(iconName, { size: 28 })),
    h("p", { class: "state__title" }, title), message ? h("p", { class: "state__message" }, message) : null);
}

export function errorState({ title, message, onRetry }) {
  return h("div", { class: "state state--error", role: "alert" }, h("span", { class: "state__icon", "aria-hidden": "true" }, icon("alert", { size: 28 })),
    h("p", { class: "state__title" }, title), message ? h("p", { class: "state__message" }, message) : null,
    onRetry ? button({ label: "Try again", variant: "primary", iconName: "refresh", onClick: onRetry }) : null);
}

export function pageHeader({ title, description, actions }) {
  return h("div", { class: "page-header" },
    h("div", {}, h("h1", { class: "page-header__title", tabindex: "-1", id: "page-title" }, title), description ? h("p", { class: "page-header__desc" }, description) : null),
    actions ? h("div", { class: "page-header__actions" }, actions) : null);
}

export function demoBanner(meta) {
  const p = presentation(meta?.mode);
  if (!p.banner) return null;
  return h("p", { class: "demo-banner", role: "note" }, h("strong", {}, p.banner), h("span", {}, meta?.label || "Synthetic data"));
}

export function metricList(items) {
  return h("dl", { class: "metrics" }, items.map((m) => h("div", { class: "metrics__row" }, h("dt", {}, m.label), h("dd", {}, m.value))));
}

export function openDialog({ title, body, confirmLabel, cancelLabel = "Close", onConfirm, danger = false }) {
  const titleId = uid("dlg");
  const dialog = h("dialog", { class: "dialog", "aria-labelledby": titleId });
  const close = () => dialog.close();
  dialog.append(
    h("div", { class: "dialog__content" },
      h("div", { class: "dialog__head" }, h("h2", { class: "dialog__title", id: titleId }, title), iconButton({ iconName: "x", label: "Close dialog", onClick: close })),
      h("div", { class: "dialog__body" }, body),
      h("div", { class: "dialog__foot" },
        button({ label: cancelLabel, variant: "secondary", onClick: close }),
        confirmLabel ? button({ label: confirmLabel, variant: danger ? "danger" : "primary", onClick: () => { close(); if (onConfirm) onConfirm(); } }) : null)));
  dialog.addEventListener("close", () => dialog.remove());
  dialog.addEventListener("click", (e) => { if (e.target === dialog) close(); });
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}

let tableSeq = 0;

const optionOf = (o) => (typeof o === "string" ? { value: o, label: titleCase(o) } : o);

export function dataTable({ label, columns, rows, pageSize = 8, searchKeys = [], filters = [], rowKey = "id", emptyMessage = "No records match the current filters.", initial = {}, onStateChange }) {
  tableSeq += 1;
  const base = `tbl${tableSeq}`;
  const sortValues = Object.fromEntries(columns.filter((c) => c.sortValue).map((c) => [c.key, c.sortValue]));
  const state = { query: initial.query || "", filters: { ...(initial.filters || {}) }, sortKey: initial.sortKey || null, sortDir: initial.sortDir === "desc" ? "desc" : "asc", page: initial.page || 1 };

  const search = h("input", {
    type: "search", class: "input", id: `${base}-search`, placeholder: `Search ${label.toLowerCase()}`, autocomplete: "off", "aria-label": `Search ${label}`,
    onInput: (e) => { state.query = e.target.value.trim(); state.page = 1; update(); },
  });
  search.value = state.query;
  const filterEls = filters.map((f) => {
    const select = h("select", { class: "select", id: `${base}-${f.key}`, "aria-label": `Filter ${label} by ${f.label}`,
      onChange: (e) => { state.filters[f.key] = e.target.value; state.page = 1; update(); } },
      h("option", { value: "" }, `All ${f.label.toLowerCase()}`), f.options.map(optionOf).map((o) => h("option", { value: o.value }, o.label)));
    select.value = state.filters[f.key] || "";
    return select;
  });
  const reset = button({ label: "Clear filters", variant: "ghost", size: "sm", iconName: "x", onClick: () => {
    state.query = ""; state.filters = {}; state.page = 1; search.value = "";
    for (const select of filterEls) select.value = "";
    update();
  } });

  const thead = h("thead");
  const headRow = h("tr");
  const sortButtons = new Map();
  for (const col of columns) {
    const th = h("th", { scope: "col", class: col.align === "end" ? "is-end" : null });
    if (col.sortable) {
      const btn = h("button", { type: "button", class: "th-sort", onClick: () => {
        if (state.sortKey === col.key) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        else { state.sortKey = col.key; state.sortDir = "asc"; }
        update();
      } }, col.label, h("span", { class: "th-sort__mark", "aria-hidden": "true" }));
      sortButtons.set(col.key, th);
      th.append(btn);
    } else th.append(col.label);
    headRow.append(th);
  }
  thead.append(headRow);
  const tbody = h("tbody");
  const table = h("table", { class: "table" }, h("caption", { class: "sr-only" }, label), thead, tbody);
  const wrap = h("div", { class: "table-wrap", role: "region", tabindex: "0", "aria-label": `${label} table` }, table);
  const count = h("p", { class: "table-count", "aria-live": "polite" });
  const empty = emptyState({ title: "Nothing to show", message: emptyMessage });
  const prev = button({ label: "Previous", iconName: "chevronLeft", size: "sm", onClick: () => { state.page -= 1; update(); } });
  const next = button({ label: "Next", iconName: "chevronRight", size: "sm", onClick: () => { state.page += 1; update(); } });
  const pageInfo = h("span", { class: "pagination__info" });
  const pagination = h("nav", { class: "pagination", "aria-label": `${label} pagination` }, prev, pageInfo, next);

  function update() {
    const list = queryRows(rows, { query: state.query, searchKeys, filters: state.filters, sortKey: state.sortKey, sortDir: state.sortDir, sortValues });
    const view = paginate(list, state.page, pageSize);
    state.page = view.page;

    for (const [key, th] of sortButtons) th.setAttribute("aria-sort", state.sortKey === key ? (state.sortDir === "asc" ? "ascending" : "descending") : "none");
    clear(tbody);
    for (const row of view.items) {
      const tr = h("tr", { dataset: { key: String(row[rowKey]) } });
      columns.forEach((col, i) => {
        const content = col.render ? col.render(row) : row[col.key];
        tr.append(h(i === 0 ? "th" : "td", { scope: i === 0 ? "row" : null, class: col.align === "end" ? "is-end" : null }, content));
      });
      tbody.append(tr);
    }
    const none = list.length === 0;
    const filtered = Boolean(state.query) || Object.values(state.filters).some(Boolean);
    wrap.hidden = none; empty.hidden = !none; pagination.hidden = list.length <= pageSize; reset.hidden = !filtered;
    count.textContent = none ? "No results" : `Showing ${view.start + 1}\u2013${view.start + view.items.length} of ${list.length}${filtered ? ` (filtered from ${rows.length})` : ""}`;
    pageInfo.textContent = `Page ${view.page} of ${view.pages}`;
    prev.disabled = view.page <= 1; next.disabled = view.page >= view.pages;
    if (onStateChange) onStateChange({ query: state.query, filters: { ...state.filters }, sortKey: state.sortKey, sortDir: state.sortDir, page: state.page });
  }

  update();
  return h("div", { class: "data-table" },
    h("div", { class: "toolbar" }, h("div", { class: "search" }, icon("search", { size: 16 }), search), filterEls, reset),
    wrap, empty, h("div", { class: "table-foot" }, count, pagination));
}

/* Donut: segmented ring chart. Used for stage distribution and (single segment) for progress gauges.
   Every arc has a numeric equivalent in the legend or centre label, and the ring has a text alternative. */
const RING_R = 52;
const RING_C = 2 * Math.PI * RING_R;

export function donut({ segments, total, label, centerValue, centerLabel, size = 160, className = "" }) {
  const sum = Number.isFinite(total) ? total : segments.reduce((acc, s) => acc + s.value, 0);
  const svg = svgEl("svg", { viewBox: "0 0 120 120", class: "donut__svg", "aria-hidden": "true", focusable: "false" });
  svg.append(svgEl("circle", { class: "donut__track", cx: 60, cy: 60, r: RING_R }));
  const visible = segments.filter((s) => s.value > 0);
  const gap = visible.length > 1 ? 2.5 : 0;
  let offset = 0;
  if (sum > 0) {
    for (const seg of visible) {
      const length = (seg.value / sum) * RING_C;
      const draw = Math.max(length - gap, 0.5);
      svg.append(svgEl("circle", { class: `donut__seg donut__seg--${seg.tone}`, cx: 60, cy: 60, r: RING_R, "stroke-dasharray": `${draw.toFixed(2)} ${(RING_C - draw).toFixed(2)}`, "stroke-dashoffset": (-offset).toFixed(2) }));
      offset += length;
    }
  }
  const wrap = h("div", { class: `donut ${className}`.trim(), role: "img", "aria-label": label },
    svg, h("div", { class: "donut__center", "aria-hidden": "true" }, h("span", { class: "donut__value" }, centerValue), centerLabel ? h("span", { class: "donut__caption" }, centerLabel) : null));
  wrap.style.setProperty("--donut-size", `${size}px`);
  return wrap;
}

export function legendList(segments, { total } = {}) {
  return h("ul", { class: "legend legend--grid" }, segments.map((s) => h("li", { class: "legend__item" },
    h("span", { class: `legend__swatch stack__seg--${s.tone}`, "aria-hidden": "true" }), h("span", { class: "legend__label" }, s.label),
    h("strong", {}, String(s.value)), Number.isFinite(total) && total > 0 ? h("span", { class: "legend__pct" }, `${Math.round((s.value / total) * 100)}%`) : null)));
}

export function pipelineStrip(stages, { hrefFor, labelFor }) {
  return h("ol", { class: "pipe", "aria-label": "Stages in recorded order" }, stages.map((s, i) => h("li", { class: "pipe__item" },
    h("a", { class: `pipe__tick pipe__tick--${s.status}`, href: hrefFor(s), title: `${s.name}: ${labelFor(s)}`, "aria-label": `Stage ${i + 1} of ${stages.length}: ${s.name}, ${labelFor(s)}` }))));
}

export function statTile({ label, value, href, tone = "neutral", hint, iconName }) {
  return h("a", { class: `tile tile--${tone}`, href }, h("span", { class: "tile__icon", "aria-hidden": "true" }, icon(iconName, { size: 18 })),
    h("span", { class: "tile__value" }, String(value)), h("span", { class: "tile__label" }, label), hint ? h("span", { class: "tile__hint" }, hint) : null);
}

export function breadcrumb(items) {
  return h("nav", { class: "crumbs", "aria-label": "Breadcrumb" }, h("ol", {}, items.map((item) => h("li", {},
    item.href ? h("a", { class: "link", href: item.href }, item.label) : h("span", { "aria-current": "page" }, item.label)))));
}

export function callout({ tone = "info", title, message, iconName = "info" }) {
  return h("div", { class: `callout callout--${tone}`, role: "note" }, h("span", { class: "callout__icon", "aria-hidden": "true" }, icon(iconName, { size: 20 })),
    h("div", {}, h("p", { class: "callout__title" }, title), message ? h("p", { class: "callout__msg" }, message) : null));
}
