import { h } from "./dom.js";
import { badge, breadcrumb, button, callout, card, dataTable, demoBanner, emptyState, metricList, pageHeader } from "./components.js";
import { formatAgo, formatDateTime, formatDuration, formatNumber, titleCase } from "./format.js";
import { SCOPE_CLASSES, SEVERITIES } from "./model.js";
import { COMPONENT_NOTICES, EVENT_LEVELS, componentView, itemTone, resolveRef } from "./component-model.js";
import { COMPONENT_ROUTE_IDS, ROUTES, routePath, stagePath } from "./routes.js";
import { artifactList, previewDialog } from "./page-stage-detail.js";
import { statusBadge } from "./stage-ui.js";
import { queryToState, stateToQuery } from "./tablelogic.js";

const link = (path, label) => h("a", { class: "link", href: path }, label);
const label = (id) => (ROUTES.find((r) => r.id === id) || { label: titleCase(id) }).label;
const statusLabel = (status) => titleCase(status);
const toneBadge = (status) => badge(status, { label: statusLabel(status), tone: itemTone(status) });
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// A missing value is shown as "Unavailable"; a recorded zero is shown as 0.
function valueNode(value, unit = "") {
  if (value === null || value === undefined) return h("span", { class: "unavail", title: "Not reported by the data source. This is not zero." }, "Unavailable");
  const shown = typeof value === "number" ? formatNumber(value) : value;
  return h("span", {}, unit ? `${shown} ${unit}` : shown);
}

const metricRows = (metrics) => metricList(metrics.map((m) => ({ label: m.hint ? `${m.label} (${m.hint})` : m.label, value: valueNode(m.value, m.unit) })));

function emptyCard(title, message, iconName = "inbox") {
  return card({ title, body: emptyState({ title: "Not supplied", message, iconName }) });
}

function banners(view, data) {
  const { comp, detail } = view;
  const out = [];
  if (view.unavailable) out.push(callout({ tone: "danger", iconName: "alert", title: "This component is unavailable.", message: "Figures below are the last recorded values and may not reflect the current state." }));
  else if (comp.status === "degraded") out.push(callout({ tone: "warning", iconName: "alert", title: "This component is degraded.", message: "It is reporting, but some recorded figures indicate reduced service." }));
  else if (comp.status === "unknown") out.push(callout({ tone: "neutral", iconName: "info", title: "Health is not recognised.", message: "The data source reported a health value this monitor does not recognise." }));
  else if (comp.status === "idle") out.push(callout({ tone: "neutral", iconName: "clock", title: "This component is idle.", message: "No work is recorded as in progress for it right now." }));
  if (view.stale) out.push(callout({ tone: "warning", iconName: "clock", title: "Data may be stale.", message: `Last update was ${formatAgo(comp.updated, data.snapshotMs)}, older than the ${formatDuration(detail.staleAfterS)} freshness window.` }));
  if (view.errorCount > 0 && view.attention === "errors") out.push(callout({ tone: "danger", iconName: "x", title: `${plural(view.errorCount, "error")} recorded.`, message: "See Errors and warnings below." }));
  if (!detail.present) out.push(callout({ tone: "neutral", iconName: "info", title: "No detail summary was supplied.", message: "Only the basic health record is available for this component." }));
  return out;
}

function kpis(view, data) {
  const { comp, detail, stages, stageSummary } = view;
  const tile = (name, value) => h("div", { class: "kpi" }, h("p", { class: "kpi__label" }, name), h("p", { class: "kpi__value kpi__value--sm" }, value));
  return h("div", { class: "grid grid--kpi" },
    tile("Health", badge(comp.status)),
    tile("Availability", detail.availability ? toneBadge(detail.availability) : h("span", { class: "unavail" }, "Not reported")),
    tile("Last update", comp.updated ? h("span", {}, formatDateTime(comp.updated), h("span", { class: "list__meta comp-ago" }, ` (${formatAgo(comp.updated, data.snapshotMs)})`)) : h("span", { class: "unavail" }, "Unknown")),
    tile("Assigned stages", stages.length ? `${stageSummary.counts.complete} of ${stages.length} complete` : "None assigned"));
}

function sectionCard(view, data, section) {
  const body = section.kind === "metrics"
    ? (section.metrics.length ? metricRows(section.metrics) : emptyState({ title: "No figures", message: "The data source supplied no figures for this section.", iconName: "inbox" }))
    : (section.items.length ? h("ul", { class: "list" }, section.items.map((item) => itemRow(data, item))) : emptyState({ title: "Nothing recorded", message: "No entries are recorded in this section.", iconName: "inbox" }));
  return card({ title: section.title, subtitle: section.note || null, body });
}

function refControl(data, ref) {
  if (!ref) return null;
  const hit = resolveRef(data, ref);
  if (!hit) return badge("unavailable", { label: "Not in snapshot", tone: "neutral" });
  if (hit.type === "stage") return link(stagePath(hit.stage.id), "View stage");
  return button({ label: "Preview", size: "sm", ariaLabel: `Preview ${hit.file.name}`, onClick: () => previewDialog(hit.file) });
}

function itemRow(data, item) {
  return h("li", { class: "list__item" },
    h("div", {}, h("p", { class: "list__title" }, item.label), item.detail ? h("p", { class: "list__meta" }, item.detail) : null),
    h("div", { class: "row-actions" }, refControl(data, item.ref), item.status ? toneBadge(item.status) : null));
}

function stagesCard(view) {
  return card({ title: "Stages", subtitle: view.stages.length ? `${view.stages.length} assigned` : null, body: view.stages.length
    ? h("ul", { class: "list" }, view.stages.map((s) => h("li", { class: "list__item" },
      h("div", {}, h("p", { class: "list__title" }, link(stagePath(s.id), s.name)), h("p", { class: "list__meta" }, s.durationSeconds === null ? "Duration unknown" : `${formatDuration(s.durationSeconds)}${s.durationLive ? " so far" : ""}`)), statusBadge(s.status))))
    : emptyState({ title: "No stages", message: "No stages are assigned to this component.", iconName: "stages" }) });
}

function findingsCard(view) {
  const rows = SEVERITIES.map((key) => ({ label: titleCase(key), value: String(view.bySeverity[key]) }));
  return card({ title: "Findings", subtitle: `${view.findings.length} reported`, actions: link(routePath("findings"), "All findings"), body: view.findings.length
    ? [metricList(rows), h("ul", { class: "list list--divided" }, view.findings.map((f) => h("li", { class: "list__item" }, h("div", {}, h("p", { class: "list__title" }, f.title), h("p", { class: "list__meta" }, titleCase(f.status))), badge(f.severity))))]
    : emptyState({ title: "No findings reported", message: "Nothing has been recorded for this component. This does not mean it is clean.", iconName: "findings" }) });
}

function scopeCard(data) {
  if (!data.scope.available) return emptyCard("Scope classifications", "The data source did not supply recorded scope classifications.", "target");
  return card({ title: "Scope classifications", subtitle: data.scope.label || "Recorded values, read-only", body: [
    metricList([...SCOPE_CLASSES.map((c) => ({ label: c.label, value: String(data.scope.counts[c.key]) })), { label: "Total recorded", value: String(data.scope.total) }]),
    h("p", { class: "list__meta" }, "Not evaluated means unknown, not safe. These counts are recorded values, not decisions made here.")] });
}

function errorsCard(view) {
  return card({ title: "Errors and warnings", subtitle: `${plural(view.errorCount, "error")}, ${plural(view.warningCount, "warning")}`, body: view.errors.length
    ? h("ul", { class: "list" }, view.errors.map((e) => h("li", { class: "list__item" },
      h("div", {}, h("p", { class: "list__title" }, e.message),
        h("p", { class: "list__meta" }, e.recovery ? `Recovery: ${e.recovery}` : e.stageId ? h("span", {}, "From stage ", link(stagePath(e.stageId), e.stageName)) : "Component summary")),
      badge(e.level, { label: titleCase(e.level) }))))
    : emptyState({ title: "Nothing recorded", message: "No errors or warnings are recorded for this component.", iconName: "check" }) });
}

function eventsCard(view, route, syncQuery) {
  if (!view.events.length) return card({ title: "Recent events", body: emptyState({ title: "No events", message: "No sanitized events are recorded for this component.", iconName: "logs" }) });
  const initial = queryToState(route?.query, { filterOptions: { level: EVENT_LEVELS }, sortKeys: ["ts", "level"] });
  return card({ title: "Recent events", subtitle: "Sanitized summaries, newest first", body: dataTable({
    label: "Events", rows: view.events, searchKeys: ["message"], pageSize: 5, initial,
    onStateChange: (state) => syncQuery?.(stateToQuery(state, ["level"])),
    filters: [{ key: "level", label: "Level", options: EVENT_LEVELS.map((value) => ({ value, label: titleCase(value) })) }],
    columns: [
      { key: "ts", label: "Time", sortable: true, render: (r) => formatDateTime(r.ts) },
      { key: "level", label: "Level", sortable: true, render: (r) => badge(r.level) },
      { key: "message", label: "Message" },
    ] }) });
}

function reportsCard(view, data) {
  const reports = view.detail.reports;
  return card({ title: "Reports and artifacts", subtitle: "Availability and metadata only", actions: link(routePath("output-files"), "All output files"), body: [
    reports.length ? h("ul", { class: "list" }, reports.map((r) => h("li", { class: "list__item" }, h("p", { class: "list__title" }, r.label), h("div", { class: "row-actions" }, r.status === "available" ? refControl(data, r.ref) : null, toneBadge(r.status)))))
      : h("p", { class: "list__meta" }, "No report availability was supplied for this component."),
    h("h3", { class: "card__subhead" }, "Linked output files"),
    artifactList(data, view.files)] });
}

function neighbours(id) {
  const index = COMPONENT_ROUTE_IDS.indexOf(id);
  const prev = COMPONENT_ROUTE_IDS[index - 1];
  const next = COMPONENT_ROUTE_IDS[index + 1];
  return h("nav", { class: "stage-nav", "aria-label": "Neighbouring components" },
    prev ? h("a", { class: "stage-nav__link", href: routePath(prev) }, h("span", { class: "stage-nav__dir" }, "Previous"), label(prev)) : h("span", {}),
    next ? h("a", { class: "stage-nav__link stage-nav__link--next", href: routePath(next) }, h("span", { class: "stage-nav__dir" }, "Next"), label(next)) : null);
}

export function componentPage(id) {
  return ({ data, route, syncQuery }) => {
    const view = componentView(data, id);
    const crumbs = [{ label: "Dashboard", href: routePath("dashboard") }, { label: view.found ? view.comp.name : label(id) }];
    if (!view.found) {
      return h("div", { class: "page" }, breadcrumb(crumbs), pageHeader({ title: label(id) }), demoBanner(data.meta),
        emptyState({ title: "No data for this component", message: "The data source did not include it in this snapshot.", iconName: "inbox" }), neighbours(id));
    }
    const { comp, detail } = view;
    const sections = detail.sections.map((s) => sectionCard(view, data, s));
    return h("div", { class: "page", dataset: { component: id } },
      breadcrumb(crumbs),
      pageHeader({ title: comp.name, description: comp.summary || null, actions: badge(comp.status) }), demoBanner(data.meta),
      ...banners(view, data),
      callout({ tone: "info", iconName: "info", title: "Read-only monitoring", message: COMPONENT_NOTICES[id] }),
      kpis(view, data),
      h("div", { class: "grid grid--two" },
        card({ title: "Status metrics", body: view.legacyMetrics.length ? metricRows(view.legacyMetrics) : emptyState({ title: "No metrics", message: "No status metrics were supplied.", iconName: "inbox" }) }),
        detail.facts.length ? card({ title: "Details", body: metricList(detail.facts.map((f) => ({ label: f.label, value: f.value || valueNode(null) }))) }) : emptyCard("Details", "No configuration or metadata labels were supplied.")),
      sections.length ? h("div", { class: "grid grid--two" }, sections) : emptyCard("Component summary", "The data source supplied no detailed sections for this component."),
      h("div", { class: "grid grid--two" }, stagesCard(view), id === "security-analyzer" ? scopeCard(data) : errorsCard(view)),
      id === "security-analyzer" ? h("div", { class: "grid grid--two" }, findingsCard(view), errorsCard(view)) : findingsCard(view),
      eventsCard(view, route, syncQuery),
      reportsCard(view, data),
      neighbours(id));
  };
}
