import { h } from "./dom.js";
import { badge, button, callout, card, dataTable, demoBanner, emptyState, metricList, openDialog, pageHeader } from "./components.js";
import { formatDateTime, titleCase } from "./format.js";
import { SEVERITIES } from "./model.js";
import { confirmationCounts, confirmationOf, facetOptions, findingRows, findingsEmptyState, findingsTotalLabel } from "./findings-logic.js";
import { fileEntries } from "./files-model.js";
import { openFilePreview } from "./page-files.js";
import { routePath, stagePath } from "./routes.js";
import { queryToState, stateToQuery } from "./tablelogic.js";

const CONFIRM_META = {
  confirmed: { label: "Confirmed", tone: "success", note: "A reviewer recorded this finding as confirmed." },
  unconfirmed: { label: "Unconfirmed", tone: "warning", note: "Not verified. Treat this as a lead, not a result." },
  unknown: { label: "Unknown", tone: "neutral", note: "No confirmation state was recorded for this finding." },
};
const confirmBadge = (value) => badge(value, { label: CONFIRM_META[value].label, tone: CONFIRM_META[value].tone });

function tile(label, value, hint) {
  return h("div", { class: "kpi" }, h("p", { class: "kpi__label" }, label), h("p", { class: "kpi__value kpi__value--sm" }, value), hint ? h("p", { class: "kpi__hint" }, hint) : null);
}

function detailDialog(finding, data) {
  let dialog = null;
  const close = () => dialog?.close();
  const files = fileEntries(data);
  const report = finding.report ? files.find((f) => f.id === finding.report) : null;
  const stage = finding.stage ? data.stageById.get(finding.stage) : null;
  const meta = CONFIRM_META[finding.confirmation];
  const body = h("div", { class: "finding-detail" },
    h("p", {}, finding.summary || "No summary was recorded."),
    callout({ tone: finding.confirmation === "confirmed" ? "success" : "warning", iconName: finding.confirmation === "confirmed" ? "check" : "alert", title: `${meta.label}.`, message: meta.note }),
    metricList([
      { label: "Severity", value: badge(finding.severity) },
      { label: "Status", value: titleCase(finding.status) },
      { label: "Component", value: h("a", { class: "link", href: routePath(finding.component), onClick: close }, finding.componentName) },
      { label: "Stage", value: stage ? h("a", { class: "link", href: stagePath(stage.id), onClick: close }, stage.name) : finding.stage ? `${finding.stage} (not in this snapshot)` : "Not linked" },
      { label: "Discovered", value: finding.discovered ? formatDateTime(finding.discovered) : "Unknown" },
    ]),
    h("p", { class: "list__meta" }, "Summaries are sanitized. No raw evidence or request content is stored on this page."),
    report ? h("div", { class: "row-actions" }, h("span", {}, `Report: ${report.name}`), button({ label: "Preview report", size: "sm", onClick: () => openFilePreview(report) }))
      : h("p", { class: "list__meta" }, finding.report ? "The referenced report is not part of this snapshot." : "No report is referenced for this finding."));
  dialog = openDialog({ title: finding.title, body });
}

export function findingsPage({ data, route, prefs, syncQuery }) {
  const names = new Map(data.components.map((c) => [c.id, c.name]));
  const rows = findingRows(data.findings, names);
  const counts = confirmationCounts(rows);
  const statuses = facetOptions(rows, "status");
  const components = facetOptions(rows, "component");
  const initial = queryToState(route?.query, { filterOptions: { severity: [...SEVERITIES], status: statuses, component: components, confirmation: Object.keys(CONFIRM_META) }, sortKeys: ["id", "title", "severity", "componentName", "status", "confirmation", "discovered"] });
  const sevRank = Object.fromEntries(SEVERITIES.map((k, i) => [k, i]));
  const summary = data.summary.findings;

  const body = rows.length === 0
    ? emptyState({ ...findingsEmptyState(data), iconName: "findings" })
    : dataTable({
      label: "Findings", rows, pageSize: prefs?.pageSize || 25, searchKeys: ["id", "title", "summary", "componentName"], initial,
      onStateChange: (state) => syncQuery?.(stateToQuery(state, ["severity", "status", "component", "confirmation"])),
      filters: [
        { key: "severity", label: "Severity", options: SEVERITIES.map((v) => ({ value: v, label: titleCase(v) })) },
        { key: "status", label: "Status", options: statuses.map((v) => ({ value: v, label: titleCase(v) })) },
        { key: "component", label: "Component", options: components.map((v) => ({ value: v, label: names.get(v) || v })) },
        { key: "confirmation", label: "Confirmation", options: Object.entries(CONFIRM_META).map(([value, m]) => ({ value, label: m.label })) },
      ],
      columns: [
        { key: "id", label: "ID", sortable: true, render: (r) => h("span", { class: "mono" }, r.id) },
        { key: "title", label: "Title", sortable: true },
        { key: "severity", label: "Severity", sortable: true, sortValue: (r) => sevRank[r.severity] ?? 99, render: (r) => badge(r.severity) },
        { key: "componentName", label: "Component", sortable: true },
        { key: "status", label: "Status", sortable: true, render: (r) => titleCase(r.status) },
        { key: "confirmation", label: "Confirmation", sortable: true, render: (r) => confirmBadge(confirmationOf(r)) },
        { key: "discovered", label: "Discovered", sortable: true, render: (r) => (r.discovered ? formatDateTime(r.discovered) : "Unknown") },
        { key: "view", label: "Details", render: (r) => button({ label: "View", size: "sm", ariaLabel: `View details for ${r.title}`, onClick: () => detailDialog(r, data) }) },
      ],
    });

  return h("div", { class: "page" },
    pageHeader({ title: "Findings", description: "Read-only summaries of recorded findings. Nothing here confirms, fixes or runs anything." }), demoBanner(data.meta),
    h("div", { class: "grid grid--kpi" },
      tile("Total", findingsTotalLabel(data), `${summary.open} open`),
      ...SEVERITIES.map((k) => tile(titleCase(k), String(summary.bySeverity[k]))),
      tile("Confirmed", String(counts.confirmed)), tile("Unconfirmed", String(counts.unconfirmed)), tile("Unknown", String(counts.unknown))),
    card({ title: "All findings", subtitle: "Unconfirmed and unknown items are labeled and are not verified results.", body }));
}
