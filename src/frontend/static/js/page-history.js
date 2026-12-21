import { h } from "./dom.js";
import { badge, breadcrumb, button, callout, card, dataTable, demoBanner, emptyState, metricList, pageHeader, progressBar } from "./components.js";
import { presentation } from "./presentation.js";
import { formatDateTime, formatDuration, titleCase } from "./format.js";
import { fileEntries } from "./files-model.js";
import { downloadControl, openFilePreview } from "./page-files.js";
import { STATUS_META } from "./model.js";
import { routePath, runPath } from "./routes.js";
import { queryToState, stateToQuery } from "./tablelogic.js";

const link = (path, text) => h("a", { class: "link", href: path }, text);
const RUN_STATUSES = ["running", "complete", "partial", "failed"];
const pct = (done, total) => (total > 0 ? Math.round((done / total) * 100) : 0);

export function runHistoryPage({ data, route, prefs, syncQuery }) {
  const rows = data.history.map((r) => ({ ...r, stages: `${r.stages_done}/${r.stages_total}` }));
  const statuses = [...new Set(rows.map((r) => r.status))].sort();
  const initial = queryToState(route?.query, { filterOptions: { status: statuses }, sortKeys: ["id", "started", "status", "duration_s", "findings"] });
  const body = rows.length === 0
    ? emptyState({ title: "No previous runs", message: "No run records are available in this snapshot.", iconName: "history" })
    : dataTable({
      label: "Run history", rows, pageSize: prefs?.pageSize || 25, searchKeys: ["id", "status", "note"], initial,
      onStateChange: (state) => syncQuery?.(stateToQuery(state, ["status"])),
      filters: [{ key: "status", label: "Status", options: statuses.map((s) => ({ value: s, label: titleCase(s) })) }],
      columns: [
        { key: "id", label: "Run", sortable: true, render: (r) => h("span", {}, link(runPath(r.id), r.id), r.id === data.run.id ? h("span", { class: "list__meta" }, " (current)") : null) },
        { key: "started", label: "Started", sortable: true, render: (r) => formatDateTime(r.started) },
        { key: "status", label: "Status", sortable: true, render: (r) => badge(r.status) },
        { key: "duration_s", label: "Duration", sortable: true, align: "end", render: (r) => (Number.isFinite(r.duration_s) ? formatDuration(r.duration_s) : "Unknown") },
        { key: "stages", label: "Stages", render: (r) => r.stages },
        { key: "findings", label: "Findings", sortable: true, align: "end" },
        { key: "open", label: "Details", render: (r) => link(runPath(r.id), "Open") },
      ],
    });
  return h("div", { class: "page" },
    pageHeader({ title: "Run History", description: "Recorded summaries of current and previous runs. Opening a run only displays it." }), demoBanner(data.meta),
    card({ title: "Runs", subtitle: `${rows.length} recorded`, body }));
}

export function runDetailPage({ data, route, navigate }) {
  const id = route?.params?.id;
  const run = data.history.find((r) => r.id === id);
  const crumbs = [{ label: "Run history", href: routePath("run-history") }, { label: id || "Unknown" }];
  if (!run) {
    return h("div", { class: "page" }, breadcrumb(crumbs), pageHeader({ title: "Run not found" }),
      emptyState({ title: `No run with id "${id}"`, message: "It may not be part of this snapshot.", iconName: "history" }), h("p", {}, link(routePath("run-history"), "Back to run history")));
  }
  const current = run.id === data.run.id;
  const files = new Map(fileEntries(data).map((f) => [f.id, f]));
  const names = new Map(data.components.map((c) => [c.id, c.name]));
  const comps = Array.isArray(run.components) ? run.components : [];
  const reports = Array.isArray(run.reports) ? run.reports : [];
  const switcher = h("div", { class: "field run-switch" }, h("label", { for: "run-switch" }, "Switch run (view only)"),
    h("select", { class: "select", id: "run-switch", onChange: (e) => navigate?.(runPath(e.target.value)) },
      data.history.map((r) => h("option", { value: r.id, selected: r.id === run.id }, `${r.id} (${titleCase(r.status)})`))));

  const stageBody = current
    ? h("div", {}, progressBar({ value: pct(data.summary.counts.complete, data.stages.length), label: "Stages complete" }),
      metricList(Object.keys(STATUS_META).filter((k) => data.summary.counts[k] > 0).map((k) => ({ label: STATUS_META[k].label, value: String(data.summary.counts[k]) }))),
      link(routePath("stages"), "Open stages"))
    : h("div", {}, progressBar({ value: pct(run.stages_done, run.stages_total), label: `${run.stages_done} of ${run.stages_total} stages complete` }),
      h("p", { class: "list__meta" }, "Per-stage detail was not retained for this run."));

  return h("div", { class: "page" }, breadcrumb(crumbs),
    pageHeader({ title: run.id, description: run.note || null, actions: badge(run.status) }), demoBanner(data.meta), switcher,
    callout({ tone: current ? "info" : "neutral", iconName: "info", title: current ? "This is the run shown on the Dashboard." : "Previous run: recorded summary only.", message: "Viewing a run does not start, replay or change anything." }),
    h("div", { class: "grid grid--two" },
      card({ title: "Summary", body: metricList([
        { label: "Started", value: formatDateTime(run.started) },
        { label: "Duration", value: Number.isFinite(run.duration_s) ? formatDuration(run.duration_s) : "Unknown" },
        { label: "Findings recorded", value: Number.isFinite(run.findings) ? String(run.findings) : "Not recorded" }]) }),
      card({ title: "Stages", body: stageBody })),
    h("div", { class: "grid grid--two" },
      card({ title: "Components", body: comps.length
        ? h("ul", { class: "list" }, comps.map((c) => h("li", { class: "list__item" }, h("p", { class: "list__title" }, link(routePath(c.id), names.get(c.id) || c.id)), badge(c.status))))
        : emptyState({ title: "Not recorded", message: "No component summary was kept for this run.", iconName: "inbox" }) }),
      card({ title: "Reports", subtitle: presentation(data.meta?.mode).reportsSubtitle, body: reports.length
        ? h("ul", { class: "list" }, reports.map((r) => { const f = files.get(r.file); return h("li", { class: "list__item" },
          h("div", {}, h("p", { class: "list__title" }, r.label), h("p", { class: "list__meta" }, f ? f.name : "Referenced file is not in this snapshot")),
          f ? h("div", { class: "row-actions" }, button({ label: "Preview", size: "sm", ariaLabel: `Preview ${f.name}`, onClick: () => openFilePreview(f) }), downloadControl(f)) : badge("unavailable", { label: "Unavailable", tone: "neutral" })); }))
        : emptyState({ title: "No reports", message: "No report was recorded for this run.", iconName: "files" }) })),
    h("p", {}, link(routePath("run-history"), "Back to run history")));
}
