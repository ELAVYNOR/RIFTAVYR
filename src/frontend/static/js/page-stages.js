import { otherStages } from "./stage-results.js";
import { h } from "./dom.js";
import { badge, card, dataTable, demoBanner, pageHeader } from "./components.js";
import { presentation } from "./presentation.js";
import { formatDuration, titleCase } from "./format.js";
import { STAGE_STATUSES, STATUS_META } from "./model.js";
import { stagePath } from "./routes.js";
import { stageProgress, statusBadge } from "./stage-ui.js";
import { queryToState, stateToQuery } from "./tablelogic.js";

export function stagesPage(ctx) {
  const { data, route, syncQuery, prefs } = ctx;
  const rows = data.stages.map((s) => ({ ...s, componentName: (data.components.find((c) => c.id === s.component) || { name: titleCase(s.component) }).name, issueCount: s.errorCount + s.warningCount, sortPct: s.pct }));
  const componentIds = [...new Set(data.stages.map((s) => s.component))];
  const statusOptions = [...STAGE_STATUSES, ...(rows.some((r) => r.status === "unknown") ? ["unknown"] : [])];
  const filterOptions = { status: statusOptions, component: componentIds };
  const sortKeys = ["name", "componentName", "status", "progress", "duration", "issueCount"];
  const initial = queryToState(route?.query, { filterOptions, sortKeys });
  const descriptor = data.stages.length === 1 ? "1 stage" : `${data.stages.length} stages`;

  return h("div", { class: "page" },
    pageHeader({ title: "Stages", description: `${descriptor} in this ${presentation(data.meta?.mode).runNoun}. Filters change the view only, never the run.` }), demoBanner(data.meta),
    otherStages(ctx),
    card({ body: dataTable({
      label: "Stages", rows, searchKeys: ["id", "name", "componentName"], pageSize: prefs?.pageSize || 8, initial,
      emptyMessage: data.stages.length ? "No stages match the current search and filters." : "The run has not reported any stages yet.",
      onStateChange: (state) => syncQuery?.(stateToQuery(state, ["status", "component"])),
      filters: [
        { key: "status", label: "Status", options: statusOptions.map((value) => ({ value, label: STATUS_META[value].label })) },
        { key: "component", label: "Component", options: componentIds.map((value) => ({ value, label: (data.components.find((c) => c.id === value) || { name: titleCase(value) }).name })) },
      ],
      columns: [
        { key: "name", label: "Stage", sortable: true, render: (r) => h("a", { class: "link stage-link", href: stagePath(r.id) }, r.name, h("span", { class: "stage-link__id mono" }, r.id)) },
        { key: "componentName", label: "Component", sortable: true },
        { key: "status", label: "Status", sortable: true, render: (r) => statusBadge(r.status) },
        { key: "progress", label: "Progress", sortable: true, sortValue: (r) => (r.status === "skipped" ? null : r.pct), render: (r) => stageProgress(r, { compact: false }) },
        { key: "duration", label: "Duration", sortable: true, align: "end", sortValue: (r) => r.durationSeconds, render: (r) => (r.durationSeconds === null ? "\u2014" : `${formatDuration(r.durationSeconds)}${r.durationLive ? " so far" : ""}`) },
        { key: "issueCount", label: "Issues", sortable: true, align: "end", render: (r) => (r.issueCount ? badge(r.errorCount ? "error" : "warning", { label: String(r.issueCount) }) : "0") },
      ] }) }));
}
