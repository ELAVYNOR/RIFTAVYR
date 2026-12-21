import { h } from "./dom.js";
import { badge, card, callout, demoBanner, donut, emptyState, legendList, metricList, infoTip, pageHeader, pipelineStrip, progressBar, stackedBar, statTile } from "./components.js";
import { presentation } from "./presentation.js";
import { formatAgo, formatBytes, formatDateTime, formatDuration, formatNumber, formatPercent } from "./format.js";
import { SCOPE_CLASSES, SEVERITIES, STATUS_META } from "./model.js";
import { routePath, stagePath } from "./routes.js";
import { findingsEmptyState } from "./findings-logic.js";
import { scopeBadge, segmentsFor, statusBadge } from "./stage-ui.js";

const link = (path, text) => h("a", { class: "link", href: path }, text);

function dataNotice(data) {
  if (!data.dataIssues.length) return null;
  const shown = data.dataIssues.slice(0, 4);
  return h("div", { class: "notice", role: "note" },
    callout({ tone: "warning", iconName: "alert", title: `${data.dataIssues.length} data ${data.dataIssues.length === 1 ? "issue was" : "issues were"} found in the snapshot`, message: "Affected records are excluded or shown as unknown. Nothing was filled in." }),
    h("ul", { class: "notice__list" }, shown.map((i) => h("li", {}, i.message)), data.dataIssues.length > shown.length ? h("li", {}, `And ${data.dataIssues.length - shown.length} more.`) : null));
}

function hero(data) {
  const { run, summary: s, elapsed } = data;
  const progress = s.progress;
  const known = progress.value !== null;
  const stat = (label, value) => h("div", { class: "hero__stat" }, h("dt", {}, label), h("dd", {}, value));
  const gauge = donut({
    segments: known ? [{ value: progress.value, tone: "accent" }] : [], total: 100, size: 176, className: "donut--hero",
    label: known ? `${progress.label}: ${formatPercent(progress.value)}. ${progress.detail}` : `Overall progress is unknown. ${progress.detail}`,
    centerValue: known ? formatPercent(progress.value) : "\u2014", centerLabel: known ? progress.label : "Unknown",
  });
  return h("section", { class: "hero", "aria-labelledby": "hero-title" },
    h("div", { class: "hero__main" },
      h("p", { class: "hero__eyebrow" }, "Current run"),
      h("div", { class: "hero__titlerow" }, h("h2", { class: "hero__title mono", id: "hero-title" }, run.id), statusBadge(run.status)),
      h("p", { class: "hero__scope" }, run.scope || "No scope label supplied"),
      h("dl", { class: "hero__stats" },
        stat("Elapsed", elapsed.seconds === null ? "Unknown" : `${formatDuration(elapsed.seconds)}${elapsed.live ? " so far" : ""}`),
        stat("Started", run.started ? formatDateTime(run.started) : "Unknown"),
        stat("Snapshot", data.meta.generated ? formatDateTime(data.meta.generated) : "Unknown"),
        stat("Stages", formatNumber(s.total)))),
    h("div", { class: "hero__gauge" }, gauge, h("p", { class: "hero__detail" }, progress.detail)));
}

function statusTiles(data) {
  const { counts, total } = data.summary;
  const tile = (key, label, iconName) => statTile({ label, value: counts[key], href: `${routePath("stages")}?status=${key}`, tone: STATUS_META[key].tone, iconName, hint: total ? `${formatPercent((counts[key] / total) * 100)} of stages` : "No stages" });
  return h("section", { class: "tiles", "aria-label": "Stage totals by status" },
    statTile({ label: "Total stages", value: total, href: routePath("stages"), tone: "accent", iconName: "layers", hint: "View all stages" }),
    tile("complete", "Complete", "check"), tile("running", "Running", "play"), tile("warning", "Warning", "alert"), tile("partial", "Partial", "alert"),
    tile("failed", "Failed", "x"), tile("pending", "Pending", "hourglass"), tile("skipped", "Skipped", "ban"));
}

function pipelineCard(data) {
  if (!data.stages.length) return card({ title: "Stage pipeline", body: emptyState({ title: "No stages reported", message: "The run has not reported any stage yet. Totals and progress stay unknown until it does.", iconName: "layers" }) });
  return card({ title: "Stage pipeline", subtitle: "Every stage in recorded order. Select one for details.", actions: link(routePath("stages"), "Open stage list"),
    body: [pipelineStrip(data.stages, { hrefFor: (s) => stagePath(s.id), labelFor: (s) => STATUS_META[s.status].label }), legendList(segmentsFor(data.stages).filter((x) => x.value > 0 || data.stages.length === 0))] });
}

function progressCard(data) {
  const s = data.summary;
  const rows = [
    { label: "Stages complete", value: s.countable ? `${s.counts.complete} of ${s.countable}` : "Unknown" },
    { label: "Skipped (excluded)", value: String(s.counts.skipped) },
    { label: "Stages with work counts", value: s.countable ? `${s.stagesWithCounts} of ${s.countable}` : "Unknown" },
    { label: "Work items done", value: s.items.total ? `${s.items.done} of ${s.items.total}` : "Unknown" },
  ];
  return card({ title: "How progress is calculated", subtitle: "Derived from recorded counts only", body: [
    h("div", { class: "labelled-bar" }, h("p", { class: "labelled-bar__label" }, "Stage completion"), progressBar({ value: s.stagePct, label: "Stage completion", tone: "success" })),
    h("div", { class: "labelled-bar" }, h("p", { class: "labelled-bar__label" }, "Work items, reporting stages only", infoTip("Covers only stages that report counts. It is the headline figure when every counted stage reports counts.")), progressBar({ value: s.itemPct, label: "Work-item progress", tone: "info" })),
    metricList(rows),
    s.stagesWithoutCounts > 0 ? callout({ tone: "info", title: `${s.stagesWithoutCounts} ${s.stagesWithoutCounts === 1 ? "stage reports" : "stages report"} no work counts`, message: "Their progress is indeterminate, so the headline uses stage completion instead of guessing." }) : null ] });
}

function distributionCard(data) {
  const s = data.summary;
  const segments = segmentsFor(data.stages);
  return card({ title: "Stage distribution", subtitle: "Stages by recorded status", body: s.total === 0 ? emptyState({ title: "No stages to chart", iconName: "layers" }) : h("div", { class: "split" },
    donut({ segments, label: `Stage distribution: ${segments.filter((x) => x.value > 0).map((x) => `${x.label} ${x.value}`).join(", ")}`, centerValue: String(s.total), centerLabel: s.total === 1 ? "stage" : "stages", size: 150 }),
    legendList(segments, { total: s.total })) });
}

function componentCard(data) {
  return card({ title: "Component health", subtitle: "Reported by each component", body: h("div", { class: "comps" }, data.components.map((c) => {
    const own = data.stages.filter((st) => st.component === c.id);
    return h("a", { class: `comp comp--${c.status}`, href: routePath(c.id) },
      h("div", { class: "comp__head" }, h("p", { class: "comp__name" }, c.name), badge(c.status)),
      h("p", { class: "comp__summary" }, c.summary),
      h("p", { class: "comp__meta" }, own.length ? `${own.filter((x) => x.status === "complete").length} of ${own.length} stages complete` : "No stages assigned", " \u00b7 ", c.updated ? `Updated ${formatAgo(c.updated, data.snapshotMs)}` : "Update time unknown"));
  })) });
}

function findingsCard(data) {
  const f = data.summary.findings;
  const max = Math.max(1, ...SEVERITIES.map((k) => f.bySeverity[k]));
  return card({ title: "Findings", subtitle: data.reportState && data.reportState.status !== "published" ? "No report published" : `${f.total} reported, ${f.open} open`, actions: link(routePath("findings"), "View findings"), body: f.total === 0 ? emptyState({ ...findingsEmptyState(data), iconName: "findings" }) :
    h("ul", { class: "bars" }, SEVERITIES.map((k) => h("li", { class: "bars__row" }, badge(k), h("span", { class: "bars__track", "aria-hidden": "true" }, (() => { const fill = h("span", { class: `bars__fill bars__fill--${k}` }); fill.style.setProperty("width", `${(f.bySeverity[k] / max) * 100}%`); return fill; })()), h("strong", { class: "bars__n" }, String(f.bySeverity[k]))))) });
}

function issuesCard(data) {
  const { errors, warnings, rows } = data.summary.issues;
  return card({ title: "Errors and warnings", subtitle: `${errors} ${errors === 1 ? "error" : "errors"}, ${warnings} ${warnings === 1 ? "warning" : "warnings"} recorded on stages`, body: rows.length === 0 ? emptyState({ title: "No errors or warnings recorded", iconName: "check" }) :
    h("ul", { class: "list" }, rows.slice(0, 6).map((i) => h("li", { class: "list__item" }, h("div", {}, h("p", { class: "list__title" }, i.message), h("p", { class: "list__meta" }, link(stagePath(i.stageId), i.stageName))), badge(i.level === "error" ? "error" : "warning", { label: i.level === "error" ? "Error" : "Warning" })))) });
}

function scopeCard(data) {
  const scope = data.scope;
  if (!scope.available) return card({ title: "Scope classifications", body: emptyState({ title: "Not supplied", message: "The data source did not include recorded scope classifications.", iconName: "target" }) });
  const segments = SCOPE_CLASSES.map((c) => ({ label: c.label, tone: c.tone, value: scope.counts[c.key] }));
  return card({ title: "Scope classifications", subtitle: "Recorded values, shown read-only. This monitor never evaluates or changes scope.", body: [
    stackedBar({ segments, label: "Scope classification counts" }),
    scope.items.length ? h("ul", { class: "list list--divided" }, scope.items.slice(0, 6).map((i) => h("li", { class: "list__item" }, h("div", {}, h("p", { class: "list__title mono" }, i.target), h("p", { class: "list__meta" }, i.reason || "No reason recorded")), scopeBadge(i.classification)))) : null,
    scope.items.length > 6 ? h("p", { class: "list__meta" }, `Showing 6 of ${scope.items.length}. Open a stage to see its classifications.`) : null ] });
}

function runFactsCard(data) {
  const { run, summary: s } = data;
  const res = run.resources;
  const unavailable = h("span", { class: "muted-value" }, "Unavailable");
  return card({ title: "Run facts", body: [metricList([
    { label: "Run ID", value: h("span", { class: "mono" }, run.id) },
    { label: "Finished", value: run.finished ? formatDateTime(run.finished) : "Not finished" },
    { label: "Artifacts", value: h("a", { class: "link", href: routePath("output-files") }, formatNumber(s.artifacts)) },
    { label: "CPU", value: res.cpuPct === null ? unavailable : formatPercent(res.cpuPct) },
    { label: "Memory", value: res.memoryMb === null ? unavailable : formatBytes(res.memoryMb * 1024 * 1024) },
  ]), res.available ? null : h("p", { class: "list__meta" }, "Resource metrics appear only when the data source supplies them. Unavailable is not zero.")] });
}

export function dashboard({ data }) {
  return h("div", { class: "page" },
    pageHeader({ title: "Dashboard", description: `Overview of the ${presentation(data.meta?.mode).runNoun}. Every figure is derived from the loaded snapshot.` }),
    demoBanner(data.meta),
    data.meta?.recorded ? callout({ tone: "neutral", iconName: "info", title: "Recorded run, not live", message: "This is a saved, read-only summary of a finished run. Nothing here is updating and no assessment is running." }) : null,
    dataNotice(data), hero(data), statusTiles(data), pipelineCard(data),
    h("div", { class: "grid grid--two" }, progressCard(data), distributionCard(data)),
    componentCard(data),
    h("div", { class: "grid grid--two" }, findingsCard(data), issuesCard(data)),
    h("div", { class: "grid grid--two" }, scopeCard(data), runFactsCard(data)));
}
