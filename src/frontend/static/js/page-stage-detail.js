import { runResults } from "./stage-results.js";
import { h } from "./dom.js";
import { badge, breadcrumb, button, callout, card, demoBanner, emptyState, metricList, openDialog, pageHeader } from "./components.js";
import { presentation } from "./presentation.js";
import { formatBytes, formatDateTime, formatDuration, titleCase } from "./format.js";
import { STATUS_META, filesForStage, findingsForStage, scopeForStage } from "./model.js";
import { routePath, stagePath } from "./routes.js";
import { scopeBadge, stageProgress, statusBadge } from "./stage-ui.js";
import { isSafeFileId, normalizeFileEntry } from "./files-model.js";
import { openFilePreview } from "./page-files.js";

const link = (path, text) => h("a", { class: "link", href: path }, text);
const TASK_ORDER = ["complete", "running", "pending", "failed", "skipped", "unknown"];

function dependencyList(ids, data, emptyText) {
  if (!ids.length) return h("p", { class: "list__meta" }, emptyText);
  return h("ul", { class: "list" }, ids.map((id) => {
    const dep = data.stageById.get(id);
    return h("li", { class: "list__item" },
      dep ? h("div", {}, h("p", { class: "list__title" }, link(stagePath(id), dep.name)), h("p", { class: "list__meta mono" }, id))
        : h("div", {}, h("p", { class: "list__title" }, h("span", { class: "mono" }, id)), h("p", { class: "list__meta" }, "Not part of this run's stage list")),
      dep ? statusBadge(dep.status) : badge("unavailable", { label: "Unavailable" }));
  }));
}

export function previewDialog(file) {
  openFilePreview(file);
}

export function artifactList(data, files) {
  if (!files.length) return emptyState({ title: "No artifacts for this stage", message: "No output file is linked to this stage.", iconName: "files" });
  return h("ul", { class: "list" }, files.map((f) => normalizeFileEntry(f)).map((f) => h("li", { class: "list__item" },
    h("div", {}, h("p", { class: "list__title" }, f.name), h("p", { class: "list__meta" }, `${titleCase(f.type)} \u00b7 ${f.size === null ? "Unknown size" : formatBytes(f.size)} \u00b7 ${f.modified ? formatDateTime(f.modified) : "Unknown time"}${f.status === "available" ? "" : ` \u00b7 ${titleCase(f.status)}`}`)),
    isSafeFileId(f.id) ? button({ label: "Preview", size: "sm", ariaLabel: `Preview ${f.name}`, onClick: () => previewDialog(f) }) : badge("unavailable", { label: "No preview", tone: "neutral" }))));
}

function notFound(id) {
  return h("div", { class: "page" },
    breadcrumb([{ label: "Stages", href: routePath("stages") }, { label: id }]),
    pageHeader({ title: "Stage not found" }),
    emptyState({ title: `No stage with id "${id}"`, message: "It may belong to a different run or was not reported in this snapshot.", iconName: "stages" }),
    h("p", {}, link(routePath("stages"), "Back to all stages")));
}

export function stageDetailPage(ctx) {
  const { data, route } = ctx;
  const id = route?.params?.id || "";
  const stage = data.stageById.get(id);
  if (data.meta?.mode === "live" && id) return runResults(ctx, stage);
  if (!stage) return notFound(id);

  const index = data.stages.indexOf(stage);
  const prev = data.stages[index - 1];
  const next = data.stages[index + 1];
  const meta = STATUS_META[stage.status];
  const dependents = data.dependents.get(stage.id) || [];
  const scope = scopeForStage(data, stage.id);
  const files = filesForStage(data, stage.id);
  const findings = findingsForStage(data, stage.id);
  const componentName = (data.components.find((c) => c.id === stage.component) || { name: titleCase(stage.component) }).name;
  const stat = (label, value) => h("div", { class: "kpi" }, h("p", { class: "kpi__label" }, label), h("p", { class: "kpi__value kpi__value--sm" }, value));

  const duration = stage.durationSeconds === null ? "Unknown" : `${formatDuration(stage.durationSeconds)}${stage.durationLive ? " so far" : ""}`;
  const taskSummary = TASK_ORDER.filter((k) => stage.taskCounts[k] > 0).map((k) => ({ label: titleCase(k), value: String(stage.taskCounts[k]) }));

  return h("div", { class: "page" },
    breadcrumb([{ label: "Stages", href: routePath("stages") }, { label: stage.name }]),
    pageHeader({ title: stage.name, description: stage.description || "No description recorded.", actions: statusBadge(stage.status) }),
    demoBanner(data.meta),
    callout({ tone: meta.tone === "muted" ? "neutral" : meta.tone, iconName: meta.icon, title: `${meta.label}: ${meta.meaning}`, message: stage.note || null }),
    stage.hasConflict ? callout({ tone: "warning", iconName: "alert", title: "This stage has conflicting records, so no percentage is shown.", message: stage.conflicts.join(" ") }) : null,
    h("div", { class: "grid grid--kpi" },
      stat("Component", link(routePath(stage.component), componentName)), stat("Started", stage.started ? formatDateTime(stage.started) : "Not started"),
      stat("Finished", stage.finished ? formatDateTime(stage.finished) : "Not finished"), stat("Duration", duration)),
    h("div", { class: "grid grid--two" },
      card({ title: "Progress", subtitle: "Drawn only from recorded counts", body: [stageProgress(stage), taskSummary.length ? metricList(taskSummary) : h("p", { class: "list__meta" }, stage.progress ? `Source: recorded ${stage.progress.unit} counts.` : "This stage reports no task or work counts, so no percentage is shown.")] }),
      card({ title: "Tasks", subtitle: stage.tasks.length ? `${stage.tasks.length} recorded` : null, body: stage.tasks.length
        ? h("ul", { class: "list" }, stage.tasks.map((t) => h("li", { class: "list__item" }, h("p", { class: "list__title" }, t.name), t.status === "unknown" ? badge("unknown") : statusBadge(t.status))))
        : emptyState({ title: "No task list", message: "The data source did not supply individual tasks for this stage.", iconName: "stages" }) })),
    h("div", { class: "grid grid--two" },
      card({ title: "Depends on", body: dependencyList(stage.dependsOn, data, "This stage declares no dependencies.") }),
      card({ title: "Required by", body: dependencyList(dependents, data, "No other stage depends on this one.") })),
    card({ title: "Errors and warnings", subtitle: `${stage.errorCount} ${stage.errorCount === 1 ? "error" : "errors"}, ${stage.warningCount} ${stage.warningCount === 1 ? "warning" : "warnings"}`, body: stage.issues.length
      ? h("ul", { class: "list" }, stage.issues.map((i) => h("li", { class: "list__item" }, h("p", { class: "list__title" }, i.message), badge(i.level, { label: titleCase(i.level) }))))
      : emptyState({ title: "Nothing recorded", message: "No errors or warnings are recorded for this stage.", iconName: "check" }) }),
    h("div", { class: "grid grid--two" },
      card({ title: "Scope classifications", subtitle: "Recorded values, read-only", body: !data.scope.available
        ? emptyState({ title: "Not supplied", iconName: "target" })
        : scope.length ? h("ul", { class: "list" }, scope.map((i) => h("li", { class: "list__item" }, h("div", {}, h("p", { class: "list__title mono" }, i.target), h("p", { class: "list__meta" }, i.reason || "No reason recorded")), scopeBadge(i.classification))))
          : emptyState({ title: "None recorded for this stage", iconName: "target" }) }),
      card({ title: "Artifacts", subtitle: presentation(data.meta?.mode).artifactsSubtitle, actions: link(routePath("output-files"), "All output files"), body: artifactList(data, files) })),
    findings.length ? card({ title: "Findings from this stage", body: h("ul", { class: "list" }, findings.map((f) => h("li", { class: "list__item" }, h("p", { class: "list__title" }, f.title), badge(f.severity)))) }) : null,
    h("nav", { class: "stage-nav", "aria-label": "Neighbouring stages" },
      prev ? h("a", { class: "stage-nav__link", href: stagePath(prev.id) }, h("span", { class: "stage-nav__dir" }, "Previous"), prev.name) : h("span", {}),
      next ? h("a", { class: "stage-nav__link stage-nav__link--next", href: stagePath(next.id) }, h("span", { class: "stage-nav__dir" }, "Next"), next.name) : null));
}
