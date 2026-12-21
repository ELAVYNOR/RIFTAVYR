import { h } from "./dom.js";
import { badge, progressBar } from "./components.js";
import { STAGE_STATUSES, STATUS_META, SCOPE_CLASSES } from "./model.js";

export const STATUS_SEGMENTS = Object.freeze(STAGE_STATUSES.map((key) => ({ key, label: STATUS_META[key].label, tone: STATUS_META[key].tone })));

export function segmentsFor(stages) {
  const segments = STATUS_SEGMENTS.map(({ key, label, tone }) => ({ label, tone, value: stages.filter((s) => s.status === key).length }));
  const unknown = stages.filter((s) => s.status === "unknown").length;
  if (unknown) segments.push({ label: "Unknown", tone: "neutral", value: unknown });
  return segments;
}

export const statusBadge = (status) => badge(status, { label: (STATUS_META[status] || STATUS_META.unknown).label });
export const scopeClass = (key) => SCOPE_CLASSES.find((c) => c.key === key) || SCOPE_CLASSES[SCOPE_CLASSES.length - 1];
export const scopeBadge = (key) => badge(key, { label: scopeClass(key).label, tone: scopeClass(key).tone });

const NO_COUNTS = {
  running: "In progress, no counts reported",
  warning: "Active, no counts reported",
  pending: "Not started",
  complete: "Complete, no counts reported",
  partial: "Partial result, no counts reported",
  failed: "Failed, no counts reported",
  skipped: "Skipped",
  unknown: "Unknown",
};
const BAR_TONE = { complete: "success", failed: "danger", warning: "warning", partial: "warning", running: "info", pending: "accent", skipped: "accent", unknown: "accent" };

// Progress is drawn only from recorded counts. Without counts the bar is never filled.
export function stageProgress(stage, { compact = false } = {}) {
  const label = `${stage.name} progress`;
  if (stage.status === "skipped" || stage.status === "unknown") return h("span", { class: "prog-cell__text" }, NO_COUNTS[stage.status]);
  if (stage.hasConflict) {
    return h("div", { class: "prog-cell" }, badge("warning", { label: "Conflicting records" }),
      h("span", { class: "prog-cell__text", title: stage.conflicts.join(" ") }, stage.progress ? `${stage.progress.done} / ${stage.progress.total} ${stage.progress.unit} recorded, no percentage` : "No percentage shown"));
  }
  if (stage.progress) {
    const { done, total, unit } = stage.progress;
    return h("div", { class: "prog-cell" }, progressBar({ value: stage.pct, label, tone: BAR_TONE[stage.status], showValue: false }),
      h("span", { class: "prog-cell__text" }, `${done} / ${total} ${unit}`));
  }
  if (stage.status === "pending") return h("span", { class: "prog-cell__text" }, NO_COUNTS.pending);
  const active = stage.status === "running" || stage.status === "warning";
  return h("div", { class: "prog-cell" }, compact ? null : progressBar({ value: null, label, active, showValue: false }), h("span", { class: "prog-cell__text" }, NO_COUNTS[stage.status]));
}
