// Pure display model for the five component pages (no DOM, unit-tested in Node).
// Component detail is optional summary data. Missing detail stays missing and is
// never shown as zero; a null metric is "unavailable", a 0 is a recorded zero.

import { ID_PATTERN, summarizeStages, toTime } from "./model.js";

export const AVAILABILITIES = Object.freeze(["available", "partial", "unavailable"]);
export const REPORT_STATUSES = Object.freeze(["available", "pending", "unavailable"]);
export const EVENT_LEVELS = Object.freeze(["debug", "info", "warn", "error"]);
export const DEFAULT_STALE_AFTER_S = 900;

const MAX = Object.freeze({ facts: 10, sections: 8, metrics: 16, items: 30, events: 50, errors: 20, reports: 20 });

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const text = (v, max = 200) => (typeof v === "string" ? v.slice(0, max) : "");
const list = (v, max) => (Array.isArray(v) ? v.slice(0, max) : []);

function metricValue(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) return value.slice(0, 80);
  return null;
}

function normalizeRef(ref) {
  if (!isObj(ref) || !["stage", "file"].includes(ref.type) || typeof ref.id !== "string" || !ID_PATTERN.test(ref.id)) return null;
  return { type: ref.type, id: ref.id };
}

function normalizeSection(raw, index, note) {
  if (!isObj(raw) || !text(raw.title, 80)) { note(`Section ${index + 1} is invalid and was ignored.`); return null; }
  const kind = raw.kind === "items" ? "items" : "metrics";
  const metrics = kind === "metrics"
    ? list(raw.metrics, MAX.metrics).filter((m) => isObj(m) && text(m.label, 60)).map((m) => ({ label: text(m.label, 60), value: metricValue(m.value), unit: text(m.unit, 12), hint: text(m.hint, 80) }))
    : [];
  const items = kind === "items"
    ? list(raw.items, MAX.items).filter((i) => isObj(i) && text(i.label, 120)).map((i, n) => ({ id: text(i.id, 64) || String(n + 1), label: text(i.label, 120), status: text(i.status, 24), detail: text(i.detail, 200), ref: normalizeRef(i.ref) }))
    : [];
  return { id: text(raw.id, 64) || `section-${index + 1}`, title: text(raw.title, 80), kind, note: text(raw.note, 200), metrics, items };
}

export function normalizeComponentDetail(raw) {
  const dataIssues = [];
  const note = (message) => dataIssues.push(message);
  const c = isObj(raw) ? raw : {};
  const staleAfter = Number.isFinite(c.stale_after_s) && c.stale_after_s > 0 ? c.stale_after_s : DEFAULT_STALE_AFTER_S;
  const sections = list(c.sections, MAX.sections).map((s, i) => normalizeSection(s, i, note)).filter(Boolean);
  const facts = list(c.facts, MAX.facts).filter((f) => isObj(f) && text(f.label, 60)).map((f) => ({ label: text(f.label, 60), value: text(f.value, 120) }));
  const events = list(c.events, MAX.events).filter((e) => isObj(e) && typeof e.id === "string" && toTime(e.ts) !== null && EVENT_LEVELS.includes(e.level) && text(e.message, 300))
    .map((e) => ({ id: e.id.slice(0, 64), ts: e.ts, level: e.level, message: text(e.message, 300) }));
  const errors = list(c.errors, MAX.errors).filter((e) => isObj(e) && (e.level === "error" || e.level === "warning") && text(e.message, 300))
    .map((e) => ({ level: e.level, message: text(e.message, 300), recovery: text(e.recovery, 200) }));
  const reports = list(c.reports, MAX.reports).filter((r) => isObj(r) && text(r.label, 120) && REPORT_STATUSES.includes(r.status))
    .map((r, n) => ({ id: text(r.id, 64) || String(n + 1), label: text(r.label, 120), status: r.status, ref: r.file ? normalizeRef({ type: "file", id: r.file }) : null }));
  const availability = AVAILABILITIES.includes(c.availability) ? c.availability : null;
  const present = Boolean(availability) || sections.length > 0 || facts.length > 0 || events.length > 0 || errors.length > 0 || reports.length > 0;
  return { present, availability, staleAfterS: staleAfter, facts, sections, events, errors, reports, dataIssues };
}

// Attaches optional per-component detail from the raw snapshot to a normalized model.
export function withComponentDetails(model, raw) {
  const byId = new Map((Array.isArray(raw?.components) ? raw.components : []).filter((c) => isObj(c) && typeof c.id === "string").map((c) => [c.id, c]));
  return { ...model, components: model.components.map((c) => ({ ...c, detail: normalizeComponentDetail(byId.get(c.id)) })) };
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export function componentView(model, id) {
  const comp = model.components.find((c) => c.id === id);
  if (!comp) return { found: false, id };
  const detail = comp.detail || normalizeComponentDetail(null);
  const stages = model.stages.filter((s) => s.component === id);
  const findings = model.findings.filter((f) => f.component === id);
  const files = model.files.filter((f) => f.component === id);

  const updatedMs = toTime(comp.updated);
  const ageSeconds = updatedMs !== null && model.snapshotMs !== null && model.snapshotMs >= updatedMs ? Math.round((model.snapshotMs - updatedMs) / 1000) : null;
  const stale = ageSeconds !== null && ageSeconds > detail.staleAfterS;

  const errors = [
    ...detail.errors.map((e) => ({ ...e, source: "component", stageId: null })),
    ...stages.flatMap((s) => s.issues.map((i) => ({ level: i.level, message: i.message, recovery: "", source: "stage", stageId: s.id, stageName: s.name }))),
  ].sort((a, b) => (a.level === b.level ? 0 : a.level === "error" ? -1 : 1));

  const bySeverity = Object.fromEntries(SEVERITY_ORDER.map((k) => [k, findings.filter((f) => f.severity === k).length]));
  const unavailable = comp.status === "unavailable" || detail.availability === "unavailable";

  return {
    found: true, id, comp, detail, stages, findings, files, bySeverity,
    stageSummary: summarizeStages(stages),
    updatedMs, ageSeconds, stale, unavailable,
    errors, errorCount: errors.filter((e) => e.level === "error").length, warningCount: errors.filter((e) => e.level === "warning").length,
    events: [...detail.events].sort((a, b) => toTime(b.ts) - toTime(a.ts)),
    legacyMetrics: comp.metrics.map((m) => ({ label: m.label, value: m.value === "" ? null : m.value })),
    // Single state used for the page banner: unavailable beats degraded beats recorded errors.
    attention: unavailable ? "unavailable" : comp.status === "degraded" ? "degraded" : comp.status === "unknown" ? "unknown" : errors.some((e) => e.level === "error") ? "errors" : "ok",
  };
}

// Resolves a reference only when the target exists in this snapshot.
export function resolveRef(model, ref) {
  if (!ref) return null;
  if (ref.type === "stage") { const stage = model.stageById.get(ref.id); return stage ? { type: "stage", stage } : null; }
  const file = model.files.find((f) => f.id === ref.id);
  return file ? { type: "file", file } : null;
}

export const ITEM_TONES = Object.freeze({
  available: "success", connected: "success", ready: "success", complete: "success", ok: "success",
  running: "info", pending: "neutral", idle: "neutral",
  partial: "warning", degraded: "warning", retrying: "warning",
  not_ready: "danger", disconnected: "danger", unavailable: "danger", failed: "danger", error: "danger",
});
export const itemTone = (status) => ITEM_TONES[status] || "neutral";

export const COMPONENT_NOTICES = Object.freeze({
  "security-analyzer": "Summary data only. This page has no controls to start, stop, retry or change an assessment.",
  "riftavyr-evolution": "Summary data only. Recorded task and usage figures are shown; nothing here can start or alter a cycle.",
  qito: "Test identifiers and aggregates only. Raw prompts, session material, transport credentials and policy configuration are never displayed.",
  "ai-agent": "High-level summaries only. Hidden reasoning, private prompts and sensitive artifacts are never displayed, and there are no tool controls.",
  browser: "Status summaries only. There is no remote browser control, and account or session secrets are never displayed.",
});
