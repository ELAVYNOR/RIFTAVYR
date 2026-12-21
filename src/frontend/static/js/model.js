// Pure display model. It never touches the DOM so it can be unit-tested in Node.
// Every figure shown by the dashboard is derived here from the loaded snapshot.
// Nothing is guessed: missing values stay null and are shown as unknown.

export const SCHEMA_VERSION = 2;
export const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export const STAGE_STATUSES = Object.freeze(["complete", "running", "warning", "partial", "failed", "pending", "skipped"]);
export const TASK_STATUSES = Object.freeze(["complete", "running", "pending", "failed", "skipped"]);
export const RUN_STATUSES = Object.freeze(["pending", "running", "complete", "partial", "failed"]);
export const COMPONENT_STATUSES = Object.freeze(["healthy", "degraded", "unavailable", "idle"]);
export const SEVERITIES = Object.freeze(["critical", "high", "medium", "low", "info"]);

export const STATUS_META = Object.freeze({
  complete: { label: "Complete", tone: "success", icon: "check", meaning: "The stage finished and recorded a successful outcome." },
  running: { label: "Running", tone: "info", icon: "play", meaning: "The stage is in progress and has not finished." },
  warning: { label: "Warning", tone: "warning", icon: "alert", meaning: "The stage reported warnings and has not completed. It is not counted as complete." },
  partial: { label: "Partial", tone: "warning", icon: "alert", meaning: "The stage ended with valid but incomplete results (coverage or optional capabilities were missing). It is not counted as complete." },
  failed: { label: "Failed", tone: "danger", icon: "x", meaning: "The stage stopped with a recorded error. It did not complete." },
  pending: { label: "Pending", tone: "neutral", icon: "hourglass", meaning: "The stage has not started. No work has been recorded for it." },
  skipped: { label: "Skipped", tone: "muted", icon: "ban", meaning: "The stage was deliberately not run. It is excluded from progress totals." },
  unknown: { label: "Unknown", tone: "neutral", icon: "info", meaning: "The data source reported a status this monitor does not recognise." },
});

export const SCOPE_CLASSES = Object.freeze([
  { key: "in_scope", label: "In scope", tone: "success" },
  { key: "out_of_scope", label: "Out of scope", tone: "danger" },
  { key: "excluded", label: "Excluded", tone: "warning" },
  { key: "skipped", label: "Skipped", tone: "neutral" },
  { key: "unknown", label: "Not evaluated", tone: "muted" },
]);

const MAX_STAGES = 5000;
const MAX_TASKS = 200;
const MAX_ISSUES = 50;

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isCount = (v) => Number.isInteger(v) && v >= 0;
const isNum = (v) => typeof v === "number" && Number.isFinite(v);
const text = (v, max = 200) => (typeof v === "string" ? v.slice(0, max) : "");

export function toTime(iso) {
  if (typeof iso !== "string") return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : t;
}

function zeroCounts(keys) {
  return Object.fromEntries(keys.map((k) => [k, 0]));
}

function normalizeTasks(raw, stageId, note) {
  if (!Array.isArray(raw)) return [];
  const tasks = [];
  for (const [index, item] of raw.slice(0, MAX_TASKS).entries()) {
    if (!isObj(item)) { note(`Stage "${stageId}" task ${index + 1} is not an object and was ignored.`); continue; }
    const status = TASK_STATUSES.includes(item.status) ? item.status : "unknown";
    if (status === "unknown") note(`Stage "${stageId}" task "${text(item.id, 40) || index + 1}" has an unrecognised status; it is not counted.`);
    tasks.push({ id: text(item.id, 64) || String(index + 1), name: text(item.name, 120) || `Task ${index + 1}`, status });
  }
  return tasks;
}

// One truthful source of recorded counts. Task rows and work counts are separate records of the same
// stage: when both exist and disagree, or when they contradict the stage status, no percentage is derived.
function deriveProgress(item, tasks, stageId, status, note) {
  const unit = text(item.unit, 24) || "items";
  const conflicts = [];
  let fromTasks = null;
  const counted = tasks.filter((t) => t.status !== "skipped" && t.status !== "unknown");
  if (counted.length) fromTasks = { done: counted.filter((t) => t.status === "complete").length, total: counted.length, unit: "tasks", source: "tasks" };

  let fromCounts = null;
  const raw = item.progress;
  if (raw !== undefined && raw !== null) {
    if (!isObj(raw) || !isCount(raw.done) || !isCount(raw.total) || raw.done > raw.total) note(`Stage "${stageId}" reports invalid progress counts; they are ignored.`);
    else if (raw.total > 0) fromCounts = { done: raw.done, total: raw.total, unit, source: "counts" };
  }

  if (fromTasks && fromCounts && (fromTasks.done !== fromCounts.done || fromTasks.total !== fromCounts.total)) {
    conflicts.push(`Task rows report ${fromTasks.done} of ${fromTasks.total} done but work counts report ${fromCounts.done} of ${fromCounts.total}.`);
  }
  const progress = fromTasks && !conflicts.length ? fromTasks : fromCounts && !fromTasks ? fromCounts : fromTasks || fromCounts;
  if (progress && status === "complete" && progress.done < progress.total) conflicts.push(`Recorded as complete but ${progress.done} of ${progress.total} ${progress.unit} are done.`);
  if (status === "pending" && ((progress && progress.done > 0) || tasks.some((t) => t.status === "running" || t.status === "complete" || t.status === "failed"))) conflicts.push("Recorded as pending but work is already recorded for it.");
  for (const message of conflicts) note(`Stage "${stageId}": ${message}`);
  return { progress: progress || null, conflicts };
}

function normalizeStage(item, index, ctx) {
  const { note, seen, snapshotMs } = ctx;
  if (!isObj(item)) { note(`Stage record ${index + 1} is not an object and was ignored.`); return null; }
  const id = typeof item.id === "string" ? item.id.trim() : "";
  if (!ID_PATTERN.test(id)) { note(`Stage record ${index + 1} has a missing or invalid id and was ignored.`); return null; }
  if (seen.has(id)) { note(`Duplicate stage id "${id}" was ignored; the first record was kept.`); return null; }
  seen.add(id);

  let status = item.status;
  if (!STAGE_STATUSES.includes(status)) { note(`Stage "${id}" has an unrecognised status; it is shown as unknown and not counted.`); status = "unknown"; }
  const tasks = normalizeTasks(item.tasks, id, note);
  const { progress, conflicts } = deriveProgress(item, tasks, id, status, note);

  const startedMs = toTime(item.started);
  const finishedMs = toTime(item.finished);
  let durationSeconds = null;
  let durationLive = false;
  if (isNum(item.duration_s) && item.duration_s >= 0 && !((status === "pending" || status === "skipped") && item.duration_s === 0)) {
    durationSeconds = item.duration_s;
  } else if (startedMs !== null && finishedMs !== null && finishedMs >= startedMs) {
    durationSeconds = Math.round((finishedMs - startedMs) / 1000);
  } else if (startedMs !== null && snapshotMs !== null && (status === "running" || status === "warning") && snapshotMs >= startedMs) {
    durationSeconds = Math.round((snapshotMs - startedMs) / 1000);
    durationLive = true;
  }

  const issues = [];
  for (const entry of (Array.isArray(item.issues) ? item.issues : []).slice(0, MAX_ISSUES)) {
    if (isObj(entry) && (entry.level === "error" || entry.level === "warning") && text(entry.message)) {
      issues.push({ level: entry.level, message: text(entry.message, 300) });
    } else note(`Stage "${id}" has an invalid issue record that was ignored.`);
  }

  const taskCounts = zeroCounts([...TASK_STATUSES, "unknown"]);
  for (const task of tasks) taskCounts[task.status] += 1;

  return {
    id,
    name: text(item.name, 120) || id,
    description: text(item.description, 400),
    note: text(item.note, 300),
    component: text(item.component, 64),
    status,
    started: startedMs === null ? null : item.started,
    finished: finishedMs === null ? null : item.finished,
    durationSeconds,
    durationLive,
    dependsOn: (Array.isArray(item.depends_on) ? item.depends_on : []).filter((d) => typeof d === "string" && ID_PATTERN.test(d)).slice(0, 100),
    tasks,
    taskCounts,
    progress,
    conflicts,
    hasConflict: conflicts.length > 0,
    pct: progress && !conflicts.length ? (progress.done / progress.total) * 100 : null,
    issues,
    errorCount: issues.filter((i) => i.level === "error").length,
    warningCount: issues.filter((i) => i.level === "warning").length,
  };
}

function normalizeScope(raw, note) {
  if (!isObj(raw) || !Array.isArray(raw.items)) return { available: false, label: "", items: [], counts: zeroCounts(SCOPE_CLASSES.map((c) => c.key)), total: 0 };
  const keys = SCOPE_CLASSES.map((c) => c.key);
  const counts = zeroCounts(keys);
  const items = [];
  const seen = new Set();
  for (const [index, item] of raw.items.slice(0, 2000).entries()) {
    const id = isObj(item) ? text(item.id, 64) : "";
    if (!id || seen.has(id) || !keys.includes(item.classification) || !text(item.target, 200)) {
      note(`Scope record ${index + 1} is invalid or duplicated and was ignored.`);
      continue;
    }
    seen.add(id);
    counts[item.classification] += 1;
    items.push({ id, target: text(item.target, 200), classification: item.classification, reason: text(item.reason, 200), stage: text(item.stage, 64) });
  }
  return { available: true, label: text(raw.label, 120), items, counts, total: items.length };
}

function normalizeResources(raw) {
  const source = isObj(raw) ? raw : {};
  const cpu = isNum(source.cpu_pct) && source.cpu_pct >= 0 && source.cpu_pct <= 100 ? source.cpu_pct : null;
  const memory = isNum(source.memory_mb) && source.memory_mb >= 0 ? source.memory_mb : null;
  return { cpuPct: cpu, memoryMb: memory, available: cpu !== null || memory !== null };
}

function objectsOnly(list, max) {
  return (Array.isArray(list) ? list : []).filter((row) => isObj(row) && typeof row.id === "string").slice(0, max);
}

export function summarizeStages(stages) {
  const counts = zeroCounts([...STAGE_STATUSES, "unknown"]);
  for (const stage of stages) counts[stage.status] += 1;
  const total = stages.length;
  const countable = total - counts.skipped - counts.unknown;
  const conflicted = stages.filter((s) => s.status !== "skipped" && s.status !== "unknown" && s.hasConflict);
  const withCounts = stages.filter((s) => s.status !== "skipped" && s.status !== "unknown" && s.progress && !s.hasConflict);
  const items = withCounts.reduce((acc, s) => ({ done: acc.done + s.progress.done, total: acc.total + s.progress.total }), { done: 0, total: 0 });
  const missing = countable - withCounts.length;
  const stagePct = countable > 0 ? (counts.complete / countable) * 100 : null;
  const itemPct = items.total > 0 ? (items.done / items.total) * 100 : null;

  // Headline: work-item progress only when every counted stage reports work counts.
  // Otherwise fall back to stage completion, which is based on recorded statuses only.
  let progress;
  if (itemPct !== null && missing === 0) {
    progress = { value: itemPct, basis: "items", label: "Work-item progress", detail: `${items.done} of ${items.total} recorded work items across ${withCounts.length} stages.` };
  } else if (stagePct !== null) {
    progress = { value: stagePct, basis: "stages", label: "Stage completion", detail: `${counts.complete} of ${countable} stages complete${counts.skipped ? ` (${counts.skipped} skipped, excluded)` : ""}.${conflicted.length ? ` ${conflicted.length} ${conflicted.length === 1 ? "stage has" : "stages have"} conflicting records and ${conflicted.length === 1 ? "is" : "are"} left out of work-item totals.` : ""}` };
  } else {
    progress = { value: null, basis: "unknown", label: "Progress unknown", detail: total === 0 ? "No stages have been reported." : "No stage supplies a usable denominator." };
  }
  return { counts, total, countable, items, itemPct, stagePct, stagesWithCounts: withCounts.length, stagesWithoutCounts: missing, stagesWithConflicts: conflicted.length, progress };
}

export function normalizeState(raw) {
  const issues = [];
  const note = (message, level = "warning") => issues.push({ level, message });
  const source = isObj(raw) ? raw : {};
  const meta = isObj(source.meta) ? source.meta : {};
  const snapshotMs = toTime(meta.generated);

  const rawRun = isObj(source.run) ? source.run : {};
  const startedMs = toTime(rawRun.started);
  const finishedMs = toTime(rawRun.finished);
  const run = {
    id: text(rawRun.id, 80) || "unknown",
    status: RUN_STATUSES.includes(rawRun.status) ? rawRun.status : "unknown",
    started: startedMs === null ? null : rawRun.started,
    finished: finishedMs === null ? null : rawRun.finished,
    scope: text(rawRun.scope, 200),
    resources: normalizeResources(rawRun.resources),
  };

  const ctx = { note, seen: new Set(), snapshotMs };
  const stages = (Array.isArray(source.stages) ? source.stages : []).slice(0, MAX_STAGES).map((item, i) => normalizeStage(item, i, ctx)).filter(Boolean);
  const stageById = new Map(stages.map((s) => [s.id, s]));
  const dependents = new Map(stages.map((s) => [s.id, []]));
  for (const stage of stages) for (const dep of stage.dependsOn) dependents.get(dep)?.push(stage.id);

  const end = finishedMs ?? snapshotMs;
  const elapsed = startedMs !== null && end !== null && end >= startedMs
    ? { seconds: Math.round((end - startedMs) / 1000), live: finishedMs === null }
    : { seconds: null, live: false };

  const stageSummary = summarizeStages(stages);
  if (run.status === "complete" && stageSummary.countable > stageSummary.counts.complete) {
    note(`The run is recorded as complete but ${stageSummary.countable - stageSummary.counts.complete} stages are not complete.`);
  }

  const components = objectsOnly(source.components, 50).map((c) => ({
    id: c.id, name: text(c.name, 80) || c.id,
    status: COMPONENT_STATUSES.includes(c.status) ? c.status : "unknown",
    summary: text(c.summary, 200), updated: toTime(c.updated) === null ? null : c.updated,
    metrics: (Array.isArray(c.metrics) ? c.metrics : []).filter((m) => isObj(m) && text(m.label)).slice(0, 12).map((m) => ({ label: text(m.label, 60), value: text(String(m.value ?? ""), 60) })),
  }));

  const findings = objectsOnly(source.findings, 5000).map((f) => ({ ...f, severity: SEVERITIES.includes(f.severity) ? f.severity : "info", stage: text(f.stage, 64) }));
  const files = objectsOnly(source.files, 5000).map((f) => ({
    ...f, stage: text(f.stage, 64),
    size_bytes: isNum(f.size_bytes) && f.size_bytes >= 0 ? f.size_bytes : null,
    preview: typeof f.preview === "string" ? f.preview.slice(0, 4000) : null,
  }));
  const rs = isObj(source.report_state) ? source.report_state : null;
  const reportState = rs ? {
    status: ["not_published", "published"].includes(rs.status) ? rs.status : "unknown",
    findings: isNum(rs.findings) && rs.findings >= 0 ? rs.findings : null,
    invalid: isNum(rs.invalid) && rs.invalid >= 0 ? rs.invalid : 0,
  } : null;
  const ls = isObj(source.log_source) ? source.log_source : null;
  const logSource = ls ? { kind: text(ls.kind, 40), complete: ls.complete === true, label: text(ls.label, 200) } : null;
  const logs = objectsOnly(source.logs, 5000);
  const history = objectsOnly(source.history, 1000);

  const bySeverity = zeroCounts(SEVERITIES);
  const byStatus = {};
  for (const f of findings) {
    bySeverity[f.severity] += 1;
    byStatus[f.status] = (byStatus[f.status] || 0) + 1;
  }

  const issueRows = [];
  for (const stage of stages) for (const issue of stage.issues) issueRows.push({ ...issue, stageId: stage.id, stageName: stage.name });
  issueRows.sort((a, b) => (a.level === b.level ? 0 : a.level === "error" ? -1 : 1));

  const scope = normalizeScope(source.scope, note);
  const componentCounts = zeroCounts([...COMPONENT_STATUSES, "unknown"]);
  for (const c of components) componentCounts[c.status] += 1;

  return {
    meta: { mode: meta.mode, label: text(meta.label, 160), recorded: meta.recorded === true, schema: meta.schema, generated: snapshotMs === null ? null : meta.generated },
    snapshotMs,
    run,
    elapsed,
    stages,
    stageById,
    dependents,
    components,
    findings,
    reportState,
    logSource,
    files,
    logs,
    history,
    scope,
    summary: {
      ...stageSummary,
      findings: { total: findings.length, bySeverity, byStatus, open: byStatus.open || 0 },
      components: componentCounts,
      issues: { errors: issueRows.filter((i) => i.level === "error").length, warnings: issueRows.filter((i) => i.level === "warning").length, rows: issueRows },
      artifacts: files.length,
    },
    dataIssues: issues,
  };
}

export function scopeForStage(model, stageId) {
  return model.scope.items.filter((item) => item.stage === stageId);
}

export function filesForStage(model, stageId) {
  return model.files.filter((file) => file.stage === stageId);
}

export function findingsForStage(model, stageId) {
  return model.findings.filter((finding) => finding.stage === stageId);
}
