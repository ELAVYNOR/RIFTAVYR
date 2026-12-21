// Frontend-facing data contracts for read-only monitoring data. Validators return a list of
// problems (empty when valid). They only inspect data; they never change it or reach any system.

import { ID_PATTERN, SCHEMA_VERSION, STAGE_STATUSES, TASK_STATUSES, COMPONENT_STATUSES, SEVERITIES, toTime } from "./model.js";

export const CONTRACT_VERSION = SCHEMA_VERSION;
export const MESSAGE_TYPES = Object.freeze(["snapshot", "reset", "log", "stage", "finding", "component", "heartbeat"]);
export const DATA_MODES = Object.freeze(["demo", "live"]);
export const RUN_STATUSES = Object.freeze(["pending", "running", "complete", "partial", "failed"]);
export const LOG_LEVELS = Object.freeze(["debug", "info", "warn", "error"]);
export const SNAPSHOT_COLLECTIONS = Object.freeze(["stages", "components", "findings", "files", "logs", "history"]);

export const COLLECTION_LIMITS = Object.freeze({ stages: 5000, components: 50, findings: 5000, files: 5000, logs: 10000, history: 1000 });
const MAX_ERRORS = 20;
const isOptList = (v, max = 5000) => v === undefined || (Array.isArray(v) && v.length <= max);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isId = (v) => typeof v === "string" && ID_PATTERN.test(v);
const isText = (v, max) => typeof v === "string" && v.length > 0 && v.length <= max;
const isCount = (v) => Number.isInteger(v) && v >= 0;
const isOptTime = (v) => v === undefined || v === null || toTime(v) !== null;
const isSafeSegment = (v) => typeof v === "string" && !v.includes("\\") && !v.includes("\0") && !v.split("/").some((part) => part === "..") && !v.startsWith("/") && !/^[A-Za-z]:/.test(v);

function check(row, rules) {
  if (!isObj(row)) return ["must be an object"];
  const problems = [];
  for (const [field, ok, message] of rules) if (!ok(row)) problems.push(`${field}: ${message}`);
  return problems;
}

export const validateStageSummary = (stage) => check(stage, [
  ["id", (s) => isId(s.id), "must be a stable ID"],
  ["name", (s) => isText(s.name, 160), "must be 1-160 characters"],
  ["status", (s) => STAGE_STATUSES.includes(s.status) || s.status === "unknown", "unknown status"],
  ["component", (s) => s.component === undefined || s.component === "" || isId(s.component), "must be an ID"],
  ["started", (s) => isOptTime(s.started), "must be a timestamp"],
  ["finished", (s) => isOptTime(s.finished), "must be a timestamp"],
  ["depends_on", (s) => s.depends_on === undefined || (Array.isArray(s.depends_on) && s.depends_on.every(isId)), "must be a list of IDs"],
  ["tasks", (s) => s.tasks === undefined || (Array.isArray(s.tasks) && s.tasks.length <= 200 && s.tasks.every((t) => isObj(t) && TASK_STATUSES.includes(t.status))), "must be a list of tasks with known statuses"],
  ["issues", (s) => s.issues === undefined || (Array.isArray(s.issues) && s.issues.every((i) => isObj(i) && (i.level === "error" || i.level === "warning") && typeof i.message === "string")), "must be a list of error or warning records"],
  ["progress", (s) => s.progress === undefined || (isObj(s.progress) && isCount(s.progress.done) && isCount(s.progress.total) && s.progress.done <= s.progress.total), "needs done <= total counts"],
]);

export const validateComponentHealth = (component) => check(component, [
  ["id", (c) => isId(c.id), "must be a stable ID"],
  ["name", (c) => isText(c.name, 120), "must be 1-120 characters"],
  ["status", (c) => COMPONENT_STATUSES.includes(c.status), "unknown status"],
  ["updated", (c) => isOptTime(c.updated), "must be a timestamp"],
  ["lists", (c) => ["metrics", "facts", "sections", "events", "errors", "reports"].every((k) => isOptList(c[k], 500)), "metrics, facts, sections, events, errors and reports must be lists"],
  ["summary", (c) => c.summary === undefined || (typeof c.summary === "string" && c.summary.length <= 400), "must be at most 400 characters"],
]);

export const validateLogSummary = (log) => check(log, [
  ["id", (l) => isId(l.id), "must be a stable ID"],
  ["ts", (l) => toTime(l.ts) !== null, "must be a timestamp"],
  ["level", (l) => LOG_LEVELS.includes(l.level), "unknown level"],
  ["source", (l) => isId(l.source), "must be a component ID"],
  ["message", (l) => typeof l.message === "string" && l.message.length <= 1000, "must be text of at most 1000 characters"],
]);

export const validateArtifactMeta = (file) => check(file, [
  ["id", (f) => isId(f.id), "must be a stable ID, never a path"],
  ["name", (f) => isText(f.name, 200) && !/[\\/\0]/.test(f.name), "must be a plain file name"],
  ["type", (f) => isText(f.type, 24), "must be a short type label"],
  ["status", (f) => isText(f.status, 24), "must be a short status label"],
  ["size_bytes", (f) => f.size_bytes === undefined || f.size_bytes === null || isCount(f.size_bytes), "must be a byte count"],
  ["dir", (f) => f.dir === undefined || f.dir === "" || (typeof f.dir === "string" && isSafeSegment(f.dir)), "must be a relative display path"],
]);

export const validateEventEnvelope = (msg) => check(msg, [
  ["seq", (m) => Number.isSafeInteger(m.seq) && m.seq > 0, "must be a positive integer"],
  ["type", (m) => MESSAGE_TYPES.includes(m.type), "unknown message type"],
  ["run", (m) => isId(m.run), "must be a run ID"],
  ["at", (m) => toTime(m.at) !== null, "must be a timestamp"],
  ["data", (m) => (m.type === "heartbeat" ? m.data === undefined || isObj(m.data) : isObj(m.data)), "must be an object"],
]);

export const validateFindingSummary = (finding) => check(finding, [
  ["id", (f) => isId(f.id), "must be a stable ID"],
  ["title", (f) => isText(f.title, 200), "must be 1-200 characters"],
  ["severity", (f) => SEVERITIES.includes(f.severity), "unknown severity"],
  ["component", (f) => isId(f.component), "must be a component ID"],
  ["status", (f) => f.status === undefined || (typeof f.status === "string" && f.status.length <= 24), "must be a short status label"],
]);

export const validateHistoryEntry = (row) => check(row, [
  ["id", (r) => isId(r.id), "must be a run ID"],
  ["status", (r) => RUN_STATUSES.includes(r.status), "unknown status"],
  ["started", (r) => isOptTime(r.started), "must be a timestamp"],
  ["counts", (r) => ["duration_s", "stages_done", "stages_total", "findings"].every((k) => r[k] === undefined || isCount(r[k])), "must be non-negative counts"],
  ["lists", (r) => isOptList(r.components, 100) && isOptList(r.reports, 100), "components and reports must be lists"],
]);

const ROW_VALIDATORS = { stages: validateStageSummary, components: validateComponentHealth, findings: validateFindingSummary, logs: validateLogSummary, files: validateArtifactMeta, history: validateHistoryEntry };

export function validateRunSnapshot(snapshot) {
  if (!isObj(snapshot)) return ["snapshot: must be an object"];
  const problems = [];
  if (!isObj(snapshot.meta) || !DATA_MODES.includes(snapshot.meta.mode)) problems.push("meta.mode: must be demo or live");
  if (!isObj(snapshot.meta) || snapshot.meta.schema !== CONTRACT_VERSION) problems.push(`meta.schema: must be ${CONTRACT_VERSION}`);
  if (!isObj(snapshot.run) || !isId(snapshot.run.id) || !RUN_STATUSES.includes(snapshot.run.status)) problems.push("run: needs a stable id and a known status");
  if (isObj(snapshot.meta) && toTime(snapshot.meta.generated) === null) problems.push("meta.generated: must be a timestamp");
  if (isObj(snapshot.run) && !isOptTime(snapshot.run.started)) problems.push("run.started: must be a timestamp");
  for (const name of SNAPSHOT_COLLECTIONS) {
    if (!Array.isArray(snapshot[name])) { problems.push(`${name}: must be a list`); continue; }
    if (snapshot[name].length > COLLECTION_LIMITS[name]) { problems.push(`${name}: more than ${COLLECTION_LIMITS[name]} rows`); continue; }
    const validate = ROW_VALIDATORS[name];
    const ids = new Set();
    snapshot[name].forEach((row, index) => {
      if (validate) for (const message of validate(row)) problems.push(`${name}[${index}].${message}`);
      if (isObj(row) && typeof row.id === "string") {
        if (ids.has(row.id)) problems.push(`${name}[${index}].id: duplicate ${row.id}`);
        ids.add(row.id);
      }
    });
  }
  return problems.slice(0, MAX_ERRORS);
}
