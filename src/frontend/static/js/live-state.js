// Client-side live state for the read-only monitor. It applies summary messages with
// SSE-like semantics (sequence numbers, duplicates, gaps, reset, snapshot) to a private
// copy of the display snapshot. It never opens a connection and never controls a run.

import { ID_PATTERN, SEVERITIES, STAGE_STATUSES, COMPONENT_STATUSES, normalizeState, toTime } from "./model.js";
import { withComponentDetails } from "./component-model.js";
import { DEFAULT_MAX_LOGS, normalizeLog, retainLogs, sortLogs } from "./logs-logic.js";
import { MESSAGE_TYPES, validateRunSnapshot } from "./contracts.js";

export const CONNECTION = Object.freeze({ DISCONNECTED: "disconnected", CONNECTING: "connecting", CONNECTED: "connected", RECONNECTING: "reconnecting", STALE: "stale" });
export { MESSAGE_TYPES };
export const buildModel = (raw) => withComponentDetails(normalizeState(raw), raw);

const MAX_SEEN = 2000;
const MAX_MISSING = 1000;
const MAX_BATCH = 5000;
const MAX_FINDINGS = 5000;
const CONFIRMATIONS = ["confirmed", "unconfirmed", "unknown"];

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const clone = (v) => JSON.parse(JSON.stringify(v));
const str = (v, max) => (typeof v === "string" ? v.slice(0, max) : "");
const isCount = (v) => Number.isInteger(v) && v >= 0;

// One shared display contract for demo and live-marked snapshots (see contracts.js).
export function isValidSnapshot(state) {
  return validateRunSnapshot(state).length === 0;
}

function validEnvelope(msg) {
  return isObj(msg) && Number.isSafeInteger(msg.seq) && msg.seq > 0 && MESSAGE_TYPES.includes(msg.type) && typeof msg.run === "string" && ID_PATTERN.test(msg.run)
    && toTime(msg.at) !== null && (msg.type === "heartbeat" ? msg.data === undefined || isObj(msg.data) : isObj(msg.data));
}

export function createLiveState(initial, { maxLogs = DEFAULT_MAX_LOGS, staleAfterMs = 5000 } = {}) {
  let raw = clone(initial);
  let runId = raw.run?.id || "unknown";
  let lastSeq = null;
  let seen = new Set();
  let seenOrder = [];
  let missing = new Set();
  let missingOverflow = false;
  let lastAt = new Map();
  let foreignPending = false;
  let baselineMs = toTime(raw.meta?.generated);
  let snapshotSeq = null;
  let connection = CONNECTION.DISCONNECTED;
  let lastEventAt = null;
  let version = 0;
  let cache = null;
  const counters = { applied: 0, duplicates: 0, outOfOrder: 0, staleUpdates: 0, malformed: 0, rejected: 0, foreignRun: 0, resets: 0, snapshots: 0, dropped: 0 };
  const subscribers = new Set();

  const emit = (kind) => { for (const fn of [...subscribers]) fn({ kind, version }); };
  let batching = false;
  let dirty = false;
  const touch = () => { version += 1; cache = null; if (batching) { dirty = true; return; } emit("data"); };
  const trim = () => { const out = retainLogs(raw.logs, maxLogs); raw.logs = out.logs; counters.dropped += out.dropped; };
  trim();

  function remember(seq) {
    seen.add(seq); seenOrder.push(seq);
    if (seenOrder.length > MAX_SEEN) seen.delete(seenOrder.shift());
  }

  function newerThanRecorded(key, at) {
    const t = toTime(at);
    if (baselineMs !== null && t < baselineMs) return false; // older than the state already on screen
    if (lastAt.has(key) && t < lastAt.get(key)) return false;
    lastAt.set(key, t);
    return true;
  }

  function syncHistory() {
    const entry = raw.history.find((row) => row?.id === runId);
    if (!entry) return;
    entry.stages_done = raw.stages.filter((s) => s.status === "complete").length;
    entry.stages_total = raw.stages.length;
    entry.findings = raw.findings.length;
    const start = toTime(raw.run.started);
    const now = toTime(raw.meta.generated);
    if (start !== null && now !== null && now >= start) entry.duration_s = Math.round((now - start) / 1000);
    if (raw.run.status) entry.status = raw.run.status;
  }

  function applyLog(msg, late) {
    const row = normalizeLog({ ...msg.data, ts: msg.data.ts || msg.at }, msg.at);
    if (!row || !raw.components.some((c) => c.id === row.source)) return "rejected";
    if (raw.logs.some((existing) => existing.id === row.id)) { counters.duplicates += 1; return "duplicate"; }
    raw.logs.push(row);
    if (late) raw.logs = sortLogs(raw.logs);
    trim();
    return "applied";
  }

  function applyStage(msg) {
    const d = msg.data;
    const stage = raw.stages.find((s) => s.id === d.id);
    if (!stage || !STAGE_STATUSES.includes(d.status)) return "rejected";
    if (d.progress !== undefined && !(isObj(d.progress) && isCount(d.progress.done) && isCount(d.progress.total) && d.progress.done <= d.progress.total)) return "rejected";
    if (!newerThanRecorded(`stage:${d.id}`, msg.at)) { counters.staleUpdates += 1; return "stale-update"; }
    stage.status = d.status;
    if (d.progress) stage.progress = { done: d.progress.done, total: d.progress.total };
    if (d.status === "running" && !stage.started) stage.started = msg.at;
    if (d.status === "complete" || d.status === "failed") stage.finished = msg.at;
    if (isObj(d.issue) && (d.issue.level === "error" || d.issue.level === "warning") && str(d.issue.message, 300)) {
      stage.issues = [...(Array.isArray(stage.issues) ? stage.issues : []), { level: d.issue.level, message: str(d.issue.message, 300) }].slice(-50);
    }
    delete stage.duration_s; // recomputed from recorded times
    return "applied";
  }

  function applyFinding(msg) {
    const d = msg.data;
    if (typeof d.id !== "string" || !ID_PATTERN.test(d.id) || !str(d.title, 160) || !SEVERITIES.includes(d.severity) || !raw.components.some((c) => c.id === d.component)) return "rejected";
    const existing = raw.findings.find((f) => f.id === d.id);
    if (existing) {
      if (!newerThanRecorded(`finding:${d.id}`, msg.at)) { counters.staleUpdates += 1; return "stale-update"; }
      if (str(d.status, 24)) existing.status = str(d.status, 24);
      return "applied";
    }
    if (raw.findings.length >= MAX_FINDINGS) return "rejected";
    lastAt.set(`finding:${d.id}`, toTime(msg.at));
    raw.findings.push({
      id: d.id, title: str(d.title, 160), severity: d.severity, component: d.component, status: str(d.status, 24) || "open",
      stage: raw.stages.some((s) => s.id === d.stage) ? d.stage : "", summary: str(d.summary, 400), discovered: toTime(d.discovered) === null ? msg.at : d.discovered,
      confirmation: CONFIRMATIONS.includes(d.confirmation) ? d.confirmation : "unknown",
    });
    return "applied";
  }

  function applyComponent(msg) {
    const d = msg.data;
    const comp = raw.components.find((c) => c.id === d.id);
    if (!comp || !COMPONENT_STATUSES.includes(d.status)) return "rejected";
    if (!newerThanRecorded(`component:${d.id}`, msg.at)) { counters.staleUpdates += 1; return "stale-update"; }
    comp.status = d.status;
    comp.updated = msg.at;
    if (str(d.summary, 200)) comp.summary = str(d.summary, 200);
    return "applied";
  }

  const STATIC_COMPONENT_KEYS = ["id", "name"];

  function freshComponent(c) {
    const fresh = {};
    for (const key of STATIC_COMPONENT_KEYS) fresh[key] = c[key];
    // Everything else is run-specific (status, summary, metrics, facts, sections, events, errors, reports, timestamps).
    return { ...fresh, status: "idle", summary: "", metrics: [], facts: [], sections: [], events: [], errors: [], reports: [] };
  }

  function applyReset(msg) {
    const next = msg.data.run;
    if (!isObj(next) || typeof next.id !== "string" || !ID_PATTERN.test(next.id) || toTime(next.started ?? msg.at) === null) return "malformed";
    const at = toTime(msg.at);
    if (baselineMs !== null && at < baselineMs) return "stale-reset";
    if (next.id === runId && lastSeq !== null && msg.seq <= lastSeq) return "stale-reset";
    const started = next.started ?? msg.at;
    raw.stages = raw.stages.map((s) => {
      const fresh = { ...s, status: "pending", issues: [] };
      for (const key of ["started", "finished", "duration_s", "note"]) delete fresh[key];
      if (isObj(fresh.progress)) fresh.progress = { done: 0, total: fresh.progress.total };
      if (Array.isArray(fresh.tasks)) fresh.tasks = fresh.tasks.map((t) => ({ ...t, status: "pending" }));
      return fresh;
    });
    raw.logs = []; raw.findings = []; raw.files = [];
    raw.scope = isObj(raw.scope) ? { ...raw.scope, items: [] } : raw.scope;
    raw.components = raw.components.map(freshComponent);
    raw.run = { id: next.id, status: "running", started, scope: str(next.scope, 200) || raw.run.scope };
    raw.meta.generated = msg.at;
    // A repeated run ID never inherits the earlier record: the old summary row is replaced, not merged.
    raw.history = raw.history.filter((row) => row?.id !== next.id);
    raw.history.unshift({ id: next.id, started, duration_s: 0, status: "running", stages_done: 0, stages_total: raw.stages.length, findings: 0, components: [], reports: [], note: "Simulated new run (mock data)." });
    runId = next.id; lastSeq = msg.seq; snapshotSeq = msg.seq; baselineMs = at; seen = new Set(); seenOrder = []; missing = new Set(); missingOverflow = false; lastAt = new Map(); foreignPending = false;
    counters.resets += 1;
    return "reset";
  }

  function applySnapshot(msg) {
    const state = msg.data.state;
    if (!isValidSnapshot(state)) return "malformed";
    if (state.run.id !== msg.run) return "malformed";
    if (isObj(raw.meta) && state.meta.mode !== raw.meta.mode) return "malformed"; // a source never changes mode mid-session
    const generated = toTime(state.meta.generated);
    if (state.run.id === runId) {
      // Same run: never roll back. An equal sequence is a legitimate resynchronisation (it fills gaps).
      if ((lastSeq !== null && msg.seq < lastSeq) || (baselineMs !== null && generated < baselineMs)) return "stale-snapshot";
    } else if (baselineMs !== null && generated < baselineMs) {
      return "stale-snapshot"; // an older run arriving late is not a fresh run
    }
    let candidate;
    try { candidate = clone(state); const out = retainLogs(candidate.logs, maxLogs); candidate.logs = out.logs; counters.dropped += out.dropped; buildModel(candidate); } catch { return "malformed"; }
    raw = candidate;
    runId = raw.run.id; lastSeq = msg.seq; snapshotSeq = msg.seq; baselineMs = generated; seen = new Set(); seenOrder = []; missing = new Set(); missingOverflow = false; lastAt = new Map(); foreignPending = false;
    counters.snapshots += 1;
    return "snapshot";
  }

  function apply(msg, nowMs = 0) {
    try { return applyUnsafe(msg, nowMs); } catch (error) { counters.malformed += 1; return { result: "malformed" }; }
  }

  function applyUnsafe(msg, nowMs) {
    if (!validEnvelope(msg)) { counters.malformed += 1; return { result: "malformed" }; }
    if (msg.type === "snapshot" || msg.type === "reset") {
      const result = msg.type === "snapshot" ? applySnapshot(msg) : applyReset(msg);
      if (result === "malformed") { counters.malformed += 1; return { result }; }
      if (result === "stale-snapshot" || result === "stale-reset") { counters.staleUpdates += 1; return { result }; }
      lastEventAt = nowMs;
      if (connection === CONNECTION.STALE) connection = CONNECTION.CONNECTED;
      syncHistory(); touch();
      return { result };
    }
    if (msg.run !== runId) { counters.foreignRun += 1; foreignPending = true; return { result: "foreign-run" }; }
    if (seen.has(msg.seq) || (snapshotSeq !== null && msg.seq <= snapshotSeq)) { counters.duplicates += 1; return { result: "duplicate" }; } // events at or before the last snapshot are already reflected in it

    let late = false;
    if (lastSeq === null || msg.seq > lastSeq) {
      if (lastSeq !== null) {
        const gap = msg.seq - lastSeq - 1;
        const toRecord = Math.min(gap, MAX_MISSING - missing.size);
        for (let offset = 1; offset <= toRecord; offset += 1) missing.add(lastSeq + offset);
        if (gap > toRecord) missingOverflow = true;
      }
      lastSeq = msg.seq;
    } else {
      late = true; missing.delete(msg.seq); counters.outOfOrder += 1;
    }
    remember(msg.seq);

    let result = "applied";
    if (msg.type === "log") result = applyLog(msg, late);
    else if (msg.type === "stage") result = applyStage(msg);
    else if (msg.type === "finding") result = applyFinding(msg);
    else if (msg.type === "component") result = applyComponent(msg);
    if (result === "rejected") { counters.rejected += 1; return { result }; }
    if (result === "duplicate" || result === "stale-update") return { result };

    counters.applied += 1;
    lastEventAt = nowMs;
    if (connection === CONNECTION.STALE) connection = CONNECTION.CONNECTED;
    const t = toTime(msg.at);
    if (t !== null && (toTime(raw.meta.generated) === null || t > toTime(raw.meta.generated))) raw.meta.generated = msg.at;
    syncHistory(); touch();
    return { result: late ? "out-of-order" : result };
  }

  // Applies a burst of messages and notifies subscribers once. Anything beyond MAX_BATCH is rejected.
  function applyBatch(messages, nowMs = 0) {
    if (!Array.isArray(messages)) { counters.malformed += 1; return []; }
    const accepted = messages.slice(0, MAX_BATCH);
    counters.rejected += messages.length - accepted.length;
    const results = [];
    batching = true; dirty = false;
    try { for (const msg of accepted) results.push(apply(msg, nowMs).result); } finally { batching = false; }
    if (dirty) { dirty = false; emit("data"); }
    return results;
  }

  return {
    apply,
    applyBatch,
    setConnection(next, nowMs = 0) {
      if (!Object.values(CONNECTION).includes(next) || next === connection) return connection;
      connection = next;
      if (next === CONNECTION.CONNECTED) lastEventAt = nowMs;
      emit("connection");
      return connection;
    },
    // Marks a silent stream as stale once nothing has arrived for staleAfterMs.
    tick(nowMs) {
      if (connection === CONNECTION.CONNECTED && lastEventAt !== null && nowMs - lastEventAt > staleAfterMs) { connection = CONNECTION.STALE; emit("connection"); }
      return connection;
    },
    status() {
      return {
        connection, runId, lastSeq, version, staleAfterMs, maxLogs, retained: raw.logs.length,
        missing: [...missing].sort((a, b) => a - b).slice(0, 50), missingCount: missing.size, missingOverflow,
        needsRefresh: missing.size > 0 || foreignPending, counters: { ...counters },
      };
    },
    model() { if (!cache) cache = buildModel(raw); return cache; },
    logs() { return raw.logs.slice(); },
    snapshot() { return clone(raw); },
    subscribe(fn) { subscribers.add(fn); return () => subscribers.delete(fn); },
    subscriberCount: () => subscribers.size,
    dispose() { subscribers.clear(); seen = new Set(); seenOrder = []; missing = new Set(); lastAt = new Map(); },
  };
}
