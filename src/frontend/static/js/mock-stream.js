// Deterministic mock event stream and a controller that drives it into a live state.
// Everything here is simulated display data. It is a stand-in for the later read-only
// transport, it never opens a network connection, and it cannot affect any run.

import { ID_PATTERN } from "./model.js";
import { CONNECTION, createLiveState } from "./live-state.js";

function mulberry32(seed) {
  let a = seed | 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const LOG_TEXT = ["Demo checkpoint recorded.", "Synthetic batch processed.", "Demo queue depth sampled.", "Summary figures refreshed.", "Demo adapter heartbeat observed.", "Synthetic work item completed."];
const WARN_TEXT = ["Demo latency above its synthetic threshold.", "Synthetic retry recorded."];
const ERROR_TEXT = ["Synthetic request failed and was recorded."];
const FINDING_TITLES = ["Demo: simulated exposure note", "Demo: simulated configuration note"];

const isoAt = (ms) => new Date(ms).toISOString();

export function createGenerator({ seed = 7, run, startSeq = 1, startMs, peek }) {
  const rand = mulberry32(seed);
  let seq = startSeq;
  let n = 0;
  let runId = run;
  let findingCount = 0;

  function nextStageEvent(raw) {
    const stages = raw.stages;
    const done = new Set(stages.filter((s) => s.status === "complete" || s.status === "skipped").map((s) => s.id));
    const active = stages.find((s) => (s.status === "running" || s.status === "warning") && s.progress && s.progress.done < s.progress.total);
    if (active) {
      const done2 = active.progress.done + 1;
      return { id: active.id, status: done2 >= active.progress.total ? "complete" : active.status, progress: { done: done2, total: active.progress.total } };
    }
    const ready = stages.find((s) => s.status === "pending" && (s.depends_on || []).every((d) => done.has(d)));
    if (ready) return { id: ready.id, status: "running", ...(ready.progress ? { progress: { done: 0, total: ready.progress.total } } : {}) };
    const open = stages.find((s) => s.status === "running" && !s.progress);
    return open ? { id: open.id, status: "complete" } : null;
  }

  return {
    get seq() { return seq; },
    get run() { return runId; },
    setRun(id) { runId = id; },
    bump() { const value = seq; seq += 1; return value; },
    next() {
      const raw = peek();
      const index = n; n += 1;
      const at = isoAt(startMs + index * 1000);
      const base = { seq: seq, run: runId, at };
      seq += 1;
      const kind = index % 10;
      const sources = raw.components.map((c) => c.id);
      if (kind === 6 || kind === 7) {
        const data = nextStageEvent(raw);
        if (data) return { ...base, type: "stage", data };
      }
      if (kind === 8) {
        const comp = raw.components[Math.floor(rand() * raw.components.length)];
        return { ...base, type: "component", data: { id: comp.id, status: comp.status } };
      }
      if (kind === 9 && index % 40 !== 29) return { ...base, type: "heartbeat" };
      if (index % 40 === 29) {
        findingCount += 1;
        const comp = sources[Math.floor(rand() * sources.length)];
        const severity = ["low", "medium", "high"][Math.floor(rand() * 3)];
        return { ...base, type: "finding", data: { id: `sim-${runId}-${findingCount}`, title: FINDING_TITLES[findingCount % 2], severity, component: comp, status: "open", summary: "Synthetic finding produced by the mock stream.", confirmation: "unconfirmed" } };
      }
      const roll = rand();
      const level = roll < 0.1 ? "debug" : roll < 0.8 ? "info" : roll < 0.95 ? "warn" : "error";
      const pool = level === "warn" ? WARN_TEXT : level === "error" ? ERROR_TEXT : LOG_TEXT;
      return { ...base, type: "log", data: { id: `sim-${base.seq}`, level, source: sources[Math.floor(rand() * sources.length)], message: pool[Math.floor(rand() * pool.length)] } };
    },
  };
}

const defaultClock = () => (typeof performance !== "undefined" ? performance.now() : Date.now());

export function createStreamController({ live, seed = 7, intervalMs = 1000, now = defaultClock, setTimer = setInterval, clearTimer = clearInterval } = {}) {
  const server = createLiveState(live.snapshot(), { maxLogs: 5000 });
  const generator = createGenerator({ seed, run: server.status().runId, startMs: Date.parse(server.snapshot().meta.generated) + 1000, peek: () => server.snapshot() });
  const subscribers = new Set();
  let timer = null;
  let running = false;
  let stalled = false;
  let chaos = false;
  let counter = 0;
  let held = null;
  let runIndex = 0;

  const emit = () => { for (const fn of [...subscribers]) fn(); };
  const delivering = () => running && !stalled && live.status().connection === CONNECTION.CONNECTED;

  function deliver(msg, t) {
    counter += 1;
    if (!chaos) { live.apply(msg, t); return; }
    if (counter % 7 === 0) { live.apply(msg, t); live.apply(msg, t); return; }
    if (counter % 11 === 0 && !held) { held = msg; return; }
    if (held) { const late = held; held = null; live.apply(msg, t); live.apply(late, t); return; }
    if (counter % 13 === 0) live.apply({ seq: "bad", type: "log" }, t);
    live.apply(msg, t);
  }

  function tick() {
    if (!running) return;
    const t = now();
    if (live.status().connection === CONNECTION.CONNECTING) live.setConnection(CONNECTION.CONNECTED, t);
    const msg = generator.next();
    server.apply(msg, t); // the simulated source of truth always advances, even when the client misses events
    if (delivering()) deliver(msg, t);
    live.tick(t);
  }

  function sendToLive(msg) { if (delivering() || live.status().connection === CONNECTION.STALE) { live.apply(msg, now()); return true; } return false; }

  return {
    start() {
      if (running) return false;
      running = true; stalled = false;
      live.setConnection(CONNECTION.CONNECTING, now());
      timer = setTimer(tick, intervalMs);
      emit(); return true;
    },
    stop() {
      if (!running) return false;
      clearTimer(timer); timer = null; running = false; stalled = false; held = null;
      live.setConnection(CONNECTION.DISCONNECTED, now());
      emit(); return true;
    },
    disconnect() { if (!running) return false; live.setConnection(CONNECTION.RECONNECTING, now()); emit(); return true; },
    reconnect() { if (!running) return false; stalled = false; live.setConnection(CONNECTION.CONNECTED, now()); emit(); return true; },
    stall() { if (!delivering()) return false; stalled = true; emit(); return true; },
    newRun() {
      if (!running) return false;
      runIndex += 1;
      const id = `demo-run-sim-${String(runIndex).padStart(2, "0")}`;
      const msg = { seq: generator.bump(), run: id, type: "reset", at: isoAt(Date.parse(server.snapshot().meta.generated) + 1000), data: { run: { id, started: isoAt(Date.parse(server.snapshot().meta.generated) + 1000) } } };
      server.apply(msg, now());
      generator.setRun(id);
      if (delivering()) live.apply(msg, now());
      emit(); return true;
    },
    // Full refresh: replaces the client's data with the simulated source of truth.
    refresh() {
      const current = live.status().connection;
      if (!running || (current !== CONNECTION.CONNECTED && current !== CONNECTION.STALE)) return false;
      const state = server.snapshot();
      const snapshot = { seq: Math.max(1, server.status().lastSeq ?? 1), run: state.run.id, type: "snapshot", at: state.meta.generated, data: { state } };
      stalled = false;
      const ok = live.apply(snapshot, now()).result === "snapshot";
      emit(); return ok;
    },
    setChaos(value) { chaos = Boolean(value); held = null; emit(); },
    status: () => ({ running, stalled, chaos, serverRun: server.status().runId, serverSeq: server.status().lastSeq }),
    subscribe(fn) { subscribers.add(fn); return () => subscribers.delete(fn); },
    tick, // exposed for deterministic tests
    sendToLive,
    dispose() {
      if (timer !== null) clearTimer(timer);
      timer = null; running = false; stalled = false; held = null; subscribers.clear();
    },
  };
}

export const isRunId = (id) => typeof id === "string" && ID_PATTERN.test(id);
