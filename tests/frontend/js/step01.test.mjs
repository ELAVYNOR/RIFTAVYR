import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));
const { normalizeState, summarizeStages } = await js("model.js");
const { createLiveState, isValidSnapshot, buildModel } = await js("live-state.js");
const { validateRunSnapshot } = await js("contracts.js");
const { normalizeFileEntry, fileEntries } = await js("files-model.js");
const { withGlobalParams, createRouter } = await js("router.js");
const { queryToState, stateToQuery } = await js("tablelogic.js");

const raw = () => JSON.parse(readFileSync(path.join(root, "fixtures", "demo_state.json"), "utf8"));
const asLive = (state) => { const copy = structuredClone(state); copy.meta.mode = "live"; return copy; };
const RUN = raw().run.id;
const at = (n) => new Date(Date.parse("2026-01-01T10:00:00Z") + n * 1000).toISOString();
const stageMsg = (seq, id, status, extra = {}) => ({ seq, run: RUN, type: "stage", at: at(seq), data: { id, status, ...extra } });
const snapMsg = (seq, state, run = state.run.id, when = state.meta.generated) => ({ seq, run, type: "snapshot", at: when, data: { state } });
const resetMsg = (seq, id, when) => ({ seq, run: id, type: "reset", at: when || at(seq), data: { run: { id, started: when || at(seq) } } });

const stage = (over) => ({ id: "x1", name: "X", component: "qito", status: "running", ...over });
const modelOf = (stages) => normalizeState({ meta: { mode: "demo", generated: "2026-01-01T09:30:00Z" }, run: { id: "r1", status: "running" }, stages });

// ---- F01 ----
test("F01: task rows and work counts that disagree produce a conflict, not a percentage", () => {
  const m = modelOf([stage({ tasks: [{ id: "a", name: "A", status: "complete" }, { id: "b", name: "B", status: "pending" }], progress: { done: 2, total: 2 } })]);
  const s = m.stages[0];
  assert.equal(s.hasConflict, true);
  assert.equal(s.pct, null);
  assert.equal(m.summary.stagesWithConflicts, 1);
  assert.notEqual(m.summary.progress.basis, "items");
  assert.ok(m.dataIssues.some((i) => /Task rows report 1 of 2/.test(i.message)));
});

test("F01: complete with unfinished work, pending with work, and consistent records", () => {
  const complete = modelOf([stage({ status: "complete", progress: { done: 3, total: 5 } })]).stages[0];
  assert.equal(complete.hasConflict, true);
  assert.equal(complete.pct, null);
  const pending = modelOf([stage({ status: "pending", progress: { done: 1, total: 4 } })]).stages[0];
  assert.equal(pending.hasConflict, true);
  const ok = modelOf([stage({ status: "complete", tasks: [{ id: "a", name: "A", status: "complete" }], progress: { done: 1, total: 1 } })]).stages[0];
  assert.equal(ok.hasConflict, false);
  assert.equal(ok.pct, 100);
});

test("F01: failed, skipped, unknown and zero-work stages never count as success", () => {
  const m = modelOf([
    stage({ id: "f", status: "failed", progress: { done: 2, total: 4 } }),
    stage({ id: "s", status: "skipped" }),
    stage({ id: "u", status: "mystery" }),
    stage({ id: "z", status: "running", progress: { done: 0, total: 0 } }),
    stage({ id: "c", status: "complete", progress: { done: 3, total: 3 } }),
  ]);
  const sum = summarizeStages(m.stages);
  assert.equal(sum.counts.complete, 1);
  assert.equal(sum.counts.failed, 1);
  assert.equal(m.stageById.get("z").progress, null);
  assert.equal(m.stageById.get("u").status, "unknown");
  assert.equal(sum.countable, 3);
});

test("F01: a live stage update that contradicts its task rows stays marked", () => {
  const state = raw();
  const target = state.stages.find((s) => Array.isArray(s.tasks) && s.status !== "complete" && s.tasks.some((t) => t.status !== "complete"));
  const live = createLiveState(state);
  assert.equal(live.apply(stageMsg(1, target.id, "complete", { progress: { done: 9, total: 9 } })).result, "applied");
  const after = live.model().stageById.get(target.id);
  assert.equal(after.status, "complete");
  assert.equal(after.hasConflict, true);
  assert.equal(after.pct, null);
});

// ---- F02 ----
test("F02: a new run clears run-specific component, stage and history data", () => {
  const live = createLiveState(raw());
  assert.equal(live.apply(resetMsg(1, "demo-run-new")).result, "reset");
  const m = live.model();
  assert.equal(m.run.id, "demo-run-new");
  assert.equal(m.files.length + m.findings.length + m.logs.length, 0);
  for (const c of m.components) {
    assert.equal(c.summary, "");
    assert.deepEqual(c.metrics, []);
    assert.equal(c.status, "idle");
    assert.equal(c.updated, null);
    assert.equal(c.detail.present, false);
    assert.deepEqual([c.detail.facts.length, c.detail.sections.length, c.detail.events.length, c.detail.reports.length], [0, 0, 0, 0]);
  }
  assert.ok(m.stages.every((s) => s.status === "pending" && s.note === "" && s.started === null && s.issues.length === 0));
  const row = m.history.find((r) => r.id === "demo-run-new");
  assert.deepEqual([row.stages_done, row.findings, row.reports.length], [0, 0, 0]);
});

test("F02: a repeated run ID replaces the earlier history row instead of inheriting it", () => {
  const state = raw();
  const old = state.history[state.history.length - 1];
  const live = createLiveState(state);
  live.apply(resetMsg(1, old.id));
  const rows = live.snapshot().history.filter((r) => r.id === old.id);
  assert.equal(rows.length, 1);
  assert.deepEqual([rows[0].status, rows[0].findings, rows[0].components.length, rows[0].reports.length], ["running", 0, 0, 0]);
});

// ---- F03 / F04 ----
test("F03: demo and live-marked snapshots satisfy the same contract; a mode switch is rejected", () => {
  const demo = raw();
  assert.equal(isValidSnapshot(demo), true);
  assert.equal(isValidSnapshot(asLive(demo)), true);
  assert.deepEqual(validateRunSnapshot(asLive(demo)), []);
  const live = createLiveState(asLive(demo));
  const next = asLive(demo); next.meta.generated = at(5);
  assert.equal(live.apply(snapMsg(1, next)).result, "snapshot");
  const demoLive = createLiveState(demo);
  assert.equal(demoLive.apply(snapMsg(1, next)).result, "malformed");
  assert.equal(demoLive.model().meta.mode, "demo");
});

test("F04: malformed nested rows are rejected atomically and never throw or replace good state", () => {
  const live = createLiveState(raw());
  const before = JSON.stringify(live.snapshot());
  const bads = [
    (s) => { s.stages[0] = null; },
    (s) => { s.stages[1].tasks = [null]; },
    (s) => { s.stages[1].tasks = [{ id: "t", name: "T", status: "weird" }]; },
    (s) => { s.stages[1].issues = "nope"; },
    (s) => { s.components[0].reports = { a: 1 }; },
    (s) => { s.history[0] = null; },
    (s) => { s.history[0].reports = 5; },
    (s) => { s.findings[0].severity = "huge"; },
    (s) => { s.files[0].size_bytes = -4; },
    (s) => { s.logs[0] = 7; },
    (s) => { s.stages.push({ ...s.stages[0] }); },
    (s) => { delete s.history; },
    (s) => { s.meta.generated = "not a time"; },
    (s) => { s.findings = Array.from({ length: 5001 }, (_, i) => ({ id: `f${i}`, title: "t", severity: "low", component: "qito", status: "open" })); },
  ];
  bads.forEach((mutate, index) => {
    const state = raw(); mutate(state);
    let result;
    assert.doesNotThrow(() => { result = live.apply(snapMsg(index + 1, state)).result; }, `case ${index}`);
    assert.equal(result, "malformed", `case ${index}`);
  });
  assert.equal(JSON.stringify(live.snapshot()), before);
  assert.ok(live.status().counters.malformed >= bads.length);
});

// ---- F05 ----
test("F05: an older same-run snapshot never rolls state back; an equal sequence resynchronises", () => {
  const live = createLiveState(raw());
  const target = raw().stages.find((s) => s.status === "pending" && !s.tasks);
  live.apply(stageMsg(5, target.id, "running"));
  const stale = raw(); stale.meta.generated = "2026-01-01T09:10:00Z";
  assert.equal(live.apply(snapMsg(6, stale)).result, "stale-snapshot");
  assert.equal(live.model().stageById.get(target.id).status, "running");
  const lowSeq = raw(); lowSeq.meta.generated = at(100);
  assert.equal(live.apply(snapMsg(2, lowSeq)).result, "stale-snapshot");
  const fresh = raw(); fresh.meta.generated = at(100);
  live.apply(stageMsg(9, target.id, "running"));
  assert.equal(live.apply(snapMsg(9, fresh)).result, "snapshot");
  assert.equal(live.status().missingCount, 0);
});

test("F05: events already covered by a snapshot cannot undo it", () => {
  const live = createLiveState(raw());
  const target = raw().stages.find((s) => s.status === "pending" && !s.tasks);
  const snap = raw(); snap.meta.generated = at(50);
  snap.stages.find((s) => s.id === target.id).status = "complete";
  assert.equal(live.apply(snapMsg(20, snap)).result, "snapshot");
  assert.equal(live.apply(stageMsg(12, target.id, "running")).result, "duplicate");
  assert.equal(live.model().stageById.get(target.id).status, "complete");
  assert.equal(live.apply({ ...stageMsg(21, target.id, "complete"), at: at(60) }).result, "applied");
  assert.equal(live.apply({ ...stageMsg(22, target.id, "running"), at: at(40) }).result, "stale-update");
});

test("F05: fresh-run reset resynchronises, stale resets and late older-run snapshots are refused", () => {
  const live = createLiveState(raw());
  live.apply(stageMsg(4, raw().stages[3].id, "running"));
  assert.equal(live.apply(resetMsg(8, "demo-run-b", at(60))).result, "reset");
  assert.equal(live.status().runId, "demo-run-b");
  assert.equal(live.apply(resetMsg(3, "demo-run-b", at(61))).result, "stale-reset");
  assert.equal(live.apply(resetMsg(9, "demo-run-c", "2026-01-01T09:00:00Z")).result, "stale-reset");
  const older = raw(); older.run.id = "demo-run-a"; older.meta.generated = "2026-01-01T09:00:00Z";
  assert.equal(live.apply(snapMsg(10, older)).result, "stale-snapshot");
  assert.equal(live.status().runId, "demo-run-b");
  assert.equal(live.apply({ seq: 11, run: "demo-run-a", type: "log", at: at(70), data: {} }).result, "foreign-run");
  const mismatch = raw(); mismatch.meta.generated = at(200);
  assert.equal(live.apply(snapMsg(12, mismatch, "other-run")).result, "malformed");
});

test("F05: malformed envelopes never crash and subscriptions are released", () => {
  const live = createLiveState(raw());
  for (const bad of [null, undefined, 5, "x", [], {}, { seq: 1 }, { seq: "1", run: RUN, type: "log", at: at(1), data: {} }, { seq: 1, run: RUN, type: "snapshot", at: at(1), data: { state: 3 } }]) {
    assert.doesNotThrow(() => live.apply(bad));
  }
  let calls = 0;
  const off = live.subscribe(() => { calls += 1; });
  live.apply(stageMsg(1, raw().stages[3].id, "running"));
  assert.ok(calls >= 1);
  off();
  assert.equal(live.subscriberCount(), 0);
  live.subscribe(() => {});
  live.dispose();
  assert.equal(live.subscriberCount(), 0);
});

// ---- F06 ----
test("F06: global parameters are kept and table state round-trips through the query", () => {
  assert.equal(withGlobalParams(new URLSearchParams("q=a"), "?mode=live&x=1").toString(), "q=a&mode=live");
  assert.equal(withGlobalParams(new URLSearchParams("mode=demo"), "?mode=live").toString(), "mode=demo");
  const state = { query: "tls", filters: { status: "open" }, sortKey: "name", sortDir: "desc", page: 3 };
  const back = queryToState(Object.fromEntries(stateToQuery(state, ["status"])), { filterOptions: { status: ["open", "closed"] }, sortKeys: ["name"] });
  assert.deepEqual(back, state);
});

test("F06: replaceQuery updates the router's view of the URL and does nothing when unchanged", () => {
  const listeners = {};
  const location = { pathname: "/findings", search: "?mode=live", origin: "http://127.0.0.1:1" };
  const writes = [];
  globalThis.window = {
    location,
    history: { replaceState: (_s, _t, url) => { writes.push(url); const u = new URL(url, location.origin); location.pathname = u.pathname; location.search = u.search; }, pushState() {} },
    addEventListener() {}, removeEventListener() {},
  };
  globalThis.document = { addEventListener() {}, removeEventListener() {} };
  const seen = [];
  const router = createRouter({ onChange() {}, onQuery: (s) => seen.push(s) });
  router.replaceQuery(new URLSearchParams("severity=high&page=2"));
  assert.deepEqual(writes, ["/findings?severity=high&page=2&mode=live"]);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].route.query.severity, "high");
  assert.equal(seen[0].route.query.mode, "live");
  router.replaceQuery(new URLSearchParams("severity=high&page=2"));
  assert.equal(writes.length, 1);
  assert.equal(seen.length, 1);
  void listeners;
  delete globalThis.window; delete globalThis.document;
});

test("F06: main.js keeps view state without rebuilding the page", () => {
  const main = readFileSync(path.join(root, "static", "js", "main.js"), "utf8");
  assert.match(main, /onQuery:/);
  assert.match(main, /querySilent/);
  assert.match(main, /captureView/);
});

// ---- F07 ----
test("F07: file metadata normalization is idempotent and keeps the known size", () => {
  const original = { id: "o01", name: "a.json", type: "json", component: "qito", stage: "s02", size_bytes: 4821, modified: "2026-01-01T09:20:00Z", dir: "qito/reports", status: "available" };
  const once = normalizeFileEntry(original);
  const twice = normalizeFileEntry(once);
  assert.equal(once.size, 4821);
  assert.deepEqual(twice, once);
  const fromModel = fileEntries(buildModel(raw()));
  for (const entry of fromModel) assert.deepEqual(normalizeFileEntry(entry), entry);
});

test("F07: unknown, invalid and unsupported metadata stay explicit instead of becoming wrong values", () => {
  assert.equal(normalizeFileEntry({ id: "a", name: "n", size_bytes: null }).size, null);
  assert.equal(normalizeFileEntry({ id: "a", name: "n", size_bytes: -1 }).size, null);
  assert.equal(normalizeFileEntry({ id: "a", name: "n", size: 12 }).size, 12);
  assert.equal(normalizeFileEntry({ id: "a", name: "n", size: Number.NaN }).size, null);
  assert.equal(normalizeFileEntry({ id: "a", name: "n", modified: "garbage" }).modified, null);
  assert.equal(normalizeFileEntry({ id: "a", name: "n", status: "weird" }).status, "unavailable");
  assert.equal(normalizeFileEntry({ id: "a", name: "n", status: "missing" }).status, "missing");
  assert.equal(normalizeFileEntry({ id: "a", name: "n", dir: "../etc" }).dir, "other");
});
