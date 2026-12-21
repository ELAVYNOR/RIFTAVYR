import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));
const { createPageLoader } = await js("page-loader.js");
const contracts = await js("contracts.js");
const { createEventBus, createDemoSource, createDisconnectedLiveSource, createLiveSource, selectSource, modeFromSearch, MODES } = await js("source.js");
const { createLiveState } = await js("live-state.js");

const raw = () => JSON.parse(readFileSync(path.join(root, "fixtures", "demo_state.json"), "utf8"));
const RUN = raw().run.id;
const at = (n) => new Date(Date.parse("2026-01-01T10:00:00Z") + n * 1000).toISOString();
const logMsg = (seq, source = raw().components[0].id) => ({ seq, run: RUN, type: "log", at: at(seq), data: { id: `t-${seq}`, level: "info", source, message: "Synthetic test event." } });

test("page loader loads once, caches, and recovers after a failed load", async () => {
  let calls = 0;
  let fail = true;
  const loader = createPageLoader({ ok: async () => { calls += 1; return () => "page"; }, flaky: async () => { if (fail) throw new Error("boom"); return () => "later"; }, bad: async () => 42 });
  const [a, b] = await Promise.all([loader.load("ok"), loader.load("ok")]);
  assert.equal(a, b);
  assert.equal(calls, 1);
  assert.equal(loader.isReady("ok"), true);
  assert.equal(await loader.load("missing"), null);
  assert.equal(loader.knows("constructor"), false);
  await assert.rejects(loader.load("flaky"), /boom/);
  assert.equal(loader.isReady("flaky"), false);
  fail = false;
  assert.equal((await loader.load("flaky"))(), "later");
  await assert.rejects(loader.load("bad"), /no renderer/);
});

test("every route id has a lazy loader and no page is imported eagerly", async () => {
  const { ROUTES, DETAIL_ROUTES } = await js("routes.js");
  const src = readFileSync(path.join(root, "static", "js", "pages.js"), "utf8");
  assert.doesNotMatch(src, /^import .* from "\.\/page-(?!loader)/m);
  for (const id of [...ROUTES.map((r) => r.id), ...DETAIL_ROUTES.map((r) => r.id)]) assert.match(src, new RegExp(`"?${id}"?:|COMPONENT_ROUTE_IDS`), id);
});

test("the demo fixture satisfies the frontend contract", () => {
  assert.deepEqual(contracts.validateRunSnapshot(raw()), []);
});

test("contract validators reject malformed and path-like records", () => {
  assert.ok(contracts.validateStageSummary({ id: "../x", name: "n", status: "complete" }).length);
  assert.ok(contracts.validateStageSummary({ id: "s1", name: "n", status: "done" }).length);
  assert.ok(contracts.validateStageSummary({ id: "s1", name: "n", status: "running", progress: { done: 5, total: 2 } }).length);
  assert.deepEqual(contracts.validateStageSummary({ id: "s1", name: "n", status: "running", progress: { done: 1, total: 2 } }), []);
  assert.ok(contracts.validateComponentHealth({ id: "c", name: "C", status: "fine" }).length);
  assert.ok(contracts.validateLogSummary({ id: "l", ts: "nope", level: "info", source: "c", message: "m" }).length);
  assert.ok(contracts.validateLogSummary({ id: "l", ts: at(1), level: "trace", source: "c", message: "m" }).length);
  for (const dir of ["../etc", "/abs", "a\\b", "C:/x", "a/../b"]) assert.ok(contracts.validateArtifactMeta({ id: "f", name: "a.txt", type: "text", status: "available", dir }).length, dir);
  for (const name of ["a/b.txt", "..\\b", ""]) assert.ok(contracts.validateArtifactMeta({ id: "f", name, type: "text", status: "available" }).length, name);
  assert.deepEqual(contracts.validateArtifactMeta({ id: "f", name: "a.txt", type: "text", status: "available", size_bytes: 3, dir: "reports/demo" }), []);
  assert.ok(contracts.validateEventEnvelope({ seq: 0, type: "log", run: RUN, at: at(1), data: {} }).length);
  assert.ok(contracts.validateEventEnvelope({ seq: 1, type: "exec", run: RUN, at: at(1), data: {} }).length);
  assert.deepEqual(contracts.validateEventEnvelope({ seq: 1, type: "heartbeat", run: RUN, at: at(1) }), []);
  const dup = raw(); dup.stages.push({ ...dup.stages[0] });
  assert.ok(contracts.validateRunSnapshot(dup).some((p) => p.includes("duplicate")));
  assert.ok(contracts.validateRunSnapshot(null).length);
  const many = raw(); many.stages = Array.from({ length: 200 }, () => ({}));
  assert.ok(contracts.validateRunSnapshot(many).length <= 20);
});

test("mode selection never serves demo data as live", async () => {
  assert.equal(modeFromSearch(""), MODES.DEMO);
  assert.equal(modeFromSearch("?mode=live"), MODES.LIVE);
  assert.equal(modeFromSearch("?mode=bogus"), MODES.DEMO);
  const live = selectSource("?mode=live");
  assert.equal(live.connected, false);
  await assert.rejects(live.load(), /not connected/);
  assert.equal(typeof live.subscribe(() => {}), "function");
  assert.equal(createLiveSource({}).connected, false);
  assert.equal(createDisconnectedLiveSource().mode, "live");
  const demo = createDemoSource({ load: async () => raw() });
  assert.equal((await demo.load()).meta.mode, "demo");
  await assert.rejects(createDemoSource({ load: async () => ({ meta: { mode: "live" } }) }).load(), /not marked as demo/);
});

test("a live source accepts only live-marked, contract-valid data and valid events", async () => {
  const snap = { ...raw(), meta: { ...raw().meta, mode: "live" } };
  let handler = null; let unsubscribed = 0;
  const transport = { snapshot: async () => snap, subscribe: (fn) => { handler = fn; return () => { unsubscribed += 1; }; } };
  const source = createLiveSource(transport);
  assert.equal((await source.load()).meta.mode, "live");
  const seen = [];
  const off = source.subscribe((e) => seen.push(e.seq));
  handler(logMsg(1)); handler({ seq: "x" }); handler(logMsg(2));
  assert.deepEqual(seen, [1, 2]);
  off();
  assert.equal(unsubscribed, 1);
  await assert.rejects(createLiveSource({ ...transport, snapshot: async () => raw() }).load(), /marked live/);
  await assert.rejects(createLiveSource({ ...transport, snapshot: async () => ({ ...snap, stages: "x" }) }).load(), /contract/);
});

test("event bus isolates failing subscribers and unsubscribes cleanly", () => {
  const bus = createEventBus(); const got = [];
  const quiet = console.error; console.error = () => {};
  try {
    bus.subscribe(() => { throw new Error("bad subscriber"); });
    const off = bus.subscribe((e) => got.push(e));
    bus.emit(1); off(); bus.emit(2);
  } finally { console.error = quiet; }
  assert.deepEqual(got, [1]);
  assert.equal(bus.size(), 1);
  assert.throws(() => bus.subscribe(null), TypeError);
  bus.dispose();
  assert.equal(bus.size(), 0);
});

test("a burst is applied with a single notification and bounded size", () => {
  const live = createLiveState(raw(), { maxLogs: 100 });
  let notices = 0;
  live.subscribe(({ kind }) => { if (kind === "data") notices += 1; });
  const results = live.applyBatch(Array.from({ length: 50 }, (_, i) => logMsg(i + 1)), 0);
  assert.equal(results.length, 50);
  assert.equal(notices, 1);
  assert.deepEqual(live.applyBatch("nope"), []);
  const before = live.status().counters.rejected;
  live.applyBatch(Array.from({ length: 5001 }, (_, i) => logMsg(100 + i)), 0);
  assert.equal(live.status().counters.rejected, before + 1);
});

test("memory stays bounded over a long event run", () => {
  const live = createLiveState(raw(), { maxLogs: 200 });
  for (let i = 1; i <= 20000; i += 1) live.apply(logMsg(i), 0);
  const status = live.status();
  assert.ok(status.retained <= 200);
  assert.ok(live.logs().length <= 200);
  assert.ok(status.counters.dropped > 19000);
  assert.ok(status.missingCount <= 1000);
});

test("script-like strings stay inert data in contracts and live state", () => {
  const evil = '<img src=x onerror="alert(1)">';
  const live = createLiveState(raw());
  live.apply({ ...logMsg(1), data: { id: "evil-1", level: "info", source: raw().components[0].id, message: evil } }, 0);
  assert.ok(live.logs().some((row) => row.message === evil || row.message.includes("onerror")));
  assert.deepEqual(contracts.validateLogSummary({ id: "e", ts: at(1), level: "info", source: "c", message: evil }), []);
});
