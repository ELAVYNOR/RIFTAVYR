import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));
const { createHttpTransport } = await js("live-transport.js");
const { createLiveSource, selectSource } = await js("source.js");
const { validateTransport } = await js("adapter.js");
const { validateRunSnapshot } = await js("contracts.js");
const { buildModel } = await js("live-state.js");
const { filePreviewUrl, fileDownloadUrl } = await js("files-model.js");
const { setActiveMode } = await js("presentation.js");

const json = (body, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify(body) });
const liveSnapshot = () => {
  const raw = JSON.parse(readFileSync(path.join(root, "fixtures", "demo_state.json"), "utf8"));
  raw.meta = { ...raw.meta, mode: "live", seq: 3 };
  return raw;
};
const manual = () => {
  const queue = [];
  return { schedule: (fn) => { queue.push(fn); return queue.length; }, cancel: () => {}, run: async () => { const fn = queue.shift(); if (fn) await fn(); }, pending: () => queue.length };
};

test("transport only exposes read-only members and sets its cursor from the snapshot", async () => {
  const urls = [];
  const t = createHttpTransport({ fetchFn: async (url, init) => { urls.push([url, init.method]); return url.endsWith("/snapshot") ? json(liveSnapshot()) : json({ seq: 3, events: [] }); }, ...manual() });
  assert.deepEqual(validateTransport(t), []);
  const snap = await t.snapshot();
  assert.equal(snap.meta.seq, 3);
  const timers = manual();
  const t2 = createHttpTransport({ fetchFn: async (url, init) => { urls.push([url, init.method]); return json({ seq: 3, events: [] }); }, ...timers });
  const states = [];
  const off = t2.subscribe(() => {}, (s) => states.push(s));
  await timers.run();
  assert.ok(urls.some(([u]) => u.endsWith("/events?after=0")));
  assert.ok(urls.every(([, method]) => method === "GET"));
  assert.deepEqual(states, ["connected"]);
  off();
});

test("transport delivers newer events once, advances the cursor and reconnects after a failure", async () => {
  const timers = manual();
  const calls = [];
  let fail = false;
  const t = createHttpTransport({ fetchFn: async (url) => {
    calls.push(url);
    if (fail) throw new Error("down");
    return url.includes("after=0") ? json({ seq: 4, events: [{ seq: 4, type: "snapshot" }] }) : json({ seq: 4, events: [] });
  }, ...timers });
  const got = []; const states = [];
  const off = t.subscribe((e) => got.push(e.seq), (s) => states.push(s));
  await timers.run();
  fail = true;
  await timers.run();
  fail = false;
  await timers.run();
  assert.deepEqual(got, [4]);
  assert.ok(calls[2].endsWith("after=4"));
  assert.deepEqual(states, ["connected", "reconnecting", "connected"]);
  off();
  await timers.run();
  assert.equal(calls.length, 3);
});

test("a waiting monitor and an unreachable monitor give honest errors", async () => {
  const waiting = createHttpTransport({ fetchFn: async () => json({ reason: "waiting_for_run" }, 503) });
  await assert.rejects(() => waiting.snapshot(), /Waiting for the run/);
  const down = createHttpTransport({ fetchFn: async () => { throw new Error("refused"); } });
  await assert.rejects(() => down.snapshot(), /could not be reached/);
});

test("live source accepts a live snapshot, refuses a demo-marked one and never falls back to demo", async () => {
  const good = createLiveSource(createHttpTransport({ fetchFn: async () => json(liveSnapshot()) }));
  assert.equal((await good.load()).meta.mode, "live");
  const demo = liveSnapshot(); demo.meta.mode = "demo";
  const bad = createLiveSource(createHttpTransport({ fetchFn: async () => json(demo) }));
  await assert.rejects(() => bad.load(), /live/i);
  const unplugged = selectSource("?mode=live");
  assert.equal(unplugged.connected, false);
  await assert.rejects(() => unplugged.load(), /never shown in its place/);
});

test("live source forwards valid events and connection states and stops polling when unsubscribed", async () => {
  const timers = manual();
  let polls = 0;
  const source = createLiveSource(createHttpTransport({ fetchFn: async () => { polls += 1; return json({ seq: 9, events: [{ seq: 9, type: "snapshot", run: "r1", at: "2026-01-01T00:00:00Z", data: { state: {} } }, { seq: "x" }] }); }, ...timers }));
  const events = []; const states = [];
  const off = source.subscribe((e) => events.push(e.seq), (s) => states.push(s));
  await timers.run();
  assert.deepEqual(events, [9]);
  assert.deepEqual(states, ["connected"]);
  off();
  await timers.run();
  assert.equal(polls, 1);
});

test("report URLs follow the active mode", () => {
  setActiveMode("live");
  assert.equal(filePreviewUrl("r-abc"), "/api/live/files/r-abc");
  assert.equal(fileDownloadUrl("r-abc"), "/api/live/files/r-abc/download");
  setActiveMode("demo");
  assert.equal(filePreviewUrl("o01"), "/api/demo/files/o01");
  assert.equal(filePreviewUrl("../x"), null);
});

test("partial is a distinct, non-success status in stage and run contracts", () => {
  const snap = liveSnapshot();
  snap.meta.generated = "2026-01-01T10:00:00Z";
  snap.stages[0].status = "partial";
  snap.run.status = "partial";
  assert.deepEqual(validateRunSnapshot(snap), []);
  const model = buildModel(snap);
  assert.equal(model.stages[0].status, "partial");
  assert.equal(model.summary.counts.partial, 1);
  assert.notEqual(model.summary.counts.complete, model.stages.length);
  snap.stages[1].status = "unknown";
  assert.deepEqual(validateRunSnapshot(snap), []);
});
