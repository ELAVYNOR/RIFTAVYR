import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));
const pres = await js("presentation.js");
const adapter = await js("adapter.js");
const { createLiveSource, createDisconnectedLiveSource, createDemoSource, MODES } = await js("source.js");
const { MESSAGE_TYPES } = await js("contracts.js");

const raw = () => JSON.parse(readFileSync(path.join(root, "fixtures", "demo_state.json"), "utf8"));
const goodTransport = () => ({ snapshot: async () => ({ ...raw(), meta: { ...raw().meta, mode: "live" } }), subscribe: () => () => {} });
const STATES = ["disconnected", "connecting", "connected", "reconnecting", "stale"];

test("demo and live presentations differ and live never uses demo or mock wording", () => {
  const demo = pres.presentation("demo");
  const live = pres.presentation("live");
  assert.equal(demo.banner, "Demo");
  assert.equal(live.banner, null);
  assert.equal(demo.simulated, true);
  assert.equal(live.simulated, false);
  for (const value of Object.values(live)) if (typeof value === "string") assert.doesNotMatch(value, /demo|mock|synthetic|simulat/i, value);
});

test("an unknown or missing mode falls back to demo wording, never to live", () => {
  for (const mode of [undefined, null, "", "prod", "LIVE", 7]) assert.equal(pres.presentation(mode).mode, "demo");
  pres.setActiveMode("live");
  assert.equal(pres.activePresentation().mode, "live");
  pres.setActiveMode("bogus");
  assert.equal(pres.activePresentation().mode, "demo");
});

test("every connection state has text in both modes, and live text is not mock text", () => {
  for (const mode of ["demo", "live"]) {
    for (const state of STATES) {
      const [tone, text] = pres.connectionText(mode, state);
      assert.ok(tone && text, `${mode}/${state}`);
    }
  }
  for (const state of STATES) assert.doesNotMatch(pres.connectionText("live", state)[1], /mock|simulated/i, state);
  assert.match(pres.connectionText("demo", "connected")[1], /Mock stream/);
  assert.equal(pres.connectionText("live", "unheard-of")[0], "neutral");
});

test("the top-bar connection indicator covers loading, error, loaded, stale and disconnected", () => {
  assert.deepEqual(pres.shellConnection({ mode: "demo", dataStatus: "loading" }), { state: "connecting", label: "Loading demo data" });
  assert.deepEqual(pres.shellConnection({ mode: "live", dataStatus: "error" }), { state: "offline", label: "Data unavailable" });
  assert.deepEqual(pres.shellConnection({ mode: "live", dataStatus: "ready" }), { state: "connected", label: "Live data loaded" });
  assert.deepEqual(pres.shellConnection({ mode: "demo", dataStatus: "ready", streamActive: true, streamState: "stale" }), { state: "connecting", label: "Mock stream: stale" });
  assert.deepEqual(pres.shellConnection({ mode: "live", dataStatus: "ready", streamActive: true, streamState: "disconnected" }), { state: "offline", label: "Live stream: disconnected" });
  assert.equal(pres.shellConnection({ mode: "live", dataStatus: "ready", streamActive: true, streamState: "reconnecting" }).state, "connecting");
});

test("the adapter contract is versioned, frozen and tied to the shared contracts", () => {
  assert.match(adapter.ADAPTER_INTERFACE_VERSION, /^\d+\.\d+\.\d+$/);
  assert.equal(Object.isFrozen(adapter.ADAPTER_CONTRACT), true);
  assert.deepEqual([...adapter.ADAPTER_CONTRACT.eventTypes], [...MESSAGE_TYPES]);
  assert.deepEqual([...adapter.CONNECTION_STATES], STATES);
  assert.ok(adapter.ADAPTER_CONTRACT.snapshotCollections.includes("files"));
});

test("a transport is accepted only when it is read-only", () => {
  assert.deepEqual(adapter.validateTransport(goodTransport()), []);
  assert.deepEqual(adapter.validateTransport({ ...goodTransport(), version: "1", dispose() {}, describe() {} }), []);
  assert.ok(adapter.validateTransport(null).length);
  assert.ok(adapter.validateTransport({}).length >= 2);
  for (const action of ["start", "stop", "run", "execute", "approve", "retry", "cancel", "send"]) {
    const problems = adapter.validateTransport({ ...goodTransport(), [action]: () => {} });
    assert.ok(problems.some((p) => p.includes(action)), action);
  }
});

test("report metadata keeps only allowed display fields and requires a stable ID", () => {
  const out = adapter.sanitizeReportMeta({ id: "r1", name: "report.html", type: "html", status: "available", size_bytes: 5, path: "/etc/passwd", abs_path: "/x", content: "secret", token: "t" });
  assert.deepEqual(out, { id: "r1", name: "report.html", type: "html", status: "available", size_bytes: 5 });
  for (const bad of [null, undefined, "x", {}, { id: "../x" }, { id: "a/b" }, { id: "" }]) assert.equal(adapter.sanitizeReportMeta(bad), null);
});

test("a live source refuses a transport that can act, and stays disconnected without serving demo data", async () => {
  const acting = createLiveSource({ ...goodTransport(), approve: () => {} });
  assert.equal(acting.connected, false);
  await assert.rejects(acting.load(), /not connected \(transport\.approve/);
  const missing = createLiveSource(undefined);
  assert.equal(missing.connected, false);
  await assert.rejects(missing.load(), /not connected/);
  await assert.rejects(createDisconnectedLiveSource().load(), /not connected/);
});

test("every source reports its mode, connection and interface version", async () => {
  const demo = createDemoSource({ load: async () => raw() });
  assert.deepEqual(demo.describe(), { mode: "demo", connected: true, interfaceVersion: adapter.ADAPTER_INTERFACE_VERSION });
  const live = createLiveSource(goodTransport());
  assert.deepEqual(live.describe(), { mode: "live", connected: true, interfaceVersion: adapter.ADAPTER_INTERFACE_VERSION });
  assert.equal(live.mode, MODES.LIVE);
  assert.equal((await live.load()).meta.mode, "live");
  assert.equal(createDisconnectedLiveSource().describe().connected, false);
  live.dispose();
});
