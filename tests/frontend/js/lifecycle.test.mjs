import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));
const reply = (status, body) => async () => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });

test("waiting_for_run is marked as waiting, not as an invalid response", async () => {
  const { createHttpTransport, TransportError } = await js("live-transport.js");
  const t = createHttpTransport({ fetchFn: reply(503, { reason: "waiting_for_run" }) });
  await assert.rejects(() => t.snapshot(), (e) => e instanceof TransportError && e.waiting === true);
});

test("other failures are not waiting", async () => {
  const { createHttpTransport } = await js("live-transport.js");
  await assert.rejects(() => createHttpTransport({ fetchFn: reply(500, { reason: "boom" }) }).snapshot(), (e) => e.waiting === false);
  await assert.rejects(() => createHttpTransport({ fetchFn: async () => { throw new Error("down"); } }).snapshot(), (e) => e.waiting === false);
});

test("a later successful snapshot after waiting is accepted", async () => {
  const { createHttpTransport } = await js("live-transport.js");
  let calls = 0;
  const fetchFn = async () => (++calls === 1 ? reply(503, { reason: "waiting_for_run" })() : reply(200, { meta: { seq: 4 } })());
  const t = createHttpTransport({ fetchFn });
  await assert.rejects(() => t.snapshot());
  assert.equal((await t.snapshot()).meta.seq, 4);
});

test("recorded flag is normalized from the snapshot meta", async () => {
  const { normalizeState } = await js("model.js");
  const base = { meta: { mode: "live", label: "x", schema: 2, generated: "2026-01-01T00:00:00.000Z" }, run: { id: "r", status: "complete", started: "2026-01-01T00:00:00Z", scope: "s" }, stages: [], components: [], findings: [], files: [], logs: [], history: [] };
  assert.equal(normalizeState({ ...base, meta: { ...base.meta, recorded: true } }).meta.recorded, true);
  assert.equal(normalizeState(base).meta.recorded, false);
});
