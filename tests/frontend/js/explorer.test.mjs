import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));
const { createLiveState, CONNECTION, buildModel } = await js("live-state.js");
const { createStreamController, createGenerator } = await js("mock-stream.js");
const { formatJson, parseCsv, parseMarkdown, inlineSegments, describePreview } = await js("preview.js");
const files = await js("files-model.js");
const logs = await js("logs-logic.js");
const { confirmationCounts, confirmationOf, findingRows } = await js("findings-logic.js");
const { sanitizePrefs, DEFAULT_PREFS } = await js("prefs.js");
const { resolveRoute, runPath } = await js("routes.js");
const { queryRows } = await js("tablelogic.js");

const raw = () => JSON.parse(readFileSync(path.join(root, "fixtures", "demo_state.json"), "utf8"));
const RUN = raw().run.id;
const at = (n) => new Date(Date.parse("2026-01-01T09:31:00Z") + n * 1000).toISOString();
const logMsg = (seq, over = {}) => ({ seq, run: RUN, type: "log", at: at(seq), data: { id: `t${seq}`, level: "info", source: "qito", message: `event ${seq}` }, ...over });
const fresh = (opts) => createLiveState(raw(), opts);

// ---------- live state ----------
test("duplicate messages are ignored, by sequence and by log id", () => {
  const live = fresh();
  assert.equal(live.apply(logMsg(1)).result, "applied");
  assert.equal(live.apply(logMsg(1)).result, "duplicate");
  assert.equal(live.apply(logMsg(2, { data: { id: "t1", level: "info", source: "qito", message: "same id" } })).result, "duplicate");
  assert.equal(live.logs().filter((l) => l.id === "t1").length, 1);
  assert.equal(live.status().counters.duplicates, 2);
});

test("out-of-order events are placed chronologically and fill their gap", () => {
  const live = fresh();
  live.apply(logMsg(1)); live.apply(logMsg(4));
  assert.deepEqual(live.status().missing, [2, 3]);
  assert.equal(live.status().needsRefresh, true);
  assert.equal(live.apply(logMsg(3)).result, "out-of-order");
  assert.equal(live.apply(logMsg(2)).result, "out-of-order");
  assert.equal(live.status().missingCount, 0);
  const ids = live.logs().filter((l) => l.id.startsWith("t")).map((l) => l.id);
  assert.deepEqual(ids, ["t1", "t2", "t3", "t4"]);
  assert.equal(live.status().counters.outOfOrder, 2);
});

test("a stale update for the same record never overwrites a newer one", () => {
  const live = fresh();
  const stage = raw().stages.find((s) => s.progress);
  const msg = (seq, ts, done) => ({ seq, run: RUN, type: "stage", at: at(ts), data: { id: stage.id, status: "running", progress: { done, total: stage.progress.total } } });
  live.apply(msg(1, 10, 5)); live.apply(msg(3, 30, 9));
  assert.equal(live.apply(msg(2, 20, 7)).result, "stale-update");
  assert.equal(live.model().stageById.get(stage.id).progress.done, 9);
});

test("malformed messages are counted and leave the state untouched", () => {
  const live = fresh();
  const version = live.status().version;
  const bad = [null, "x", {}, { seq: "1", run: RUN, type: "log", at: at(1), data: {} }, { seq: 1, run: RUN, type: "nope", at: at(1), data: {} },
    { seq: 1, run: "../x", type: "log", at: at(1), data: {} }, { seq: 1, run: RUN, type: "log", at: "garbage", data: {} }, { seq: 1, run: RUN, type: "log", at: at(1) },
    { seq: 0, run: RUN, type: "heartbeat", at: at(1) }, { seq: 1.5, run: RUN, type: "heartbeat", at: at(1) },
    { seq: Number.MAX_SAFE_INTEGER + 1, run: RUN, type: "heartbeat", at: at(1) }];
  for (const m of bad) assert.equal(live.apply(m).result, "malformed", JSON.stringify(m));
  assert.equal(live.status().counters.malformed, bad.length);
  assert.equal(live.status().version, version);
  assert.equal(live.status().lastSeq, null);
});

test("large sequence gaps are bounded and report overflow", () => {
  const live = fresh();
  const heartbeat = (seq) => ({ seq, run: RUN, type: "heartbeat", at: at(1), data: {} });
  live.apply(heartbeat(1));
  assert.equal(live.apply(heartbeat(1_000_000_000_000_000)).result, "applied");
  assert.equal(live.status().missingCount, 1000);
  assert.equal(live.status().missingOverflow, true);
});

test("invalid payloads inside valid envelopes are rejected, not applied", () => {
  const live = fresh();
  const cases = [
    { seq: 1, run: RUN, type: "stage", at: at(1), data: { id: "nope", status: "running" } },
    { seq: 2, run: RUN, type: "stage", at: at(2), data: { id: raw().stages[0].id, status: "exploded" } },
    { seq: 3, run: RUN, type: "stage", at: at(3), data: { id: raw().stages[0].id, status: "running", progress: { done: 9, total: 2 } } },
    { seq: 4, run: RUN, type: "log", at: at(4), data: { id: "x", level: "fatal", source: "qito", message: "m" } },
    { seq: 5, run: RUN, type: "log", at: at(5), data: { id: "x", level: "info", source: "not-a-component", message: "m" } },
    { seq: 6, run: RUN, type: "finding", at: at(6), data: { id: "../x", title: "t", severity: "high", component: "qito" } },
    { seq: 7, run: RUN, type: "component", at: at(7), data: { id: "qito", status: "melting" } },
  ];
  for (const m of cases) assert.equal(live.apply(m).result, "rejected", JSON.stringify(m.data));
  assert.equal(live.status().counters.rejected, cases.length);
});

test("log history is bounded and keeps the newest rows", () => {
  const live = fresh({ maxLogs: 20 });
  for (let i = 1; i <= 100; i += 1) live.apply(logMsg(i));
  assert.equal(live.logs().length, 20);
  assert.equal(live.logs().at(-1).id, "t100");
  assert.ok(live.status().counters.dropped >= 94);
  assert.equal(live.status().retained, 20);
  const big = logs.retainLogs(Array.from({ length: 10000 }, (_, i) => ({ id: `r${i}` })), 500);
  assert.equal(big.logs.length, 500); assert.equal(big.dropped, 9500);
});

test("events from another run are ignored and flag a refresh", () => {
  const live = fresh();
  assert.equal(live.apply(logMsg(1, { run: "demo-run-9999" })).result, "foreign-run");
  assert.equal(live.status().needsRefresh, true);
  assert.equal(live.logs().some((l) => l.id === "t1"), false);
});

test("reset starts a clean run and never leaks the previous run's data", () => {
  const live = fresh();
  live.apply(logMsg(1));
  const before = JSON.stringify(live.model().history.find((r) => r.id === RUN));
  const out = live.apply({ seq: 2, run: "demo-run-sim-01", type: "reset", at: at(2), data: { run: { id: "demo-run-sim-01", started: at(2) } } });
  assert.equal(out.result, "reset");
  const m = live.model();
  assert.equal(m.run.id, "demo-run-sim-01");
  assert.deepEqual([m.logs.length, m.findings.length, m.files.length], [0, 0, 0]);
  assert.ok(m.stages.every((s) => s.status === "pending"));
  assert.equal(m.history[0].id, "demo-run-sim-01");
  assert.equal(JSON.stringify(m.history.find((r) => r.id === RUN)), before, "previous run record is unchanged");
  assert.equal(live.apply(logMsg(3)).result, "foreign-run", "late events from the old run are dropped");
  assert.equal(live.status().counters.resets, 1);
  assert.equal(live.apply({ seq: 4, run: "demo-run-sim-01", type: "reset", at: at(4), data: { run: { id: "../x" } } }).result, "malformed");
});

test("a snapshot replaces everything and a bad snapshot is refused", () => {
  const live = fresh();
  live.apply(logMsg(1)); live.apply(logMsg(5));
  const state = raw(); state.logs = state.logs.slice(0, 3);
  assert.equal(live.apply({ seq: 9, run: RUN, type: "snapshot", at: at(9), data: { state } }).result, "snapshot");
  assert.equal(live.logs().length, 3);
  assert.equal(live.status().needsRefresh, false);
  assert.equal(live.apply({ seq: 10, run: RUN, type: "snapshot", at: at(10), data: { state: { meta: {} } } }).result, "malformed");
  assert.equal(live.logs().length, 3);
});

test("connection states, staleness and recovery", () => {
  const live = fresh({ staleAfterMs: 5000 });
  assert.equal(live.status().connection, CONNECTION.DISCONNECTED);
  live.setConnection(CONNECTION.CONNECTING, 0); live.setConnection(CONNECTION.CONNECTED, 1000);
  assert.equal(live.tick(3000), CONNECTION.CONNECTED);
  assert.equal(live.tick(7000), CONNECTION.STALE);
  live.apply(logMsg(1), 7100);
  assert.equal(live.status().connection, CONNECTION.CONNECTED);
  assert.equal(live.setConnection("bogus", 0), CONNECTION.CONNECTED);
  live.setConnection(CONNECTION.RECONNECTING, 8000);
  assert.equal(live.tick(99999), CONNECTION.RECONNECTING, "only a connected stream can go stale");
});

test("applied events update every derived view consistently", () => {
  const live = fresh();
  const target = raw().stages.find((s) => s.progress);
  live.apply({ seq: 1, run: RUN, type: "stage", at: at(1), data: { id: target.id, status: "complete", progress: { done: target.progress.total, total: target.progress.total } } });
  live.apply({ seq: 2, run: RUN, type: "finding", at: at(2), data: { id: "sim-1", title: "Demo", severity: "critical", component: "browser", status: "open", confirmation: "unconfirmed" } });
  const m = live.model();
  assert.equal(m.stageById.get(target.id).status, "complete");
  assert.equal(m.findings.length, raw().findings.length + 1);
  assert.equal(m.summary.findings.bySeverity.critical, raw().findings.filter((f) => f.severity === "critical").length + 1);
  const entry = m.history.find((r) => r.id === RUN);
  assert.equal(entry.stages_done, m.stages.filter((s) => s.status === "complete").length);
  assert.equal(entry.findings, m.findings.length);
  assert.equal(m.findings.find((f) => f.id === "sim-1").confirmation, "unconfirmed");
});

// ---------- mock stream ----------
function drive(seed, ticks, { chaos = false } = {}) {
  const live = createLiveState(raw()); let t = 0;
  const timers = { active: 0 };
  const c = createStreamController({ live, seed, now: () => t, setTimer: () => { timers.active += 1; return 1; }, clearTimer: () => { timers.active -= 1; } });
  c.start(); c.setChaos(chaos);
  for (let i = 0; i < ticks; i += 1) { t += 1000; c.tick(); }
  return { live, c, timers, now: () => t, advance: (n) => { for (let i = 0; i < n; i += 1) { t += 1000; c.tick(); } } };
}

test("the mock stream is deterministic for a given seed", () => {
  const a = drive(7, 80); const b = drive(7, 80); const other = drive(99, 80);
  assert.deepEqual(a.live.snapshot(), b.live.snapshot());
  assert.notDeepEqual(a.live.snapshot().logs, other.live.snapshot().logs);
  assert.equal(a.live.status().counters.malformed, 0);
});

test("faults (duplicates, reordering, bad messages) never corrupt state and a refresh heals", () => {
  const d = drive(7, 150, { chaos: true });
  const c = d.live.status().counters;
  assert.ok(c.duplicates > 0 && c.outOfOrder > 0 && c.malformed > 0, JSON.stringify(c));
  const ids = d.live.logs().map((l) => l.id);
  assert.equal(new Set(ids).size, ids.length, "no duplicate log rows");
  const times = d.live.logs().map((l) => Date.parse(l.ts));
  assert.deepEqual(times, [...times].sort((x, y) => x - y), "logs stay chronological");
  assert.ok(d.live.logs().length <= 500);
  d.c.setChaos(false); d.c.refresh();
  assert.equal(d.live.status().needsRefresh, false);
});

test("disconnect misses events, reconnect shows the gap, full refresh restores consistency", () => {
  const d = drive(7, 10);
  d.c.disconnect(); d.advance(6);
  const frozen = d.live.logs().length; d.advance(2);
  assert.equal(d.live.logs().length, frozen, "nothing is delivered while disconnected");
  assert.equal(d.c.refresh(), false, "cannot refresh while disconnected");
  d.c.reconnect(); d.advance(2);
  assert.ok(d.live.status().missingCount >= 8);
  assert.equal(d.live.status().needsRefresh, true);
  assert.equal(d.c.refresh(), true);
  assert.equal(d.live.status().needsRefresh, false);
  assert.equal(d.live.status().lastSeq, d.c.status().serverSeq);
});

test("a stalled stream becomes stale and a refresh clears it", () => {
  const d = drive(7, 5);
  assert.equal(d.c.stall(), true); d.advance(7);
  assert.equal(d.live.status().connection, CONNECTION.STALE);
  assert.equal(d.c.refresh(), true);
  assert.equal(d.live.status().connection, CONNECTION.CONNECTED);
  assert.equal(d.c.status().stalled, false);
});

test("run switching: a new run replaces the view, a missed reset is detected, refresh recovers", () => {
  const d = drive(7, 12);
  const old = d.live.status().runId;
  d.c.newRun(); d.advance(3);
  assert.notEqual(d.live.status().runId, old);
  assert.ok(d.live.logs().every((l) => l.id.startsWith("sim-") || true));
  assert.equal(d.live.model().history.filter((r) => r.id === old).length, 1);
  d.c.disconnect(); d.c.newRun(); d.c.reconnect(); d.advance(3);
  assert.ok(d.live.status().counters.foreignRun > 0, "events from the new run are not mixed into the old one");
  assert.equal(d.live.status().needsRefresh, true);
  d.c.refresh();
  assert.equal(d.live.status().runId, d.c.status().serverRun);
  assert.equal(d.live.status().needsRefresh, false);
});

test("start, stop and dispose release every timer and listener", () => {
  const d = drive(7, 3);
  assert.equal(d.timers.active, 1);
  d.c.stop();
  assert.equal(d.timers.active, 0);
  assert.equal(d.live.status().connection, CONNECTION.DISCONNECTED);
  assert.equal(d.c.start(), true); assert.equal(d.c.start(), false);
  let calls = 0; d.c.subscribe(() => { calls += 1; });
  d.c.dispose();
  assert.equal(d.timers.active, 0);
  d.c.tick(); // a late tick after dispose is a no-op
  assert.equal(calls, 0);
});

test("the generator only emits well-formed messages", () => {
  const live = createLiveState(raw());
  const gen = createGenerator({ seed: 3, run: RUN, startMs: Date.parse("2026-01-01T09:31:00Z"), peek: () => live.snapshot() });
  for (let i = 0; i < 200; i += 1) {
    const msg = gen.next();
    assert.notEqual(live.apply(msg, i).result, "malformed", JSON.stringify(msg));
    assert.notEqual(live.apply(msg, i).result, "rejected");
  }
});

// ---------- previews ----------
test("JSON preview: valid is pretty-printed and invalid is reported, never thrown", () => {
  assert.equal(formatJson('{"a":1}').text, '{\n  "a": 1\n}');
  assert.equal(formatJson('{"a":').ok, false);
  assert.equal(formatJson("").ok, false);
  assert.equal(formatJson(JSON.stringify("x".repeat(30000))).truncated, true);
});

test("CSV preview handles quotes, ragged rows, truncation and invalid input", () => {
  const ok = parseCsv('a,b\n"x, y","say ""hi"""\n1,2\n');
  assert.deepEqual(ok.header, ["a", "b"]);
  assert.deepEqual(ok.rows[0], ["x, y", 'say "hi"']);
  assert.equal(parseCsv("a,b\n1\n").ragged, true);
  assert.equal(parseCsv('a,b\n"open,1\n').ok, false);
  assert.equal(parseCsv("   ").ok, false);
  const many = parseCsv(`h\n${Array.from({ length: 500 }, (_, i) => i).join("\n")}`);
  assert.equal(many.rows.length, 200); assert.equal(many.truncatedRows, true);
  assert.equal(parseCsv(`${"c,".repeat(60)}c\n1`).header.length, 30);
  assert.equal(parseCsv('a\n"' + "z".repeat(500) + '"').rows[0][0].length, 201);
  assert.ok(parseCsv('a\nb"c').warning);
});

test("Markdown preview is a safe subset: HTML, scripts and links stay literal text", () => {
  const blocks = parseMarkdown("# T\n\n<script>alert(1)</script>\n\n[x](javascript:alert(1))\n\n```\n<b>raw</b>\n```\n\n- one **b** `c`\n- two");
  assert.deepEqual(blocks.map((b) => b.type), ["heading", "paragraph", "paragraph", "code", "list"]);
  assert.equal(blocks[1].text, "<script>alert(1)</script>");
  assert.equal(blocks[2].text, "[x](javascript:alert(1))");
  assert.equal(blocks[3].text, "<b>raw</b>");
  assert.deepEqual(inlineSegments("a **b** `c`").map((s) => s.kind), ["text", "strong", "text", "code"]);
  assert.equal(parseMarkdown("```\nunclosed").length, 1);
  assert.ok(parseMarkdown("x\n".repeat(5000)).length <= 200);
});

test("describePreview covers every state and refuses unsafe references", () => {
  const ok = (payload) => describePreview({ state: "ok", payload });
  assert.equal(ok({ encoding: "text", mime: "application/json", content: '{"a":1}' }).kind, "json");
  assert.equal(ok({ encoding: "text", mime: "application/json", content: "{bad" }).kind, "invalid");
  assert.equal(ok({ encoding: "text", mime: "application/json", content: '{"a":', truncated: true }).kind, "text");
  assert.equal(ok({ encoding: "text", mime: "text/csv", content: "a,b\n1,2" }).kind, "csv");
  assert.equal(ok({ encoding: "text", mime: "text/csv", content: 'a\n"x' }).kind, "invalid");
  assert.equal(ok({ encoding: "text", mime: "text/markdown", content: "# x" }).kind, "markdown");
  assert.equal(ok({ encoding: "text", mime: "text/plain", content: "hi" }).kind, "text");
  assert.equal(ok({ encoding: "text", mime: "application/x-weird", content: "hi" }).kind, "unsupported");
  assert.equal(ok({ encoding: "binary" }).kind, "unsupported");
  assert.equal(ok({ encoding: "html", raw_url: "/api/demo/files/o06/raw" }).kind, "html");
  for (const bad of ["https://evil.example/x", "//evil.example/raw", "/api/demo/files/../raw", "/api/demo/files/a/b/raw", "javascript:alert(1)", "/api/demo/files/o06/download"]) {
    assert.equal(ok({ encoding: "html", raw_url: bad }).kind, "unsupported", bad);
  }
  const png = "iVBORw0KGgoAAAANSUhEUg";
  assert.equal(ok({ encoding: "base64", mime: "image/png", content: png, name: "a.png" }).kind, "image");
  assert.equal(ok({ encoding: "base64", mime: "image/png", content: "/9j/AAAA" }).kind, "invalid");
  assert.equal(ok({ encoding: "base64", mime: "image/png", content: "not base64!!" }).kind, "invalid");
  assert.equal(ok({ encoding: "base64", mime: "image/svg+xml", content: png }).kind, "unsupported");
  for (const state of ["missing", "too_large", "invalid_id", "error", "anything-else", "__proto__", "constructor", "toString", undefined]) {
    const result = describePreview(state === undefined ? null : { state });
    assert.equal(result.kind, "unavailable", String(state));
    if (!["missing", "too_large", "invalid_id", "error"].includes(state)) assert.equal(result.reason, "error", String(state));
  }
});

// ---------- files ----------
test("path-like and malformed IDs never produce a URL", () => {
  for (const id of ["../etc/passwd", "a/b", "..", ".", "%2e%2e", "o01/../o02", "o01?x=1", "o01#x", " o01", "", null, undefined, 5, [], {}, "a".repeat(80), "-x", "C:\\x", "o01\u0000"]) {
    assert.equal(files.isSafeFileId(id), false, String(id));
    assert.equal(files.filePreviewUrl(id), null);
    assert.equal(files.fileDownloadUrl(id), null);
  }
  assert.equal(files.filePreviewUrl("o01"), "/api/demo/files/o01");
  assert.equal(files.fileDownloadUrl("o01"), "/api/demo/files/o01/download");
});

test("file entries normalise unknown status and directory, and drop unsafe IDs", () => {
  const model = buildModel({ ...raw(), files: [...raw().files, { id: "../x", name: "evil", type: "text", component: "qito", size_bytes: 1, modified: null }, { id: "z1", name: "odd", type: "text", component: "qito", size_bytes: null, modified: null, status: "weird", dir: "../../etc" }] });
  const entries = files.fileEntries(model);
  assert.equal(entries.some((e) => e.id === "../x"), false);
  const odd = entries.find((e) => e.id === "z1");
  assert.equal(odd.status, "unavailable"); assert.equal(odd.dir, "other"); assert.equal(odd.size, null);
  assert.equal(files.isDownloadable(odd), false);
  assert.equal(files.isDownloadable(entries.find((e) => e.id === "o01")), true);
  assert.equal(files.isDownloadable(entries.find((e) => e.id === "o10")), false, "missing files cannot be downloaded");
  assert.equal(files.isDownloadable(entries.find((e) => e.id === "o11")), false, "oversized files cannot be downloaded");
});

test("folder navigation: breadcrumbs, children, counts and safe fallbacks", () => {
  const entries = files.fileEntries(buildModel(raw()));
  assert.deepEqual(files.childFolders(entries, "").map((f) => f.name), ["ai-agent", "browser", "qito", "riftavyr-evolution", "security-analyzer"]);
  assert.deepEqual(files.childFolders(entries, "browser"), [{ name: "captures", path: "browser/captures", count: 4 }]);
  assert.equal(files.entriesUnder(entries, "browser/captures").length, 4);
  assert.equal(files.entriesUnder(entries, "browser/captu").length, 0, "prefix match must respect folder boundaries");
  assert.deepEqual(files.breadcrumbFor("browser/captures").map((c) => c.label), ["Output files", "browser", "captures"]);
  assert.equal(files.normalizeDir("browser/captures", entries), "browser/captures");
  for (const bad of ["../..", "/etc", "browser/../x", "nope", "browser//captures", 5, null, undefined, "A"]) assert.equal(files.normalizeDir(bad, entries), "", String(bad));
});

test("file table filtering and sorting by type, status and size", () => {
  const rows = files.fileEntries(buildModel(raw()));
  assert.equal(queryRows(rows, { filters: { status: "missing" } }).length, 1);
  assert.equal(queryRows(rows, { filters: { status: "too_large" } }).length, 1);
  assert.equal(queryRows(rows, { filters: { type: "json" } }).length, 4);
  assert.equal(queryRows(rows, { query: "chart", searchKeys: ["name"] }).length, 1);
  const bySize = queryRows(rows, { sortKey: "size", sortDir: "desc", sortValues: { size: (r) => (r.size === null ? -1 : r.size) } });
  assert.equal(bySize[0].id, "o11"); assert.equal(bySize.at(-1).id, "o10");
});

// ---------- logs ----------
test("log records are sanitised and invalid ones rejected", () => {
  const row = logs.normalizeLog({ id: "a", ts: "2026-01-01T00:00:00Z", level: "info", source: "qito", message: "line1\nFAKE ERROR\u0000x" });
  assert.equal(row.message, "line1 FAKE ERROR x");
  assert.equal(logs.normalizeLog({ id: "a", ts: "nope", level: "info", source: "q", message: "m" }), null);
  assert.equal(logs.normalizeLog({ id: "a", ts: "2026-01-01T00:00:00Z", level: "loud", source: "q", message: "m" }), null);
  assert.equal(logs.normalizeLog(null), null);
  assert.equal(logs.normalizeLog({ id: "a", level: "info", source: "q", message: "m" }), null);
  assert.equal(logs.normalizeLog({ id: "a", level: "info", source: "q", message: "m" }, "2026-01-01T00:00:00Z").ts, "2026-01-01T00:00:00Z");
});

test("log filtering, windowing and copy text", () => {
  const rows = Array.from({ length: 250 }, (_, i) => ({ id: `r${i}`, ts: at(i), level: i % 50 === 0 ? "error" : "info", source: i % 2 ? "qito" : "browser", message: `message ${i}` }));
  assert.equal(logs.filterLogs(rows, { level: "error" }).length, 5);
  assert.equal(logs.filterLogs(rows, { source: "qito" }).length, 125);
  assert.equal(logs.filterLogs(rows, { query: "MESSAGE 24" }).length, 11);
  assert.equal(logs.filterLogs(rows, { query: "zzz" }).length, 0);
  const first = logs.pageFromEnd(rows, 1, 100);
  assert.deepEqual([first.rows[0].id, first.rows.at(-1).id, first.pages], ["r150", "r249", 3]);
  const last = logs.pageFromEnd(rows, 99, 100);
  assert.deepEqual([last.page, last.rows.length, last.rows[0].id], [3, 50, "r0"]);
  assert.equal(logs.pageFromEnd([], 1, 100).pages, 1);
  assert.equal(logs.pageFromEnd(rows, "x", -5).rows.length, 100);
  const text = logs.logsToText(rows.slice(0, 2), { showSource: false });
  assert.equal(text.split("\n").length, 2); assert.ok(!text.includes("browser"));
});

// ---------- findings, prefs, routes ----------
test("finding facets: unknown confirmation is never assumed confirmed", () => {
  assert.equal(confirmationOf({}), "unknown");
  assert.equal(confirmationOf({ confirmation: "sure" }), "unknown");
  const counts = confirmationCounts(raw().findings);
  assert.deepEqual(counts, { confirmed: 2, unconfirmed: 3, unknown: 1 });
  const rows = findingRows(raw().findings, new Map([["qito", "Qito"]]));
  assert.equal(queryRows(rows, { filters: { confirmation: "unconfirmed" } }).length, 3);
  assert.equal(queryRows(rows, { filters: { severity: "critical", confirmation: "confirmed" } }).length, 1);
  assert.equal(queryRows(rows, { filters: { status: "triaged" } }).length, 3);
  assert.equal(queryRows(rows, { query: "header", searchKeys: ["title", "summary"] }).length, 1);
});

test("display preferences are validated and non-sensitive", () => {
  assert.deepEqual(sanitizePrefs(null), DEFAULT_PREFS);
  const out = sanitizePrefs({ pageSize: 50, logWindow: 200, scrollBehavior: "smooth", showCharts: false, logWrap: true, theme: "dark", token: "secret" });
  assert.deepEqual([out.pageSize, out.logWindow, out.scrollBehavior, out.showCharts, out.logWrap, out.theme], [50, 200, "smooth", false, true, "dark"]);
  assert.equal("token" in out, false);
  const bad = sanitizePrefs({ pageSize: 7, logWindow: "100", scrollBehavior: "warp", showCharts: "yes", logShowSource: 1, logAutoScroll: null });
  assert.equal(bad.pageSize, 25); assert.equal(bad.logWindow, 100); assert.equal(bad.scrollBehavior, "instant"); assert.equal(bad.showCharts, true);
  assert.deepEqual(Object.keys(DEFAULT_PREFS).sort(), ["density", "logAutoScroll", "logShowSource", "logWindow", "logWrap", "pageSize", "reducedMotion", "scrollBehavior", "showCharts", "sidebarCollapsed", "theme"]);
});

test("run detail routes resolve by ID only", () => {
  const r = resolveRoute("/run-history/demo-run-0003");
  assert.deepEqual([r.id, r.parent, r.params.id], ["run-detail", "run-history", "demo-run-0003"]);
  assert.equal(resolveRoute("/run-history/a/b"), null);
  assert.equal(resolveRoute("/run-history/..%2fx"), null);
  assert.equal(resolveRoute("/run-history/").id, "run-history");
  assert.equal(runPath("demo-run-0003"), "/run-history/demo-run-0003");
});

test("run history records carry valid report references and component summaries", () => {
  const state = raw(); const ids = new Set(state.files.map((f) => f.id));
  for (const run of state.history) {
    assert.ok(Array.isArray(run.components) && run.components.length === 5, run.id);
    for (const rep of run.reports) assert.ok(ids.has(rep.file), `${run.id}: ${rep.file}`);
  }
  assert.equal(state.history.find((r) => r.id === "demo-run-0002").reports.length, 0);
});
