import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));
const { normalizeState, summarizeStages, filesForStage, scopeForStage } = await js("model.js");
const { queryRows, paginate, stateToQuery, queryToState } = await js("tablelogic.js");
const { resolveRoute, stagePath, ROUTES } = await js("routes.js");
const { formatDuration, formatAgo } = await js("format.js");

const demo = () => JSON.parse(readFileSync(path.join(root, "fixtures", "demo_state.json"), "utf8"));
const stage = (id, status, extra = {}) => ({ id, name: `Stage ${id}`, component: "qito", status, ...extra });
const withStages = (stages, run = {}) => ({ meta: { mode: "demo", schema: 2, generated: "2026-01-01T10:00:00Z" }, run: { id: "r", status: "running", started: "2026-01-01T09:00:00Z", scope: "x", ...run }, stages, components: [], findings: [], files: [], logs: [], history: [] });

test("demo totals are derived and consistent", () => {
  const m = normalizeState(demo());
  const c = m.summary.counts;
  assert.equal(m.summary.total, 11);
  assert.deepEqual([c.complete, c.running, c.warning, c.failed, c.pending, c.skipped, c.unknown], [4, 2, 1, 1, 2, 1, 0]);
  assert.equal(Object.values(c).reduce((a, b) => a + b, 0), m.summary.total);
  assert.equal(m.summary.countable, 10);
  assert.equal(m.dataIssues.length, 0);
});

test("headline progress uses stages when some stages lack counts", () => {
  const m = normalizeState(demo());
  assert.equal(m.summary.progress.basis, "stages");
  assert.equal(m.summary.progress.value, 40);
  assert.equal(m.summary.stagesWithoutCounts, 2);
  assert.ok(m.summary.itemPct > 0 && m.summary.itemPct < 100);
});

test("headline uses work items only when every counted stage reports counts", () => {
  const m = normalizeState(withStages([stage("a", "complete", { progress: { done: 4, total: 4 } }), stage("b", "running", { progress: { done: 1, total: 4 } }), stage("c", "skipped")]));
  assert.equal(m.summary.progress.basis, "items");
  assert.equal(m.summary.progress.value, 62.5);
});

test("zero stages gives unknown progress and zero counts", () => {
  const m = normalizeState(withStages([]));
  assert.equal(m.summary.total, 0);
  assert.equal(m.summary.progress.value, null);
  assert.equal(m.summary.progress.basis, "unknown");
  assert.equal(m.summary.stagePct, null);
  assert.equal(m.summary.itemPct, null);
});

test("all skipped stages have no denominator", () => {
  const m = normalizeState(withStages([stage("a", "skipped"), stage("b", "skipped")]));
  assert.equal(m.summary.progress.value, null);
});

test("opening a page never changes progress: normalising twice is identical", () => {
  const a = normalizeState(demo()).summary.progress;
  const b = normalizeState(demo()).summary.progress;
  assert.deepEqual(a, b);
});

test("complete without counts is not 100 percent work progress", () => {
  const m = normalizeState(withStages([stage("a", "complete"), stage("b", "pending", { progress: { done: 0, total: 3 } })]));
  const a = m.stageById.get("a");
  assert.equal(a.progress, null);
  assert.equal(a.pct, null);
  assert.equal(m.stageById.get("b").pct, 0);
});

test("duplicates, invalid ids and bad records are reported and excluded", () => {
  const m = normalizeState(withStages([stage("a", "complete"), stage("a", "failed"), stage("../x", "complete"), "oops", null, stage("b", "exploded"), stage("c", "running", { progress: { done: 9, total: 2 } })]));
  assert.equal(m.stages.length, 3);
  assert.equal(m.stageById.get("a").status, "complete");
  assert.equal(m.stageById.get("b").status, "unknown");
  assert.equal(m.stageById.get("c").progress, null);
  assert.equal(m.summary.counts.unknown, 1);
  assert.ok(m.dataIssues.length >= 5);
});

test("non-object input never throws", () => {
  for (const bad of [null, undefined, 5, "x", [], {}]) {
    const m = normalizeState(bad);
    assert.equal(m.stages.length, 0);
    assert.equal(m.summary.progress.value, null);
  }
});

test("durations: recorded, derived from timestamps, live, and unknown", () => {
  const m = normalizeState(withStages([
    stage("a", "complete", { duration_s: 42 }),
    stage("b", "complete", { started: "2026-01-01T09:00:00Z", finished: "2026-01-01T09:05:00Z" }),
    stage("c", "running", { started: "2026-01-01T09:50:00Z" }),
    stage("d", "pending", { duration_s: 0 }),
    stage("e", "failed"),
  ]));
  const get = (id) => m.stageById.get(id);
  assert.equal(get("a").durationSeconds, 42);
  assert.equal(get("b").durationSeconds, 300);
  assert.equal(get("c").durationSeconds, 600);
  assert.equal(get("c").durationLive, true);
  assert.equal(get("d").durationSeconds, null);
  assert.equal(get("e").durationSeconds, null);
  assert.equal(formatDuration(null), "\u2014");
  assert.equal(formatDuration(75), "1m 15s");
});

test("run elapsed uses snapshot time or finish time", () => {
  assert.deepEqual(normalizeState(withStages([])).elapsed, { seconds: 3600, live: true });
  assert.deepEqual(normalizeState(withStages([], { finished: "2026-01-01T09:30:00Z" })).elapsed, { seconds: 1800, live: false });
  assert.equal(normalizeState(withStages([], { started: "nope" })).elapsed.seconds, null);
});

test("resources are unavailable unless supplied and valid", () => {
  assert.equal(normalizeState(demo()).run.resources.available, false);
  const ok = normalizeState(withStages([], { resources: { cpu_pct: 0, memory_mb: 512 } })).run.resources;
  assert.deepEqual([ok.cpuPct, ok.memoryMb, ok.available], [0, 512, true]);
  const bad = normalizeState(withStages([], { resources: { cpu_pct: 400, memory_mb: -1 } })).run.resources;
  assert.equal(bad.available, false);
});

test("dependencies, dependents and missing references", () => {
  const m = normalizeState(demo());
  assert.deepEqual(m.stageById.get("s09").dependsOn, ["s06", "s07", "s08", "s99"]);
  assert.equal(m.stageById.has("s99"), false);
  assert.deepEqual(m.dependents.get("s07"), ["s08", "s09"]);
});

test("tasks drive stage progress and ignore skipped or unknown tasks", () => {
  const m = normalizeState(withStages([stage("a", "running", { tasks: [{ id: "1", name: "x", status: "complete" }, { id: "2", name: "y", status: "pending" }, { id: "3", name: "z", status: "skipped" }, { id: "4", name: "w", status: "weird" }] })]));
  const s = m.stageById.get("a");
  assert.deepEqual([s.progress.done, s.progress.total], [1, 2]);
  assert.equal(s.taskCounts.unknown, 1);
});

test("run reported complete with unfinished stages is flagged", () => {
  const m = normalizeState(withStages([stage("a", "running")], { status: "complete" }));
  assert.ok(m.dataIssues.some((i) => i.message.includes("recorded as complete")));
});

test("scope counts, per-stage lookup and unavailable scope", () => {
  const m = normalizeState(demo());
  assert.equal(m.scope.total, 7);
  assert.deepEqual(Object.values(m.scope.counts), [3, 1, 1, 1, 1]);
  assert.equal(scopeForStage(m, "s02").length, 3);
  assert.equal(normalizeState(withStages([])).scope.available, false);
});

test("artifacts link to stages by id only", () => {
  const m = normalizeState(demo());
  assert.deepEqual(filesForStage(m, "s05").map((f) => f.id), ["o06", "o08", "o11"]);
  assert.equal(m.summary.artifacts, 13);
  assert.equal(filesForStage(m, "../etc").length, 0);
});

test("findings summary counts", () => {
  const f = normalizeState(demo()).summary.findings;
  assert.equal(f.total, 6);
  assert.equal(f.open, 3);
  assert.equal(f.bySeverity.critical + f.bySeverity.high + f.bySeverity.medium + f.bySeverity.low + f.bySeverity.info, 6);
});

test("issues summary orders errors first", () => {
  const i = normalizeState(demo()).summary.issues;
  assert.equal(i.errors, 1);
  assert.equal(i.warnings, 3);
  assert.equal(i.rows[0].level, "error");
});

test("script-like strings stay inert text in the model", () => {
  const m = normalizeState(withStages([stage("a", "complete", { name: "<img src=x onerror=alert(1)>", issues: [{ level: "error", message: "<script>1</script>" }] })]));
  assert.equal(m.stages[0].name, "<img src=x onerror=alert(1)>");
});

test("large datasets stay bounded and fast to summarise", () => {
  const many = Array.from({ length: 8000 }, (_, i) => stage(`s${i}`, ["complete", "running", "pending", "failed"][i % 4], { progress: { done: i % 5, total: 4 } }));
  const m = normalizeState(withStages(many));
  assert.equal(m.stages.length, 5000);
  assert.equal(summarizeStages(m.stages).total, 5000);
});

test("filter links agree with dashboard counts", () => {
  const m = normalizeState(demo());
  for (const key of ["complete", "running", "warning", "failed", "pending", "skipped"]) {
    assert.equal(queryRows(m.stages, { filters: { status: key } }).length, m.summary.counts[key], key);
  }
});

test("search, filters and stable sorting do not mutate rows", () => {
  const rows = normalizeState(demo()).stages;
  const copy = JSON.stringify(rows);
  assert.deepEqual(queryRows(rows, { query: "PAGE", searchKeys: ["name"] }).map((r) => r.id), ["s05"]);
  assert.equal(queryRows(rows, { query: "zzz", searchKeys: ["name"] }).length, 0);
  const asc = queryRows(rows, { sortKey: "pct", sortDir: "asc" }).map((r) => r.id);
  const desc = queryRows(rows, { sortKey: "pct", sortDir: "desc" }).map((r) => r.id);
  assert.deepEqual(asc.slice(-3).sort(), desc.slice(-3).sort(), "null progress rows are last in both directions");
  const dupes = [{ id: 1, k: 1 }, { id: 2, k: 1 }, { id: 3, k: 1 }];
  assert.deepEqual(queryRows(dupes, { sortKey: "k", sortDir: "desc" }).map((r) => r.id), [1, 2, 3]);
  assert.equal(JSON.stringify(rows), copy);
});

test("pagination clamps and URL state round-trips safely", () => {
  const list = Array.from({ length: 21 }, (_, i) => i);
  assert.deepEqual([paginate(list, 99, 8).page, paginate(list, 99, 8).items.length, paginate([], 3, 8).pages], [3, 5, 1]);
  const opts = { filterOptions: { status: ["failed", "running"] }, sortKeys: ["name"] };
  const state = queryToState({ q: "x", status: "failed", sort: "name", dir: "desc", page: "3" }, opts);
  assert.deepEqual(state, { query: "x", filters: { status: "failed" }, sortKey: "name", sortDir: "desc", page: 3 });
  assert.equal(stateToQuery(state, ["status"]).toString(), "q=x&status=failed&sort=name&dir=desc&page=3");
  const hostile = queryToState({ status: "<script>", sort: "__proto__", page: "-4", q: 7 }, opts);
  assert.deepEqual(hostile, { query: "", filters: {}, sortKey: null, sortDir: "asc", page: 1 });
});

test("routes resolve, including stage detail, and reject bad ids", () => {
  assert.equal(ROUTES.length, 12);
  assert.equal(resolveRoute("/stages/s01").params.id, "s01");
  assert.equal(resolveRoute("/stages/s01/").parent, "stages");
  assert.equal(resolveRoute("/stages").id, "stages");
  for (const bad of ["/stages/a/b", "/stages/-x", "/stages/%2e%2e", "/nope", "/stages/" + "a".repeat(65)]) assert.equal(resolveRoute(bad), null, bad);
  assert.equal(stagePath("s01"), "/stages/s01");
});

test("every stage link target resolves to a route and a stage", () => {
  const m = normalizeState(demo());
  for (const s of m.stages) assert.equal(m.stageById.get(resolveRoute(stagePath(s.id)).params.id), s);
});

test("relative time is measured from the snapshot", () => {
  const snap = Date.parse("2026-01-01T09:30:00Z");
  assert.equal(formatAgo("2026-01-01T09:29:00Z", snap), "1 min ago");
  assert.equal(formatAgo("2026-01-01T09:29:50Z", snap), "10s ago");
  assert.equal(formatAgo(null, snap), "Unknown");
});
