import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));
const { normalizeState } = await js("model.js");
const { withComponentDetails, componentView, resolveRef, itemTone, normalizeComponentDetail, COMPONENT_NOTICES } = await js("component-model.js");
const { COMPONENT_ROUTE_IDS, resolveRoute, routePath, ROUTES } = await js("routes.js");
const { queryRows } = await js("tablelogic.js");

const IDS = ["security-analyzer", "riftavyr-evolution", "qito", "ai-agent", "browser"];
const raw = () => JSON.parse(readFileSync(path.join(root, "fixtures", "demo_state.json"), "utf8"));
const build = (r = raw()) => withComponentDetails(normalizeState(r), r);
const mutate = (id, patch) => { const r = raw(); Object.assign(r.components.find((c) => c.id === id), patch); return r; };

test("every component has a route, a notice and a detail record in the demo data", () => {
  assert.deepEqual([...COMPONENT_ROUTE_IDS], IDS);
  const model = build();
  for (const id of IDS) {
    assert.equal(resolveRoute(routePath(id)).id, id);
    assert.ok(COMPONENT_NOTICES[id].length > 20, id);
    const view = componentView(model, id);
    assert.ok(view.found && view.detail.present, id);
    assert.ok(view.detail.sections.length > 0 && view.events.length > 0 && view.detail.reports.length > 0, id);
  }
  assert.equal(ROUTES.filter((r) => r.group === "Components").length, 5);
});

test("demo states cover healthy, degraded, idle and unavailable honestly", () => {
  const model = build();
  const attention = Object.fromEntries(IDS.map((id) => [id, componentView(model, id).attention]));
  assert.equal(attention["security-analyzer"], "errors"); // healthy status, but its failed stage recorded an error
  assert.equal(attention["riftavyr-evolution"], "ok");
  assert.equal(attention.qito, "degraded");
  assert.equal(attention["ai-agent"], "ok");
  assert.equal(attention.browser, "unavailable");
});

test("state matrix: each component renders a coherent view in healthy, degraded, unavailable and error states", () => {
  for (const id of IDS) {
    const variants = {
      healthy: { status: "healthy", availability: "available", errors: [] },
      degraded: { status: "degraded", availability: "available" },
      unavailable: { status: "unavailable" },
      availabilityOnly: { status: "healthy", availability: "unavailable" },
      error: { status: "healthy", availability: "available", errors: [{ level: "error", message: "Synthetic failure." }] },
      unknown: { status: "something-new", availability: "available" },
    };
    for (const [name, patch] of Object.entries(variants)) {
      const view = componentView(build(mutate(id, patch)), id);
      assert.ok(view.found, `${id}/${name}`);
      const own = view.stages.flatMap((s) => s.issues).filter((i) => i.level === "error").length;
      const expected = { healthy: own ? "errors" : "ok", degraded: "degraded", unavailable: "unavailable", availabilityOnly: "unavailable", error: "errors", unknown: "unknown" }[name];
      assert.equal(view.attention, expected, `${id}/${name}`);
      assert.equal(view.unavailable, name === "unavailable" || name === "availabilityOnly", `${id}/${name}`);
      const recorded = view.detail.errors.filter((e) => e.level === "error").length;
      assert.equal(view.errorCount, own + recorded, `${id}/${name} error count`);
    }
  }
});

test("unavailable metrics stay null and are never turned into zero", () => {
  const r = raw();
  const qe = r.components.find((c) => c.id === "riftavyr-evolution");
  const usage = qe.sections.find((s) => s.id === "usage");
  const model = build(r);
  const metrics = componentView(model, "riftavyr-evolution").detail.sections.find((s) => s.id === "usage").metrics;
  assert.equal(metrics.find((m) => m.label === "Compute time").value, null);
  assert.equal(metrics.find((m) => m.label === "Evaluations").value, 48);
  usage.metrics.push({ label: "Zero", value: 0 }, { label: "Blank", value: "" }, { label: "NaN", value: Number.NaN });
  const again = componentView(build(r), "riftavyr-evolution").detail.sections.find((s) => s.id === "usage").metrics;
  assert.equal(again.find((m) => m.label === "Zero").value, 0);
  assert.equal(again.find((m) => m.label === "Blank").value, null);
  assert.equal(again.find((m) => m.label === "NaN").value, null);
});

test("legacy metrics with an empty value are unavailable, not blank", () => {
  const r = mutate("qito", { metrics: [{ label: "Budget used", value: "" }, { label: "Zero", value: "0" }] });
  const view = componentView(build(r), "qito");
  assert.equal(view.legacyMetrics[0].value, null);
  assert.equal(view.legacyMetrics[1].value, "0");
});

test("staleness uses the snapshot time and the component's own freshness window", () => {
  const model = build();
  assert.equal(componentView(model, "browser").stale, true); // 18 min old, window 10 min
  assert.equal(componentView(model, "qito").stale, false);
  const r = mutate("qito", { updated: "2026-01-01T08:00:00Z" });
  assert.equal(componentView(build(r), "qito").stale, true);
  const missing = componentView(build(mutate("qito", { updated: "garbage" })), "qito");
  assert.equal(missing.stale, false);
  assert.equal(missing.ageSeconds, null);
});

test("missing component and missing detail are handled without throwing", () => {
  const r = raw();
  r.components = r.components.filter((c) => c.id !== "qito");
  assert.equal(componentView(build(r), "qito").found, false);
  const bare = raw();
  for (const c of bare.components) for (const k of ["availability", "facts", "sections", "events", "errors", "reports"]) delete c[k];
  const view = componentView(build(bare), "ai-agent");
  assert.equal(view.found, true);
  assert.equal(view.detail.present, false);
  assert.deepEqual(view.events, []);
});

test("malformed detail is dropped and bounded, never rendered", () => {
  const detail = normalizeComponentDetail({
    availability: "sideways", stale_after_s: -5,
    sections: [null, { title: "" }, { title: "Ok", kind: "metrics", metrics: [{ label: "A", value: 1 }, { value: 2 }, "x"] }],
    events: [{ id: "e", ts: "nope", level: "info", message: "m" }, { id: "e2", ts: "2026-01-01T00:00:00Z", level: "shout", message: "m" }, { id: "e3", ts: "2026-01-01T00:00:00Z", level: "info", message: "fine" }],
    errors: [{ level: "fatal", message: "x" }, { level: "warning", message: "ok" }],
    reports: [{ label: "R", status: "maybe" }, { label: "R2", status: "pending" }],
  });
  assert.equal(detail.availability, null);
  assert.equal(detail.staleAfterS, 900);
  assert.equal(detail.sections.length, 1);
  assert.equal(detail.sections[0].metrics.length, 1);
  assert.equal(detail.events.length, 1);
  assert.equal(detail.errors.length, 1);
  assert.equal(detail.reports.length, 1);
  assert.ok(detail.dataIssues.length >= 2);
  const many = normalizeComponentDetail({ events: Array.from({ length: 500 }, (_, i) => ({ id: `e${i}`, ts: "2026-01-01T00:00:00Z", level: "info", message: "m" })) });
  assert.equal(many.events.length, 50);
});

test("references resolve only to records that exist, so no dead links are drawn", () => {
  const model = build();
  const view = componentView(model, "ai-agent");
  const refs = view.detail.sections.flatMap((s) => s.items).map((i) => i.ref).filter(Boolean);
  assert.ok(refs.length >= 2);
  for (const ref of refs) assert.ok(resolveRef(model, ref), JSON.stringify(ref));
  assert.equal(resolveRef(model, { type: "stage", id: "nope" }), null);
  assert.equal(resolveRef(model, { type: "file", id: "nope" }), null);
  assert.equal(resolveRef(model, null), null);
  const bad = normalizeComponentDetail({ sections: [{ title: "T", kind: "items", items: [{ label: "x", ref: { type: "url", id: "http://x" } }, { label: "y", ref: { type: "stage", id: "../etc" } }] }] });
  assert.deepEqual(bad.sections[0].items.map((i) => i.ref), [null, null]);
});

test("recorded references in the demo data all point at existing stages and files", () => {
  const model = build();
  for (const id of IDS) {
    const { detail } = componentView(model, id);
    const refs = [...detail.sections.flatMap((s) => s.items.map((i) => i.ref)), ...detail.reports.map((r) => r.ref)].filter(Boolean);
    for (const ref of refs) assert.ok(resolveRef(model, ref), `${id}: ${JSON.stringify(ref)}`);
  }
});

test("event filtering by level and search is a view change only", () => {
  const view = componentView(build(), "qito");
  const all = view.events;
  assert.equal(all.length, 4);
  assert.deepEqual(all.map((e) => e.ts), [...all.map((e) => e.ts)].sort().reverse());
  assert.equal(queryRows(all, { filters: { level: "error" } }).length, 1);
  assert.equal(queryRows(all, { query: "receipt", searchKeys: ["message"] }).length, 1);
  assert.equal(queryRows(all, { filters: { level: "fatal" } }).length, 0);
  assert.equal(view.detail.events.length, 4);
});

test("component findings, files and stages are scoped to the component", () => {
  const model = build();
  const sec = componentView(model, "security-analyzer");
  assert.equal(sec.stages.length, 4);
  assert.equal(sec.findings.length, 3);
  assert.equal(sec.bySeverity.critical + sec.bySeverity.high + sec.bySeverity.medium + sec.bySeverity.low + sec.bySeverity.info, 3);
  assert.ok(sec.files.every((f) => f.component === "security-analyzer"));
  const total = IDS.reduce((n, id) => n + componentView(model, id).findings.length, 0);
  assert.equal(total, model.findings.length);
});

test("item tones are consistent and unknown statuses are neutral", () => {
  assert.equal(itemTone("available"), "success");
  assert.equal(itemTone("not_ready"), "danger");
  assert.equal(itemTone("partial"), "warning");
  assert.equal(itemTone("brand-new"), "neutral");
});
