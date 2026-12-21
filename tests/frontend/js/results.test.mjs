import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend");
const js = (name) => import(path.join(root, "static", "js", name));

const base = () => ({
  meta: { mode: "live", label: "Live", schema: 2, generated: "2026-01-01T00:00:00.000Z" },
  run: { id: "run-1", status: "running", started: "2026-01-01T00:00:00Z", scope: "x" },
  stages: [], components: [], findings: [], files: [], logs: [], history: [],
});

test("report state distinguishes not published, zero and invalid", async () => {
  const { normalizeState } = await js("model.js");
  const { findingsEmptyState, findingsTotalLabel } = await js("findings-logic.js");
  const np = normalizeState({ ...base(), report_state: { status: "not_published", findings: null, invalid: 0 } });
  assert.equal(findingsEmptyState(np).title, "No report published");
  assert.equal(findingsTotalLabel(np), "Unavailable");
  const zero = normalizeState({ ...base(), report_state: { status: "published", findings: 0, invalid: 0 } });
  assert.equal(findingsEmptyState(zero).title, "Report contains zero findings");
  assert.equal(findingsTotalLabel(zero), "0");
  const bad = normalizeState({ ...base(), report_state: { status: "published", findings: 0, invalid: 2 } });
  assert.equal(findingsEmptyState(bad).title, "No valid findings");
  const junk = normalizeState({ ...base(), report_state: { status: "weird", findings: -1, invalid: "x" } });
  assert.equal(findingsEmptyState(junk).title, "Findings unavailable");
});

test("demo snapshots without report_state keep the original message", async () => {
  const { normalizeState } = await js("model.js");
  const { findingsEmptyState } = await js("findings-logic.js");
  const m = normalizeState(base());
  assert.equal(m.reportState, null);
  assert.equal(findingsEmptyState(m).title, "No findings reported");
});

test("log source is normalized and never marked complete by default", async () => {
  const { normalizeState } = await js("model.js");
  const m = normalizeState({ ...base(), log_source: { kind: "stage-derived", label: "Stage notices only" } });
  assert.equal(m.logSource.complete, false);
  assert.equal(normalizeState(base()).logSource, null);
});
