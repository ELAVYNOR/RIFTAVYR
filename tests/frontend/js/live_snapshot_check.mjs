// Usage: node live_snapshot_check.mjs <snapshot.json>. Prints contract problems and model counts as JSON.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "src", "frontend", "static", "js");
const { validateRunSnapshot } = await import(path.join(root, "contracts.js"));
const { buildModel, createLiveState } = await import(path.join(root, "live-state.js"));
const snap = JSON.parse(readFileSync(process.argv[2], "utf8"));
const problems = validateRunSnapshot(snap);
let counts = null; let issues = null; let reducer = null;
if (problems.length === 0) {
  const model = buildModel(snap);
  counts = model.summary.counts; issues = model.dataIssues;
  const live = createLiveState(snap);
  const next = JSON.parse(JSON.stringify(snap));
  next.meta.generated = new Date(Date.parse(snap.meta.generated) + 1000).toISOString();
  reducer = live.apply({ seq: snap.meta.seq + 1, type: "snapshot", run: snap.run.id, at: next.meta.generated, data: { state: next } }, 0).result;
}
console.log(JSON.stringify({ problems, counts, issues, reducer }));
