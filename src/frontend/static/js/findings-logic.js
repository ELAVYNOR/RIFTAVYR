// Pure helpers for the Findings page.

export const CONFIRMATIONS = Object.freeze(["confirmed", "unconfirmed", "unknown"]);

// A finding with no recorded confirmation is "unknown", never assumed confirmed.
export const confirmationOf = (finding) => (CONFIRMATIONS.includes(finding.confirmation) ? finding.confirmation : "unknown");

export function confirmationCounts(findings) {
  const counts = { confirmed: 0, unconfirmed: 0, unknown: 0 };
  for (const f of findings) counts[confirmationOf(f)] += 1;
  return counts;
}

export function findingRows(findings, componentNames = new Map()) {
  return findings.map((f) => ({ ...f, confirmation: confirmationOf(f), componentName: componentNames.get(f.component) || f.component }));
}

export const facetOptions = (rows, key) => [...new Set(rows.map((r) => r[key]).filter(Boolean))].sort();

// Honest empty state: no published report, a report with zero findings, or only invalid entries.
export function findingsEmptyState(data) {
  const rs = data.reportState;
  if (!rs) return { title: "No findings reported", message: "Nothing has been recorded yet. This does not mean the run is clean." };
  if (rs.status === "not_published") return { title: "No report published", message: "No findings report has been recorded for this run yet. This is not a zero-findings result." };
  if (rs.status === "published" && rs.invalid > 0) return { title: "No valid findings", message: `The report contains ${rs.invalid} entr${rs.invalid === 1 ? "y" : "ies"} that could not be displayed.` };
  if (rs.status === "published") return { title: "Report contains zero findings", message: "A published report recorded no findings." };
  return { title: "Findings unavailable", message: "The report state is not recognised." };
}

export function findingsTotalLabel(data) {
  const rs = data.reportState;
  return rs && rs.status !== "published" ? "Unavailable" : String(data.summary.findings.total);
}
