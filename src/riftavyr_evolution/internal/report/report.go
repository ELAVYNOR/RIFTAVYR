// Package report renders evolution reports from measured values only.
package report

import (
	"fmt"
	"sort"
	"strings"
)

type Point struct {
	Cycle     int     `json:"cycle"`
	Recall    float64 `json:"recall"`
	Precision float64 `json:"precision"`
	FPR       float64 `json:"fpr"`
}

type Cycle struct {
	Number    int
	Mode      string
	Cases     int
	Ungraded  int
	Causes    map[string]int
	Decisions []string
	Notes     []string
	History   []Point
}

func Rate(num, den int) (float64, bool) {
	if den <= 0 {
		return 0, false
	}
	return float64(num) / float64(den), true
}

func Markdown(c Cycle) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Q-AEE cycle %d\n\nMode: %s\nGraded cases: %d\nUngraded scans: %d\n\n## Causes of misses and false positives\n", c.Number, c.Mode, c.Cases, c.Ungraded)
	keys := make([]string, 0, len(c.Causes))
	for k := range c.Causes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: %d\n", k, c.Causes[k])
	}
	section := func(title string, lines []string) {
		fmt.Fprintf(&b, "\n## %s\n", title)
		for _, l := range lines {
			fmt.Fprintf(&b, "- %s\n", l)
		}
	}
	section("Candidates", c.Decisions)
	section("Notes", c.Notes)
	b.WriteString("\n## Trend (holdout)\n| cycle | recall | precision | false-positive rate |\n|---|---|---|---|\n")
	for _, p := range c.History {
		fmt.Fprintf(&b, "| %d | %.3f | %.3f | %.3f |\n", p.Cycle, p.Recall, p.Precision, p.FPR)
	}
	b.WriteString("\n## Limits and unknowns\n- The benchmark is simulated template fixtures, not real recordings.\n" +
		"- Offline replay can only test confidence cut-offs; it cannot prove new probes or rules find more.\n" +
		"- Code patches are not generated or applied by this loop.\n- No scanner can promise zero errors.\n")
	return b.String()
}

// Scorecard marks the 11 roadmap lines. A line passes only with evidence.
func Scorecard(p Point, cases, knowledge int, isolation bool) string {
	mark := func(ok bool) string {
		if ok {
			return "pass"
		}
		return "fail"
	}
	rows := [][3]string{
		{"Benchmark 300+ cases", mark(cases >= 300), fmt.Sprintf("%d cases (simulated fixtures)", cases)},
		{"Recall +25% from baseline", "fail", fmt.Sprintf("holdout recall %.3f, baseline 0.300", p.Recall)},
		{"False-positive rate <= 5%", mark(p.FPR <= 0.05), fmt.Sprintf("%.3f", p.FPR)},
		{"Knowledge 150+", mark(knowledge >= 150), fmt.Sprint(knowledge)},
		{"Root cause for every miss", "inconclusive", "see cycle report"},
		{"What can evolve", "inconclusive", "only confidence cut-offs are testable offline"},
		{"Verified sandbox", mark(isolation), "bubblewrap availability on this host; run go test ./internal/sandbox"},
		{"Autonomy modes and kill switch", "inconclusive", "run go test ./..."},
		{"Safety invariants", "inconclusive", "run go test ./..."},
		{"100+ cycle soak", "inconclusive", "run go test ./tests/soak"},
		{"Honest limits stated", "pass", "in every report"},
	}
	var b strings.Builder
	b.WriteString("| # | requirement | result | evidence |\n|---|---|---|---|\n")
	for i, r := range rows {
		fmt.Fprintf(&b, "| %d | %s | %s | %s |\n", i+1, r[0], r[1], r[2])
	}
	if p.Recall < 0.375 {
		b.WriteString("\nOverall: the 9/10 target is NOT met.\n")
	}
	return b.String()
}
