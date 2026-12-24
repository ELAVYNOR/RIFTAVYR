// Command raee-baseline runs the Step 1 Python baseline under the real profiler and
// embeds the measured worker resource usage into the baseline report.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"riftavyr_evolution/internal/runtimepath"
	"runtime"
	"time"

	"riftavyr_evolution/internal/profiler"
)

func main() {
	root := flag.String("root", ".", "path to the riftavyr_evolution directory")
	python := flag.String("python", "python3", "Python 3 executable")
	out := flag.String("out", "reports/baseline-v1.json", "report path, relative to root")
	timeout := flag.Duration("timeout", 5*time.Minute, "maximum wall time for the baseline run")
	flag.Parse()

	runtimeRoot, err := runtimepath.Root(*root)
	if err != nil {
		fail(err)
	}
	sourceRoot, err := runtimepath.Source(*root)
	if err != nil {
		fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	reportPath := *out
	if !filepath.IsAbs(reportPath) {
		reportPath = filepath.Join(runtimeRoot, reportPath)
	} else if relative, relErr := filepath.Rel(sourceRoot, reportPath); relErr == nil && filepath.IsLocal(relative) {
		reportPath = filepath.Join(runtimeRoot, relative)
	}
	script := filepath.Join(sourceRoot, "python", "evaluation", "run_baseline.py")
	res, err := profiler.Run(ctx, sourceRoot, *python, script, "--root", sourceRoot, "--out", reportPath)
	if err != nil {
		fail(err)
	}
	if res.ExitCode != 0 || res.TimedOut {
		fail(fmt.Errorf("baseline failed (exit=%d timed_out=%v): %s", res.ExitCode, res.TimedOut, res.Stderr))
	}

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		fail(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var report map[string]any
	if err := dec.Decode(&report); err != nil {
		fail(err)
	}
	report["worker_profile"] = map[string]any{
		"worker":     res,
		"controller": profiler.ReadSelf(runtime.NumGoroutine()),
		"source":     "measured: kernel rusage of the Python worker plus /proc of the Go controller",
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fail(err)
	}
	tmp := reportPath + ".tmp"
	if err := os.WriteFile(tmp, append(encoded, '\n'), 0o644); err != nil {
		fail(err)
	}
	if err := os.Rename(tmp, reportPath); err != nil {
		fail(err)
	}
	fmt.Print(res.Stdout)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
