package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"riftavyr_evolution/internal/killswitch"
	"riftavyr_evolution/internal/storage"
)

const maxEvolutionBytes = 64 << 20

func (o *Orchestrator) evolution(ctx context.Context, store *storage.Store, runID, command, query, killFile string, timeout time.Duration) (map[string]any, error) {
	kill := filepath.Join(o.RuntimeRoot, killFile)
	if killswitch.Engaged(kill) {
		return nil, errors.New("kill switch engaged")
	}
	ctx, stop := killswitch.Context(ctx, kill)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if command == "evolve" {
		binary := filepath.Join(o.RuntimeRoot, "bin", "qaee-guard")
		if err := os.MkdirAll(filepath.Dir(binary), 0o700); err != nil {
			return nil, err
		}
		build := exec.CommandContext(ctx, "go", "build", "-o", binary, "./cmd/qaee-guard")
		build.Dir = o.ProjectRoot
		if out, err := build.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("build qaee-guard: %w: %.300s", err, out)
		}
	}
	failed, err := store.FailedHypothesisIDs(ctx)
	if err != nil {
		return nil, err
	}
	if failed == nil {
		failed = []string{}
	}
	encoded, err := json.Marshal(failed)
	if err != nil {
		return nil, err
	}
	args := []string{"-B", filepath.Join(o.ProjectRoot, "python", "step3_cli.py"), command,
		"--root", o.ProjectRoot, "--db", store.DBPath(), "--failed", string(encoded)}
	if query != "" {
		args = append(args, "--query", query)
	}
	cmd := exec.CommandContext(ctx, o.PythonBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("step3 %s: %w: %.500s", command, err, strings.TrimSpace(stderr.String()))
	}
	if len(out) > maxEvolutionBytes {
		return nil, errors.New("step3 output exceeds size limit")
	}
	var result map[string]any
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, fmt.Errorf("step3 output: %w", err)
	}
	if id, _ := result["plan_id"].(string); id != "" {
		if err := store.RecordLifecycle(ctx, runID, "evolution_recorded", id); err != nil {
			return nil, err
		}
	}
	return result, nil
}
