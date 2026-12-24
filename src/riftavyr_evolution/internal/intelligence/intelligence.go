// Package intelligence runs the Step 2 AI reasoning pipeline under Go lifecycle control.
package intelligence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const maxOutputBytes = 64 << 20

var commands = map[string]bool{"index": true, "reason": true, "assess": true, "plan": true, "bench": true, "run": true, "memory-search": true, "memory-maintain": true}

type Runner struct {
	Root      string
	PythonBin string
}

type Result map[string]any

func (r Result) PlanID() string {
	id, _ := r["plan_id"].(string)
	return id
}

func (r Runner) Run(ctx context.Context, command, dbPath, query string, failedHypotheses []string, timeout time.Duration) (Result, error) {
	if !commands[command] {
		return nil, fmt.Errorf("unsupported intelligence command %q", command)
	}
	if failedHypotheses == nil {
		failedHypotheses = []string{}
	}
	failed, err := json.Marshal(failedHypotheses)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{"-B", filepath.Join(r.Root, "python", "step2_cli.py"), command, "--root", r.Root, "--failed", string(failed)}
	if dbPath != "" {
		args = append(args, "--db", dbPath)
	}
	if query != "" {
		args = append(args, "--query", query)
	}
	cmd := exec.CommandContext(ctx, r.PythonBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("step2 %s: %w: %.500s", command, err, strings.TrimSpace(stderr.String()))
	}
	if len(out) > maxOutputBytes {
		return nil, errors.New("step2 output exceeds size limit")
	}
	var result Result
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, fmt.Errorf("step2 output: %w", err)
	}
	return result, nil
}

func (r Runner) BuildIndex(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-o", filepath.Join(r.Root, "bin", "raee-index"), "./cmd/raee-index")
	cmd.Dir = r.Root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build raee-index: %w: %.300s", err, stderr.String())
	}
	return nil
}
