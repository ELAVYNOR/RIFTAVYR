// Command qaee-guard exposes the patch checker and strict sandbox to the Python evolution pipeline.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"riftavyr_evolution/internal/patchcheck"
	"riftavyr_evolution/internal/sandbox"
)

const maxPatchedBytes = 200000

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: qaee-guard patch|exec")
	}
	switch os.Args[1] {
	case "patch":
		var patch patchcheck.Patch
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 4<<20)).Decode(&patch); err != nil {
			return err
		}
		cfg := patchcheck.DefaultConfig()
		cfg.MaxReplaceBytes = maxPatchedBytes
		if violations := patchcheck.Check(patch, cfg); len(violations) > 0 {
			_ = json.NewEncoder(os.Stdout).Encode(violations)
			return errors.New("patch rejected")
		}
		return nil
	case "exec":
		fs := flag.NewFlagSet("exec", flag.ContinueOnError)
		input := fs.String("input", "", "workspace directory")
		script := fs.String("script", "", "shell script")
		timeout := fs.Int("timeout", 600, "seconds")
		if err := fs.Parse(os.Args[2:]); err != nil {
			return err
		}
		res, err := sandbox.RunStrict(context.Background(), sandbox.Spec{
			Cmd: "sh", Args: []string{"-c", *script}, InputDir: *input,
			Timeout: time.Duration(*timeout) * time.Second, MaxCPUSeconds: uint64(*timeout) * 4,
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"stdout": res.Stdout, "stderr": res.Stderr, "exit_code": res.ExitCode,
			"timed_out": res.TimedOut, "duration_ms": res.Duration.Milliseconds(),
		})
	}
	return fmt.Errorf("unknown command %q", os.Args[1])
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
