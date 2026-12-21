// qaee-loop is the command line entry point of the closed loop.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"riftavyr_evolution/internal/runtimepath"
	"time"

	"riftavyr_evolution/internal/killswitch"
	"riftavyr_evolution/internal/loop"
	"riftavyr_evolution/internal/report"
	"riftavyr_evolution/internal/sandbox"
)

const usage = "usage: qaee-loop [-root dir] lock|once|forever|approve <id>|stop|resume|scorecard"

func run() error {
	root := flag.String("root", ".", "riftavyr_evolution directory")
	flag.Parse()
	runtimeRoot, rootErr := runtimepath.Root(*root)
	if rootErr != nil {
		return rootErr
	}
	sourceRoot, rootErr := runtimepath.Source(*root)
	if rootErr != nil {
		return rootErr
	}
	cmd := flag.Arg(0)
	if cmd == "lock" {
		return loop.LockWithRuntimeRoot(sourceRoot, runtimeRoot)
	}
	e, err := loop.NewWithRuntimeRoot(sourceRoot, runtimeRoot)
	if err != nil {
		return err
	}
	kill := filepath.Join(e.RuntimeRoot, e.Cfg.KillFile)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	switch cmd {
	case "once":
		return delegate(ctx, e.Root, e.RuntimeRoot, "continuous")
	case "forever":
		for {
			// Settings are reloaded every cycle.
			if e, err = loop.NewWithRuntimeRoot(sourceRoot, runtimeRoot); err != nil {
				return err
			}
			if killswitch.Engaged(filepath.Join(e.RuntimeRoot, e.Cfg.KillFile)) {
				return fmt.Errorf("kill switch is engaged")
			}
			if err := delegate(ctx, e.Root, e.RuntimeRoot, "continuous"); err != nil {
				fmt.Fprintln(os.Stderr, "cycle:", err)
			}
			wait, stop := killswitch.Context(ctx, filepath.Join(e.RuntimeRoot, e.Cfg.KillFile))
			select {
			case <-wait.Done():
				stop()
				return nil
			case <-time.After(time.Duration(e.Cfg.IntervalSeconds) * time.Second):
				stop()
			}
		}
	case "approve":
		return e.Approve(ctx, flag.Arg(1))
	case "stop":
		return killswitch.Engage(kill)
	case "resume":
		return killswitch.Clear(kill)
	case "scorecard":
		p, ev, err := e.Latest(ctx)
		if err != nil {
			return err
		}
		fmt.Print(report.Scorecard(p, ev.Cases, ev.Knowledge, sandbox.StrictAvailable()))
		return nil
	}
	return fmt.Errorf(usage)
}

func delegate(ctx context.Context, root, runtimeRoot, command string) error {
	unified := filepath.Join(runtimeRoot, "bin", "riftavyr-evolution")
	info, err := os.Lstat(unified)
	if os.IsNotExist(err) {
		self, execErr := os.Executable()
		if execErr != nil {
			return execErr
		}
		unified = filepath.Join(filepath.Dir(self), "riftavyr-evolution")
		info, err = os.Lstat(unified)
	}
	if err != nil {
		return fmt.Errorf("unified lifecycle binary not found at %s: %w", unified, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("unified lifecycle binary is not a regular file: %s", unified)
	}
	cmd := exec.CommandContext(ctx, unified, command, "-root", root, "-no-scan-targets")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
