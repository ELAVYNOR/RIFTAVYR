// Package sandbox runs candidate code in a scratch directory with resource limits and, where the system allows, no network.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const maxOutput = 1 << 20

type Spec struct {
	Cmd              string
	Args             []string
	InputDir         string
	Timeout          time.Duration
	MaxMemBytes      uint64
	MaxCPUSeconds    uint64
	MaxFileBytes     uint64
	MaxProcs         uint64
	RequireIsolation bool
}

type Result struct {
	Stdout      string
	Stderr      string
	ExitCode    int
	TimedOut    bool
	Isolated    bool
	Duration    time.Duration
	ScratchGone bool
}

var (
	probeOnce sync.Once
	probeOK   bool
)

// IsolationAvailable reports whether unshare can create a user and network namespace here.
func IsolationAvailable() bool {
	probeOnce.Do(func() {
		path, err := exec.LookPath("unshare")
		if err != nil {
			return
		}
		probeOK = exec.Command(path, "-r", "-n", "--", "true").Run() == nil
	})
	return probeOK
}

type capBuffer struct{ bytes.Buffer }

func (c *capBuffer) Write(p []byte) (int, error) {
	if c.Len() < maxOutput {
		room := maxOutput - c.Len()
		if len(p) > room {
			c.Buffer.Write(p[:room])
		} else {
			c.Buffer.Write(p)
		}
	}
	return len(p), nil
}

func u(v uint64) string {
	if v == 0 {
		return "unlimited"
	}
	return strconv.FormatUint(v, 10)
}

func limitUnits(bytes, unit uint64) uint64 {
	if bytes == 0 {
		return 0
	}
	return 1 + (bytes-1)/unit
}

// Run executes the command in a fresh scratch directory that is deleted afterwards.
func Run(ctx context.Context, spec Spec) (*Result, error) {
	if spec.Cmd == "" {
		return nil, errors.New("sandbox: empty command")
	}
	if spec.Timeout <= 0 {
		spec.Timeout = 30 * time.Second
	}
	isolated := IsolationAvailable()
	if spec.RequireIsolation && !isolated {
		return nil, errors.New("sandbox: network isolation unavailable on this system")
	}
	scratch, err := os.MkdirTemp("", "qaee-sandbox-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)

	script := fmt.Sprintf(
		`ulimit -t %s; ulimit -v %s; ulimit -f %s; ulimit -u %s 2>/dev/null; exec "$@"`,
		u(spec.MaxCPUSeconds), u(limitUnits(spec.MaxMemBytes, 1024)),
		u(limitUnits(spec.MaxFileBytes, 512)), u(spec.MaxProcs),
	)
	argv := []string{"sh", "-c", script, "sh", spec.Cmd}
	argv = append(argv, spec.Args...)
	if isolated {
		argv = append([]string{"unshare", "-r", "-n", "--"}, argv...)
	}

	cctx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = scratch
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + scratch,
		"QAEE_SCRATCH=" + scratch,
		"QAEE_INPUT=" + spec.InputDir,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out, errb capBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	result := &Result{Isolated: isolated}
	select {
	case waitErr := <-done:
		result.ExitCode = exitCode(waitErr)
	case <-cctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		result.TimedOut = true
		result.ExitCode = -1
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	result.Duration = time.Since(start)
	result.Stdout, result.Stderr = out.String(), errb.String()
	_ = os.RemoveAll(scratch)
	_, statErr := os.Stat(scratch)
	result.ScratchGone = os.IsNotExist(statErr)
	return result, nil
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}
