//go:build linux

// Package profiler measures real CPU, memory and I/O of subprocesses (including the
// Python worker) and of the current process. Values that cannot be measured are
// reported as unavailable with a reason; they are never reported as zero.
package profiler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Metric is a single measurement that may be unavailable.
type Metric struct {
	Value     float64 `json:"value"`
	Unit      string  `json:"unit"`
	Available bool    `json:"available"`
	Reason    string  `json:"reason,omitempty"`
}

func available(v float64, unit string) Metric { return Metric{Value: v, Unit: unit, Available: true} }
func unavailable(unit, reason string) Metric {
	return Metric{Unit: unit, Available: false, Reason: reason}
}

// Result is the measured outcome of one subprocess run.
type Result struct {
	Command      string   `json:"command"`
	ExitCode     int      `json:"exit_code"`
	TimedOut     bool     `json:"timed_out"`
	WallMS       Metric   `json:"wall_ms"`
	UserCPUMS    Metric   `json:"user_cpu_ms"`
	SystemCPUMS  Metric   `json:"system_cpu_ms"`
	PeakRSSBytes Metric   `json:"peak_rss_bytes"`
	ReadBlocks   Metric   `json:"read_blocks_512"`
	WriteBlocks  Metric   `json:"write_blocks_512"`
	Stdout       string   `json:"-"`
	Stderr       string   `json:"-"`
	Notes        []string `json:"notes"`
}

const maxCapture = 1 << 20

type limitedBuffer struct{ buf bytes.Buffer }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := maxCapture - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// FromRusage converts a kernel rusage record into metrics. A nil record yields unavailable metrics.
func FromRusage(ru *syscall.Rusage, r *Result) {
	if ru == nil {
		reason := "kernel resource usage record not provided"
		r.UserCPUMS = unavailable("ms", reason)
		r.SystemCPUMS = unavailable("ms", reason)
		r.PeakRSSBytes = unavailable("bytes", reason)
		r.ReadBlocks = unavailable("blocks", reason)
		r.WriteBlocks = unavailable("blocks", reason)
		return
	}
	r.UserCPUMS = available(float64(ru.Utime.Sec)*1000+float64(ru.Utime.Usec)/1000, "ms")
	r.SystemCPUMS = available(float64(ru.Stime.Sec)*1000+float64(ru.Stime.Usec)/1000, "ms")
	r.PeakRSSBytes = available(float64(ru.Maxrss)*1024, "bytes") // Linux reports KiB
	r.ReadBlocks = available(float64(ru.Inblock), "blocks")
	r.WriteBlocks = available(float64(ru.Oublock), "blocks")
	r.Notes = append(r.Notes, "rusage covers the child and descendants it waited for; peak RSS is the largest single process")
}

// Run executes a command, enforces ctx cancellation (killing it), and measures real usage.
func Run(ctx context.Context, dir string, name string, args ...string) (Result, error) {
	res := Result{Command: strings.Join(append([]string{name}, args...), " "), Notes: []string{}}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	var out, errb limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second

	start := time.Now()
	runErr := cmd.Run()
	res.WallMS = available(float64(time.Since(start).Microseconds())/1000, "ms")
	res.Stdout, res.Stderr = out.buf.String(), errb.buf.String()
	res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)

	if cmd.ProcessState == nil {
		FromRusage(nil, &res)
		res.ExitCode = -1
		return res, fmt.Errorf("command did not start: %w", runErr)
	}
	ru, _ := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	FromRusage(ru, &res)
	res.ExitCode = cmd.ProcessState.ExitCode()
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) && !res.TimedOut {
			return res, nil // non-zero exit is reported via ExitCode, not as an error
		}
		return res, runErr
	}
	return res, nil
}

// SelfSnapshot is a point-in-time reading of the current process.
type SelfSnapshot struct {
	RSSBytes     Metric `json:"rss_bytes"`
	PeakRSSBytes Metric `json:"peak_rss_bytes"`
	ReadBytes    Metric `json:"read_bytes"`
	WriteBytes   Metric `json:"write_bytes"`
	Goroutines   int    `json:"goroutines"`
}

func parseKV(path, sep string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if i := strings.Index(line, sep); i > 0 {
			out[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+len(sep):])
		}
	}
	return out, nil
}

func kibField(m map[string]string, key string) (float64, bool) {
	fields := strings.Fields(m[key])
	if len(fields) == 0 {
		return 0, false
	}
	n, err := strconv.ParseFloat(fields[0], 64)
	return n * 1024, err == nil
}

// ReadSelf reads /proc for the current process. Missing data is marked unavailable.
func ReadSelf(goroutines int) SelfSnapshot {
	s := SelfSnapshot{Goroutines: goroutines}
	status, err := parseKV("/proc/self/status", ":")
	if err != nil {
		s.RSSBytes = unavailable("bytes", err.Error())
		s.PeakRSSBytes = unavailable("bytes", err.Error())
	} else {
		if v, ok := kibField(status, "VmRSS"); ok {
			s.RSSBytes = available(v, "bytes")
		} else {
			s.RSSBytes = unavailable("bytes", "VmRSS not present")
		}
		if v, ok := kibField(status, "VmHWM"); ok {
			s.PeakRSSBytes = available(v, "bytes")
		} else {
			s.PeakRSSBytes = unavailable("bytes", "VmHWM not present")
		}
	}
	io, err := parseKV("/proc/self/io", ":")
	if err != nil {
		s.ReadBytes = unavailable("bytes", err.Error())
		s.WriteBytes = unavailable("bytes", err.Error())
	} else {
		for key, dst := range map[string]*Metric{"read_bytes": &s.ReadBytes, "write_bytes": &s.WriteBytes} {
			if n, perr := strconv.ParseFloat(io[key], 64); perr == nil {
				*dst = available(n, "bytes")
			} else {
				*dst = unavailable("bytes", key+" not present")
			}
		}
	}
	return s
}
