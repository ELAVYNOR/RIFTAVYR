//go:build linux

package profiler

import (
	"context"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestRunMeasuresRealUsage(t *testing.T) {
	res, err := Run(context.Background(), "", "python3", "-c", "x=sum(range(3000000)); print(x)")
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout == "" {
		t.Fatalf("unexpected result: exit=%d stdout=%q", res.ExitCode, res.Stdout)
	}
	if !res.WallMS.Available || res.WallMS.Value <= 0 {
		t.Fatalf("wall time not measured: %+v", res.WallMS)
	}
	if !res.PeakRSSBytes.Available || res.PeakRSSBytes.Value <= 0 {
		t.Fatalf("peak RSS not measured: %+v", res.PeakRSSBytes)
	}
	if !res.UserCPUMS.Available || res.UserCPUMS.Value+res.SystemCPUMS.Value <= 0 {
		t.Fatalf("CPU not measured: %+v %+v", res.UserCPUMS, res.SystemCPUMS)
	}
}

func TestRunReportsNonZeroExitWithoutError(t *testing.T) {
	res, err := Run(context.Background(), "", "python3", "-c", "import sys; sys.exit(3)")
	if err != nil {
		t.Fatalf("non-zero exit must not be an error: %v", err)
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", res.ExitCode)
	}
}

func TestRunMissingBinaryIsErrorAndUnavailable(t *testing.T) {
	res, err := Run(context.Background(), "", "definitely-not-a-real-binary-xyz")
	if err == nil {
		t.Fatal("expected an error for a missing binary")
	}
	if res.PeakRSSBytes.Available || res.UserCPUMS.Available {
		t.Fatal("metrics must be unavailable when the command never started")
	}
	if res.PeakRSSBytes.Reason == "" {
		t.Fatal("unavailable metric must explain why")
	}
}

func TestUnavailableIsNeverZeroSuccess(t *testing.T) {
	var r Result
	FromRusage(nil, &r)
	for name, m := range map[string]Metric{"user": r.UserCPUMS, "sys": r.SystemCPUMS, "rss": r.PeakRSSBytes, "in": r.ReadBlocks, "out": r.WriteBlocks} {
		if m.Available {
			t.Fatalf("%s must be unavailable when rusage is nil", name)
		}
		if m.Reason == "" {
			t.Fatalf("%s must carry a reason", name)
		}
	}
}

func TestFromRusageUnits(t *testing.T) {
	var r Result
	ru := &syscall.Rusage{Maxrss: 2048, Inblock: 7, Oublock: 9}
	ru.Utime = syscall.Timeval{Sec: 1, Usec: 500000}
	ru.Stime = syscall.Timeval{Sec: 0, Usec: 250000}
	FromRusage(ru, &r)
	if r.UserCPUMS.Value != 1500 || r.SystemCPUMS.Value != 250 {
		t.Fatalf("cpu conversion wrong: %v %v", r.UserCPUMS.Value, r.SystemCPUMS.Value)
	}
	if r.PeakRSSBytes.Value != 2048*1024 {
		t.Fatalf("rss conversion wrong: %v", r.PeakRSSBytes.Value)
	}
	if r.ReadBlocks.Value != 7 || r.WriteBlocks.Value != 9 {
		t.Fatal("block conversion wrong")
	}
}

func TestTimeoutKillsProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, _ := Run(ctx, "", "python3", "-c", "import time; time.sleep(30)")
	if !res.TimedOut {
		t.Fatal("expected TimedOut=true")
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("process was not killed promptly")
	}
}

func TestReadSelf(t *testing.T) {
	s := ReadSelf(runtime.NumGoroutine())
	if !s.RSSBytes.Available || s.RSSBytes.Value <= 0 {
		t.Fatalf("self RSS not measured: %+v", s.RSSBytes)
	}
	if !s.PeakRSSBytes.Available || s.PeakRSSBytes.Value < s.RSSBytes.Value {
		t.Fatalf("peak RSS should be >= current RSS: %+v vs %+v", s.PeakRSSBytes, s.RSSBytes)
	}
}
