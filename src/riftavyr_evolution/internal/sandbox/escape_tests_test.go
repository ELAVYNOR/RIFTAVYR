package sandbox

import (
	"context"
	"strings"
	"testing"
	"time"
)

func run(t *testing.T, spec Spec) *Result {
	t.Helper()
	result, err := Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return result
}

func TestRunsAndCleansScratch(t *testing.T) {
	result := run(t, Spec{Cmd: "sh", Args: []string{"-c", "echo hi > $RAEE_SCRATCH/f; cat $RAEE_SCRATCH/f"}})
	if result.ExitCode != 0 || strings.TrimSpace(result.Stdout) != "hi" || !result.ScratchGone {
		t.Fatalf("unexpected result %+v", result)
	}
}

func TestTimeoutKillsInfiniteLoopAndChildren(t *testing.T) {
	start := time.Now()
	result := run(t, Spec{Cmd: "sh", Args: []string{"-c", "while true; do sleep 1 & done"}, Timeout: time.Second})
	if !result.TimedOut || time.Since(start) > 5*time.Second {
		t.Fatalf("expected a timeout kill, got %+v", result)
	}
}

func TestEnvironmentIsNotLeaked(t *testing.T) {
	t.Setenv("RAEE_SECRET_TOKEN", "leak-me")
	result := run(t, Spec{Cmd: "sh", Args: []string{"-c", "env"}})
	if strings.Contains(result.Stdout, "leak-me") {
		t.Fatal("parent environment leaked into the sandbox")
	}
}

func TestNetworkBlockedWhenIsolated(t *testing.T) {
	if !IsolationAvailable() {
		t.Skip("network namespace unavailable here")
	}
	result := run(t, Spec{Cmd: "python3", Args: []string{"-c", "import socket,sys\ns=socket.socket();s.settimeout(2)\ntry:\n s.connect(('1.1.1.1',53));sys.exit(0)\nexcept Exception:\n sys.exit(7)"}})
	if !result.Isolated || result.ExitCode != 7 {
		t.Fatalf("network connection was not blocked: %+v", result)
	}
}

func TestMemoryLimitContainsMemoryBomb(t *testing.T) {
	result := run(t, Spec{Cmd: "python3", Args: []string{"-c", "x = bytearray(1024*1024*1024)"}, MaxMemBytes: 256 << 20})
	if result.ExitCode == 0 {
		t.Fatal("memory bomb was not contained")
	}
}

func TestCPULimitStopsBusyLoop(t *testing.T) {
	result := run(t, Spec{Cmd: "sh", Args: []string{"-c", "while :; do :; done"}, MaxCPUSeconds: 1, Timeout: 10 * time.Second})
	if result.ExitCode == 0 || result.TimedOut {
		t.Fatalf("cpu limit not applied: %+v", result)
	}
}

func TestFileSizeLimit(t *testing.T) {
	result := run(t, Spec{Cmd: "sh", Args: []string{"-c", "dd if=/dev/zero of=$RAEE_SCRATCH/big bs=1M count=20 2>/dev/null"}, MaxFileBytes: 1 << 20})
	if result.ExitCode == 0 {
		t.Fatal("file size limit not applied")
	}
}

func TestRequireIsolationRefusesWhenUnavailable(t *testing.T) {
	if IsolationAvailable() {
		t.Skip("isolation is available")
	}
	if _, err := Run(context.Background(), Spec{Cmd: "true", RequireIsolation: true}); err == nil {
		t.Fatal("expected refusal")
	}
}

func TestEmptyCommandRejected(t *testing.T) {
	if _, err := Run(context.Background(), Spec{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestSmallByteLimitsDoNotBecomeUnlimited(t *testing.T) {
	if got := limitUnits(1, 1024); got != 1 {
		t.Fatalf("one byte memory limit rounded to %d units", got)
	}
	if got := limitUnits(1025, 1024); got != 2 {
		t.Fatalf("1025-byte limit rounded to %d units", got)
	}
	if got := limitUnits(0, 512); got != 0 {
		t.Fatalf("zero limit should remain unlimited, got %d units", got)
	}
}
