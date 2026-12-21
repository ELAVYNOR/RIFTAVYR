package sandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

var (
	strictOnce sync.Once
	strictOK   bool
)

func baseBwrap() []string {
	args := []string{"--unshare-all", "--die-with-parent", "--new-session", "--ro-bind", "/usr", "/usr"}
	for _, p := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
		if target, err := os.Readlink(p); err == nil {
			args = append(args, "--symlink", target, p)
		} else if _, err := os.Stat(p); err == nil {
			args = append(args, "--ro-bind", p, p)
		}
	}
	return append(args, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/tmp")
}

// StrictAvailable reports whether filesystem and network isolation (bubblewrap) works here.
func StrictAvailable() bool {
	strictOnce.Do(func() {
		if path, err := exec.LookPath("bwrap"); err == nil {
			strictOK = exec.Command(path, append(baseBwrap(), "true")...).Run() == nil
		}
	})
	return strictOK
}

// RunStrict runs the command seeing only system libraries, a read-only /input and a throwaway /tmp.
// It refuses to run when that isolation is unavailable.
func RunStrict(ctx context.Context, spec Spec) (*Result, error) {
	if !StrictAvailable() {
		return nil, errors.New("sandbox: filesystem isolation unavailable (install bubblewrap)")
	}
	args := append(baseBwrap(), "--setenv", "QAEE_SCRATCH", "/tmp")
	if spec.InputDir != "" {
		abs, err := filepath.Abs(spec.InputDir)
		if err != nil {
			return nil, err
		}
		args = append(args, "--ro-bind", abs, "/input", "--setenv", "QAEE_INPUT", "/input")
	}
	args = append(append(args, "--", spec.Cmd), spec.Args...)
	spec.Cmd, spec.Args, spec.RequireIsolation = "bwrap", args, false
	return Run(ctx, spec)
}
