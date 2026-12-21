package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestStrictBlocksEscapes(t *testing.T) {
	if !StrictAvailable() {
		t.Skip("bubblewrap unavailable: strict isolation NOT verified on this system")
	}
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("s"), 0o644)
	for name, script := range map[string]string{
		"read outside":  "cat " + secret,
		"write input":   "echo x > /input/f",
		"write system":  "echo x > /usr/f",
		"symlink trick": "ln -s " + secret + " /tmp/l && cat /tmp/l",
	} {
		r, err := RunStrict(context.Background(), Spec{Cmd: "sh", Args: []string{"-c", script}, InputDir: dir})
		if err != nil || r.ExitCode == 0 {
			t.Fatalf("%s not blocked: %+v %v", name, r, err)
		}
	}
}
