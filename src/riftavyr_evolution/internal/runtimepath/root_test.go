package runtimepath

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRoot(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src", "riftavyr_evolution")
	if err := os.MkdirAll(src, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "pyproject.toml"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(base, "QR upgradation")
	for _, v := range []string{base, src, dst} {
		got, err := Root(v)
		if err != nil || got != dst {
			t.Fatalf("%q %v", got, err)
		}
		got, err = Source(v)
		if err != nil || got != src {
			t.Fatalf("source %q %v", got, err)
		}
	}
	if err := os.Symlink(t.TempDir(), dst); err == nil {
		if _, err := Root(src); err == nil {
			t.Fatal("followed link")
		}
	}
}
