package scope

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBoundaries(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	os.Mkdir(filepath.Join(root, "state"), 0o700)
	os.Symlink(outside, filepath.Join(root, "state", "link"))
	s, err := New(root, []string{"state"}, []string{"python3"}, []string{"state/protected.json"})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../x", "state/../../x", "/etc/passwd", "state/link/x", "State/x", "state/protected.json"} {
		if _, err := s.Path(bad, true); err == nil {
			t.Fatalf("allowed %s", bad)
		}
	}
	if _, err := s.Path("state/new/file", true); err != nil {
		t.Fatal(err)
	}
	if s.Tool("sh") == nil {
		t.Fatal("tool allowed")
	}
}
