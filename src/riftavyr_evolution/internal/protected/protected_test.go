package protected

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectsChangeAndDeletion(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.txt"), []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, err := Build(root, []string{"a.txt", "b.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if invalid := Verify(root, manifest); len(invalid) != 0 {
		t.Fatalf("unexpected %v", invalid)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "b.txt")); err != nil {
		t.Fatal(err)
	}
	if invalid := Verify(root, manifest); len(invalid) != 2 {
		t.Fatalf("expected two problems, got %v", invalid)
	}
	if !manifest.Contains("./a.txt") || manifest.Contains("c.txt") {
		t.Fatal("Contains is wrong")
	}
}

func TestSaveLoadRoundTripAndMissingFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, err := Build(root, []string{"a"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "m.json")
	if err := Save(path, manifest); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || loaded["a"] != manifest["a"] {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := Build(root, []string{"missing"}); err == nil {
		t.Fatal("missing file must error")
	}
}
