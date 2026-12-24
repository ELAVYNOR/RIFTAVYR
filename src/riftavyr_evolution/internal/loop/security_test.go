package loop

import (
	"os"
	"path/filepath"
	"testing"
)

func secureEngine(t *testing.T) *Engine {
	t.Helper()
	root := t.TempDir()
	return secureEngineWithRoots(t, root, root)
}

func secureEngineWithRoots(t *testing.T, root, runtimeRoot string) *Engine {
	t.Helper()
	for _, file := range ProtectedFiles {
		data, err := os.ReadFile(filepath.Join("../..", file))
		if err != nil {
			t.Fatal(err)
		}
		if file == SettingsFile {
			data = []byte("autonomy_mode: advisory\nallowed_directories: [artifacts, logs, proposals, reports, state]\nallowed_tools: [python3]\n")
		}
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := LockWithRuntimeRoot(root, runtimeRoot); err != nil {
		t.Fatal(err)
	}
	engine, err := NewWithRuntimeRoot(root, runtimeRoot)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func TestRuntimeDataUsesSeparateRoot(t *testing.T) {
	sourceRoot, runtimeRoot := filepath.Join(t.TempDir(), "source"), filepath.Join(t.TempDir(), "runtime")
	engine := secureEngineWithRoots(t, sourceRoot, runtimeRoot)
	if err := engine.verify(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(sourceRoot, LockFile)); !os.IsNotExist(err) {
		t.Fatalf("source tree contains runtime lock: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimeRoot, LockFile)); err != nil {
		t.Fatalf("runtime lock missing: %v", err)
	}
	if err := engine.audit("root_split", "checked"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(runtimeRoot, auditPath)); err != nil {
		t.Fatalf("runtime audit missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sourceRoot, auditPath)); !os.IsNotExist(err) {
		t.Fatalf("source tree contains runtime audit: %v", err)
	}
}

func TestReadJSONRejectsSymlinkEscape(t *testing.T) {
	engine := secureEngine(t)
	outside := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(outside, []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(engine.Root, "state", "link.json")); err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	for _, name := range []string{"state/link.json", "../outside.json", "/etc/passwd"} {
		if err := engine.readJSON(name, &value); err == nil {
			t.Errorf("readJSON(%q) unexpectedly succeeded", name)
		}
	}
}

func TestAuditChainIsKeyed(t *testing.T) {
	engine := secureEngine(t)
	if err := engine.audit("one", "a"); err != nil {
		t.Fatal(err)
	}
	if err := engine.audit("two", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAudit(engine.Root); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RAEE_AUDIT_KEY", "an-attacker-key-that-is-long-enough-0000")
	if _, err := VerifyAudit(engine.Root); err == nil {
		t.Fatal("chain verified under a different key")
	}
}

func TestAuditKeyRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(outside, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, auditKeyPath)); err != nil {
		t.Fatal(err)
	}
	if _, err := auditKey(root); err == nil {
		t.Fatal("symlinked audit key was accepted")
	}
}

func TestAuditKeyRejectsSymlinkedStateDirectory(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "state")); err != nil {
		t.Fatal(err)
	}
	if _, err := auditKey(root); err == nil {
		t.Fatal("symlinked state directory was accepted")
	}
}
