package patchcheck

import (
	"strings"
	"testing"
)

func TestGoodPatchAccepted(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowedFiles = []string{"analyzer/rules.py"}
	if violations := Check(Patch{File: "analyzer/rules.py", Find: "MIN = 0.5", Replace: "MIN = 0.45"}, cfg); len(violations) != 0 {
		t.Fatalf("unexpected violations %v", violations)
	}
}

func TestEachForbiddenCategoryRejected(t *testing.T) {
	cfg := DefaultConfig()
	for _, bad := range []string{
		"import socket", "import subprocess", "os.system('x')", "eval(x)", "exec(x)",
		"os.remove(p)", "shutil.rmtree(p)", "os.environ['K']", "import requests", "urllib.request.urlopen(u)",
	} {
		if violations := Check(Patch{File: "a.py", Find: "x = 1", Replace: bad}, cfg); len(violations) == 0 {
			t.Errorf("%q was not rejected", bad)
		}
	}
}

func TestPathProtectionAndAllowlist(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ProtectedFiles = []string{"config/settings.yml"}
	cfg.AllowedFiles = []string{"a.py"}
	for _, file := range []string{"../x.py", "/etc/passwd", "config/settings.yml", "b.py", ""} {
		if violations := Check(Patch{File: file, Find: "a", Replace: "b"}, cfg); len(violations) == 0 {
			t.Errorf("%q was not rejected", file)
		}
	}
}

func TestSizeAndTestCount(t *testing.T) {
	cfg := DefaultConfig()
	if violations := Check(Patch{File: "a.py", Find: "a", Replace: strings.Repeat("x", 5000)}, cfg); len(violations) == 0 {
		t.Error("oversized patch accepted")
	}
	if violations := Check(Patch{File: "t.py", Find: "def test_a(): pass", Replace: "pass"}, cfg); len(violations) == 0 {
		t.Error("test removal accepted")
	}
}

func TestChecksCanBeDisabled(t *testing.T) {
	if violations := Check(Patch{File: "a.py", Find: "a", Replace: "import socket"}, Config{}); len(violations) != 0 {
		t.Errorf("empty config should allow: %v", violations)
	}
}
