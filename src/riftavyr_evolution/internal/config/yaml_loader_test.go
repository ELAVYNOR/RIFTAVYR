package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestControlFailsClosed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.yml")
	for _, body := range []string{"", "autonomy_mode: yes", "autonomy_mode: auto_full\nprecision_floor: 0.5",
		"autonomy_mode: auto_full\nsurprise: 1", "autonomy_mode: review\nautonomy_mode: auto_full",
		"autonomy_mode: review\nexecutable_code_promotion: true", "autonomy_mode: review\nallowed_directories: [/etc]"} {
		os.WriteFile(p, []byte(body), 0o600)
		if c, err := LoadControl(p); err == nil || c.Mode != "off" {
			t.Fatalf("accepted %q", body)
		}
	}
	if c, err := LoadControl("../../config/settings.yml"); err != nil || c.Mode != "review" {
		t.Fatalf("shipped settings invalid: %v", err)
	}
}
