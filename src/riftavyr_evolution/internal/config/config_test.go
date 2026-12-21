package config

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSafeDefaultsFailClosed(t *testing.T) {
	cfg := SafeDefaults()
	if cfg.AutoApplyValidatedUpgrades {
		t.Fatalf("expected SafeDefaults AutoApplyValidatedUpgrades=false")
	}
	if cfg.WorkerTimeoutSeconds < 1 || cfg.MaxConcurrentWorkers < 1 {
		t.Fatalf("invalid default resource budgets: %+v", cfg)
	}
}

func TestLoadMissingOrMalformedSettingsFailsClosed(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Missing settings.py
	missingCfg := Load(ctx, tmp, "python3")
	if missingCfg.AutoApplyValidatedUpgrades || !missingCfg.ConfigDegraded {
		t.Fatalf("expected missing settings.py to fail closed, got %+v", missingCfg)
	}

	// Malformed settings.py
	cfgDir := filepath.Join(tmp, "config")
	_ = os.MkdirAll(cfgDir, 0o750)
	_ = os.WriteFile(filepath.Join(cfgDir, "settings.py"), []byte("AUTO_APPLY_VALIDATED_UPGRADES = 'yes'\n"), 0o600)

	malformedCfg := Load(ctx, tmp, "python3")
	if malformedCfg.AutoApplyValidatedUpgrades || !malformedCfg.ConfigDegraded {
		t.Fatalf("expected malformed settings.py to fail closed, got %+v", malformedCfg)
	}
}

func TestValidateRejectsUnsafePathsAndProtocolBudgets(t *testing.T) {
	cfg := SafeDefaults()
	cfg.StateDir = "../../outside"
	if err := validate(&cfg); err == nil {
		t.Fatal("expected path traversal in state_dir to be rejected")
	}
	cfg = SafeDefaults()
	cfg.DBFilename = "../outside.db"
	if err := validate(&cfg); err == nil {
		t.Fatal("expected path traversal in db filename to be rejected")
	}
	cfg = SafeDefaults()
	cfg.MaxProtocolMessageBytes = 128
	if err := validate(&cfg); err == nil {
		t.Fatal("expected undersized protocol message budget to be rejected")
	}
}
