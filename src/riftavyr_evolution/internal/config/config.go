package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Settings holds the validated runtime configuration loaded from config/settings.py.
// AutoApplyValidatedUpgrades always fails closed (false) on any load or parse error.
type Settings struct {
	AutoApplyValidatedUpgrades  bool   `json:"auto_apply_validated_upgrades"`
	WorkerTimeoutSeconds        int    `json:"worker_timeout_seconds"`
	MaxConcurrentWorkers        int    `json:"max_concurrent_workers"`
	MaxProtocolMessageBytes     int    `json:"max_protocol_message_bytes"`
	StateDir                    string `json:"state_dir"`
	DBFilename                  string `json:"db_filename"`
	BackupDir                   string `json:"backup_dir"`
	LogDir                      string `json:"log_dir"`
	MaxDBSizeMB                 int    `json:"max_db_size_mb"`
	RawObservationRetentionDays int    `json:"raw_observation_retention_days"`
	MaxRawObservationsRetained  int    `json:"max_raw_observations_retained"`
	MinEvidenceSampleSize       int    `json:"min_evidence_sample_size"`
	MaxCandidatesPerRun         int    `json:"max_candidates_per_run"`
	MaxSearchEvaluations        int    `json:"max_search_evaluations"`
	MaxStrategyParameters       int    `json:"max_strategy_parameters"`
	HoldoutSplitPercent         int    `json:"holdout_split_percent"`
	DefaultSearchSeed           int    `json:"default_search_seed"`
	ConfigDegraded              bool   `json:"-"`
	LoadWarning                 string `json:"-"`
}

// SafeDefaults returns conservative fail-closed settings.
func SafeDefaults() Settings {
	return Settings{
		AutoApplyValidatedUpgrades:  false,
		WorkerTimeoutSeconds:        15,
		MaxConcurrentWorkers:        2,
		MaxProtocolMessageBytes:     1048576,
		StateDir:                    "state",
		DBFilename:                  "evolution_knowledge.db",
		BackupDir:                   "state/backups",
		LogDir:                      "logs",
		MaxDBSizeMB:                 256,
		RawObservationRetentionDays: 30,
		MaxRawObservationsRetained:  50000,
		MinEvidenceSampleSize:       3,
		MaxCandidatesPerRun:         4,
		MaxSearchEvaluations:        24,
		MaxStrategyParameters:       6,
		HoldoutSplitPercent:         20,
		DefaultSearchSeed:           42,
	}
}

// Load deterministically loads config/settings.py via Python's exporter.
// Any missing file, syntax error, or invalid type fails closed with AutoApplyValidatedUpgrades=false.
func Load(ctx context.Context, projectRoot, pythonBin string) Settings {
	cfg := SafeDefaults()
	settingsPath := filepath.Join(projectRoot, "config", "settings.py")

	info, err := os.Stat(settingsPath)
	if err != nil || info.IsDir() {
		cfg.ConfigDegraded = true
		cfg.LoadWarning = fmt.Sprintf("settings.py unavailable at %s; using fail-closed defaults", settingsPath)
		return cfg
	}

	if pythonBin == "" {
		pythonBin = "python3"
	}

	loadCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(loadCtx, pythonBin, "-B", settingsPath)
	cmd.Dir = projectRoot
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		cfg.AutoApplyValidatedUpgrades = false
		cfg.ConfigDegraded = true
		cfg.LoadWarning = fmt.Sprintf("settings.py validation failed (%v): %s; fail-closed applied", err, stderr.String())
		return cfg
	}

	var parsed Settings
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		cfg.AutoApplyValidatedUpgrades = false
		cfg.ConfigDegraded = true
		cfg.LoadWarning = fmt.Sprintf("malformed settings JSON (%v); fail-closed applied", err)
		return cfg
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		cfg.AutoApplyValidatedUpgrades = false
		cfg.ConfigDegraded = true
		cfg.LoadWarning = "settings exporter produced trailing JSON or output; fail-closed applied"
		return cfg
	}

	if err := validate(&parsed); err != nil {
		cfg.AutoApplyValidatedUpgrades = false
		cfg.ConfigDegraded = true
		cfg.LoadWarning = fmt.Sprintf("invalid settings values (%v); fail-closed applied", err)
		return cfg
	}

	return parsed
}

func validate(s *Settings) error {
	if s.WorkerTimeoutSeconds < 1 || s.WorkerTimeoutSeconds > 600 {
		return errors.New("worker_timeout_seconds out of range [1,600]")
	}
	if s.MaxConcurrentWorkers < 1 || s.MaxConcurrentWorkers > 16 {
		return errors.New("max_concurrent_workers out of range [1,16]")
	}
	if s.MaxProtocolMessageBytes < 1024 || s.MaxProtocolMessageBytes > 16*1024*1024 {
		return errors.New("max_protocol_message_bytes out of range")
	}
	if s.MaxDBSizeMB < 1 || s.RawObservationRetentionDays < 1 || s.MaxRawObservationsRetained < 10 {
		return errors.New("storage budget values out of range")
	}
	if s.StateDir == "" || s.DBFilename == "" || s.BackupDir == "" || s.LogDir == "" {
		return errors.New("directory and database filenames must be non-empty")
	}
	for name, path := range map[string]string{"state_dir": s.StateDir, "backup_dir": s.BackupDir, "log_dir": s.LogDir} {
		if !filepath.IsLocal(path) || filepath.IsAbs(path) {
			return fmt.Errorf("%s must be a local relative path", name)
		}
	}
	if filepath.Base(s.DBFilename) != s.DBFilename || !filepath.IsLocal(s.DBFilename) ||
		filepath.Ext(s.DBFilename) != ".db" {
		return errors.New("db_filename must be a local .db filename")
	}
	if s.MinEvidenceSampleSize < 1 || s.MaxCandidatesPerRun < 1 || s.MaxCandidatesPerRun > 32 {
		return errors.New("candidate generation sample/limit bounds out of range")
	}
	if s.MaxSearchEvaluations < 1 || s.MaxSearchEvaluations > 500 || s.MaxStrategyParameters < 1 || s.MaxStrategyParameters > 16 {
		return errors.New("search budget bounds out of range")
	}
	if s.HoldoutSplitPercent < 10 || s.HoldoutSplitPercent > 50 || s.DefaultSearchSeed < 0 {
		return errors.New("holdout split or search seed out of range")
	}
	return nil
}
