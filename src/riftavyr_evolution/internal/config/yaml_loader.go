package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Control is the validated content of config/settings.yml.
type Control struct {
	Mode            string
	CodePromotion   bool
	AllowedDirs     []string
	AllowedTools    []string
	MaxCyclesPerDay int
	MaxCandidates   int
	MaxDiskMB       int
	MaxCPUSeconds   int
	MaxMemoryMB     int
	MinRecallGain   float64
	PrecisionFloor  float64
	MaxFPR          float64
	Window          int
	Cooldown        int
	IntervalSeconds int
	KillFile        string
	Warning         string
}

// SafeControl is the fail-closed configuration: observe nothing risky, change nothing.
func SafeControl() Control {
	return Control{Mode: "off", AllowedDirs: []string{"benchmarks", "contracts", "knowledge", "logs", "python", "reports", "state"},
		AllowedTools: []string{"python3"}, MaxCyclesPerDay: 1, MaxCandidates: 1, MaxDiskMB: 512, MaxCPUSeconds: 120,
		MaxMemoryMB: 1024, MinRecallGain: 0.02, PrecisionFloor: 0.90, MaxFPR: 0.05, Window: 40, Cooldown: 10,
		IntervalSeconds: 3600, KillFile: "state/KILL"}
}

// LoadControl never returns a permissive value on error.
func LoadControl(path string) (Control, error) {
	c, err := parseControl(path)
	if err != nil {
		safe := SafeControl()
		safe.Warning = err.Error()
		return safe, err
	}
	return c, nil
}

func parseControl(path string) (Control, error) {
	c := SafeControl()
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	var firstErr error
	fail := func(format string, a ...any) {
		if firstErr == nil {
			firstErr = fmt.Errorf(format, a...)
		}
	}
	num := func(v string, lo, hi int) int {
		n, e := strconv.Atoi(v)
		if e != nil || n < lo || n > hi {
			fail("value %q outside [%d,%d]", v, lo, hi)
		}
		return n
	}
	dec := func(v string, lo, hi float64) float64 {
		f, e := strconv.ParseFloat(v, 64)
		if e != nil || !(f >= lo && f <= hi) {
			fail("value %q outside [%g,%g] (floors cannot be loosened)", v, lo, hi)
		}
		return f
	}
	list := func(v string) []string {
		if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
			fail("list expected, got %q", v)
			return nil
		}
		var out []string
		for _, item := range strings.Split(v[1:len(v)-1], ",") {
			item = strings.TrimSpace(item)
			if item == "" || filepath.IsAbs(item) || strings.Contains(item, "..") || filepath.Clean(item) == "." {
				fail("unsafe list item %q", item)
				continue
			}
			out = append(out, item)
		}
		return out
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || v == "" || seen[k] {
			return c, fmt.Errorf("malformed or duplicate line %q", line)
		}
		seen[k] = true
		switch k {
		case "autonomy_mode":
			if v != "off" && v != "review" && v != "auto_low_risk" && v != "auto_full" {
				fail("unknown autonomy_mode %q", v)
			}
			c.Mode = v
		case "executable_code_promotion":
			if v != "true" && v != "false" {
				fail("boolean expected for %s", k)
			}
			c.CodePromotion = v == "true"
		case "allowed_directories":
			c.AllowedDirs = list(v)
		case "allowed_tools":
			c.AllowedTools = list(v)
		case "max_cycles_per_day":
			c.MaxCyclesPerDay = num(v, 1, 1000)
		case "max_candidates_per_cycle":
			c.MaxCandidates = num(v, 1, 32)
		case "max_disk_mb":
			c.MaxDiskMB = num(v, 16, 1<<20)
		case "max_cpu_seconds":
			c.MaxCPUSeconds = num(v, 1, 3600)
		case "max_memory_mb":
			c.MaxMemoryMB = num(v, 128, 1<<16)
		case "min_recall_gain":
			c.MinRecallGain = dec(v, 0.02, 1)
		case "precision_floor":
			c.PrecisionFloor = dec(v, 0.90, 1)
		case "max_false_positive_rate":
			c.MaxFPR = dec(v, 0, 0.05)
		case "regression_window":
			c.Window = num(v, 10, 100000)
		case "cooldown_cycles":
			c.Cooldown = num(v, 1, 100000)
		case "interval_seconds":
			c.IntervalSeconds = num(v, 1, 604800)
		case "kill_switch_file":
			if filepath.IsAbs(v) || strings.Contains(v, "..") {
				fail("unsafe kill_switch_file")
			}
			c.KillFile = v
		default:
			fail("unknown key %q", k)
		}
	}
	if !seen["autonomy_mode"] {
		fail("autonomy_mode is required")
	}
	if c.CodePromotion && c.Mode != "auto_full" {
		firstErr = errors.Join(firstErr, errors.New("code promotion requires auto_full"))
	}
	return c, firstErr
}
