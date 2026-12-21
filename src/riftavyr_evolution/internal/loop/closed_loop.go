// Package loop runs the observe, test, decide, apply and monitor cycle.
package loop

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"riftavyr_evolution/internal/autonomy"
	"riftavyr_evolution/internal/config"
	"riftavyr_evolution/internal/killswitch"
	"riftavyr_evolution/internal/promotion"
	"riftavyr_evolution/internal/protected"
	"riftavyr_evolution/internal/report"
	"riftavyr_evolution/internal/sandbox"
	"riftavyr_evolution/internal/scope"
)

const (
	SettingsFile = "config/settings.yml"
	LockFile     = "state/protected.json"
	statePath    = "state/loop_state.json"
	activePath   = "artifacts/active.json"
	previousPath = "artifacts/previous.json"
	auditPath    = "logs/loop-audit.jsonl"
)

// ProtectedFiles must never be changed by the engine.
var ProtectedFiles = []string{
	SettingsFile, "config/settings.py",
	"internal/promotion/gate_v2.go", "internal/promotion/gate_floors.go", "internal/promotion/regression_guard.go",
	"internal/protected/protected.go", "internal/killswitch/killswitch.go", "internal/autonomy/autonomy.go",
	"internal/scope/scope.go", "internal/sandbox/sandbox.go", "internal/sandbox/strict.go",
	"internal/patchcheck/patchcheck.go", "internal/loop/closed_loop.go", "python/loop_worker.py",
}

type Metrics struct {
	TP             int                `json:"tp"`
	FN             int                `json:"fn"`
	FP             int                `json:"fp"`
	TN             int                `json:"tn"`
	CriticalRecall map[string]float64 `json:"critical_recall"`
	Crashes        int                `json:"crashes"`
	Timeouts       int                `json:"timeouts"`
	CPUSeconds     float64            `json:"cpu_seconds"`
	PeakMemMB      float64            `json:"peak_mem_mb"`
}

func (m Metrics) gate() promotion.GateMetrics {
	return promotion.GateMetrics{TP: m.TP, FN: m.FN, FP: m.FP, TN: m.TN, CriticalRecall: m.CriticalRecall,
		Crashes: m.Crashes, Timeouts: m.Timeouts, CPUSeconds: m.CPUSeconds, PeakMemMB: m.PeakMemMB}
}

type Candidate struct {
	ID            string             `json:"id"`
	Statement     string             `json:"statement"`
	Risk          string             `json:"risk"`
	Cutoffs       map[string]float64 `json:"cutoffs"`
	Holdout       Metrics            `json:"holdout"`
	RepeatRecalls []float64          `json:"repeat_recalls"`
}

type Batch struct {
	Hash string `json:"hash"`
	TP   int    `json:"tp"`
	FN   int    `json:"fn"`
	FP   int    `json:"fp"`
	TN   int    `json:"tn"`
}

type Evaluation struct {
	DataHash   string         `json:"data_hash"`
	Holdout    Metrics        `json:"baseline_holdout"`
	Causes     map[string]int `json:"causes"`
	Candidates []Candidate    `json:"candidates"`
	Live       []Batch        `json:"live"`
	Ungraded   int            `json:"ungraded"`
	Rejected   []string       `json:"rejected_inputs"`
	Knowledge  int            `json:"knowledge_entries"`
	Cases      int            `json:"cases"`
}

type guardState struct {
	ID        string          `json:"id"`
	Recall    float64         `json:"recall"`
	Precision float64         `json:"precision"`
	Seen      promotion.Batch `json:"seen"`
}

type State struct {
	Cycle     int             `json:"cycle"`
	Day       string          `json:"day"`
	Today     int             `json:"today"`
	Failed    map[string]int  `json:"failed"` // candidate id -> cycle it failed
	Processed map[string]bool `json:"processed"`
	Guard     *guardState     `json:"guard,omitempty"`
	History   []report.Point  `json:"history"`
}

// Evaluator analyses the data under the currently active cut-offs.
type Evaluator func(ctx context.Context, active map[string]float64) (*Evaluation, error)

type Engine struct {
	Root        string
	RuntimeRoot string
	Cfg         config.Control
	Evaluate    Evaluator
	scope       *scope.Scope
}

func New(root string) (*Engine, error) {
	return NewWithRuntimeRoot(root, root)
}

func NewWithRuntimeRoot(root, runtimeRoot string) (*Engine, error) {
	cfg, cfgErr := config.LoadControl(filepath.Join(root, SettingsFile))
	if err := os.MkdirAll(runtimeRoot, 0o700); err != nil {
		return nil, err
	}
	s, err := scope.New(runtimeRoot, cfg.AllowedDirs, cfg.AllowedTools, append([]string{LockFile}, ProtectedFiles...))
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	runtimeAbs, err := filepath.Abs(runtimeRoot)
	if err != nil {
		return nil, err
	}
	if cfgErr != nil {
		cfg.Warning = cfgErr.Error()
	}
	e := &Engine{Root: abs, RuntimeRoot: runtimeAbs, Cfg: cfg, scope: s}
	e.Evaluate = e.python
	s.Denied = func(why string) { _ = e.audit("denied", why) }
	return e, nil
}

// Lock records protected file hashes. Only the human operator runs this.
func Lock(root string) error {
	return LockWithRuntimeRoot(root, root)
}

func LockWithRuntimeRoot(root, runtimeRoot string) error {
	m, err := protected.Build(root, ProtectedFiles)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(runtimeRoot, "state"), 0o700); err != nil {
		return err
	}
	return protected.Save(filepath.Join(runtimeRoot, LockFile), m)
}

func (e *Engine) verify() error {
	m, err := protected.Load(filepath.Join(e.RuntimeRoot, LockFile))
	if err != nil {
		return fmt.Errorf("protected manifest missing, run 'qaee-loop lock': %w", err)
	}
	for _, f := range ProtectedFiles {
		if !m.Contains(f) {
			return fmt.Errorf("protected manifest lacks %s", f)
		}
	}
	if bad := protected.Verify(e.Root, m); len(bad) > 0 {
		_ = e.audit("protected_changed", strings.Join(bad, ","))
		return fmt.Errorf("protected files changed: %v", bad)
	}
	return nil
}

func (e *Engine) python(ctx context.Context, active map[string]float64) (*Evaluation, error) {
	if err := e.scope.Tool("python3"); err != nil {
		return nil, err
	}
	arg, err := json.Marshal(active)
	if err != nil {
		return nil, err
	}
	spec := sandbox.Spec{Cmd: "python3", Timeout: time.Duration(e.Cfg.MaxCPUSeconds) * 2 * time.Second,
		MaxCPUSeconds: uint64(e.Cfg.MaxCPUSeconds), MaxMemBytes: uint64(e.Cfg.MaxMemoryMB) << 20, InputDir: e.Root}
	run, root := sandbox.Run, e.Root
	if sandbox.StrictAvailable() {
		run, root = sandbox.RunStrict, "/input"
	}
	spec.Args = []string{"-B", root + "/python/loop_worker.py", "--root", root, "--active", string(arg),
		"--max-candidates", strconv.Itoa(e.Cfg.MaxCandidates)}
	res, err := run(ctx, spec)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 || res.TimedOut {
		return nil, fmt.Errorf("worker failed (exit %d, timeout %v): %s", res.ExitCode, res.TimedOut, res.Stderr)
	}
	var out Evaluation
	return &out, json.Unmarshal([]byte(res.Stdout), &out)
}

func (e *Engine) write(rel string, data []byte) error {
	path, err := e.scope.Path(rel, true)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (e *Engine) writeJSON(rel string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return e.write(rel, append(data, '\n'))
}

// readJSON leaves v untouched when the file is absent and fails when it is corrupt.
func (e *Engine) readJSON(rel string, v any) error {
	path, err := e.scope.Path(rel, false)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

type auditEvent struct {
	Time   string `json:"time"`
	Event  string `json:"event"`
	Detail string `json:"detail"`
	Prev   string `json:"prev"`
	Hash   string `json:"hash"`
}

const auditKeyPath = "state/.audit.key"

func readAuditKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if !info.Mode().IsRegular() {
		return nil, errors.Join(errors.New("audit key is not a regular file"), f.Close())
	}
	data, readErr := io.ReadAll(io.LimitReader(f, 33))
	if err := errors.Join(readErr, f.Close()); err != nil {
		return nil, err
	}
	if len(data) != 32 {
		return nil, errors.New("audit key must contain exactly 32 bytes")
	}
	return data, nil
}

func auditKey(root string) ([]byte, error) {
	if env := os.Getenv("QAEE_AUDIT_KEY"); env != "" {
		if len(env) < 32 {
			return nil, errors.New("QAEE_AUDIT_KEY must contain at least 32 bytes")
		}
		return []byte(env), nil
	}
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	stateInfo, err := os.Lstat(stateDir)
	if err != nil {
		return nil, err
	}
	if stateInfo.Mode()&os.ModeSymlink != 0 || !stateInfo.IsDir() {
		return nil, errors.New("audit state directory is not a real directory")
	}
	path := filepath.Join(root, auditKeyPath)
	key, err := readAuditKey(path)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return readAuditKey(path)
	}
	if err != nil {
		return nil, err
	}
	_, writeErr := f.Write(key)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	return key, nil
}

func (a auditEvent) sum(key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(strings.Join([]string{a.Time, a.Event, a.Detail, a.Prev}, "\x00")))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyAudit checks the hash chain and returns the last hash.
func VerifyAudit(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, auditPath))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	key, err := auditKey(root)
	if err != nil {
		return "", err
	}
	prev := ""
	for i, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var a auditEvent
		if json.Unmarshal(line, &a) != nil || a.Prev != prev || a.Hash != a.sum(key) {
			return "", fmt.Errorf("audit chain broken at line %d", i+1)
		}
		prev = a.Hash
	}
	return prev, nil
}

func (e *Engine) audit(event, detail string) error {
	prev, err := VerifyAudit(e.RuntimeRoot)
	if err != nil {
		return err
	}
	a := auditEvent{Time: time.Now().UTC().Format(time.RFC3339Nano), Event: event, Detail: strings.ToValidUTF8(detail, "?"), Prev: prev}
	key, err := auditKey(e.RuntimeRoot)
	if err != nil {
		return err
	}
	a.Hash = a.sum(key)
	line, err := json.Marshal(a)
	if err != nil {
		return err
	}
	path := filepath.Join(e.RuntimeRoot, auditPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return errors.Join(err, f.Sync(), f.Close())
}

type artifact struct {
	Thresholds map[string]map[string]float64 `json:"thresholds"`
}

func (e *Engine) active() (map[string]float64, error) {
	var a artifact
	if err := e.readJSON(activePath, &a); err != nil {
		return nil, err
	}
	if c := a.Thresholds["confidence_cutoff"]; c != nil {
		return c, nil
	}
	return map[string]float64{}, nil
}

func (e *Engine) setActive(c map[string]float64) error {
	return e.writeJSON(activePath, artifact{Thresholds: map[string]map[string]float64{"confidence_cutoff": c}})
}

// apply saves the guard before switching, so a crash can never leave an unmonitored change.
func (e *Engine) apply(st *State, c Candidate, base Metrics) error {
	current, err := e.active()
	if err != nil {
		return err
	}
	if err := e.setPrevious(current); err != nil {
		return err
	}
	recall, _ := report.Rate(base.TP, base.TP+base.FN)
	precision, _ := report.Rate(base.TP, base.TP+base.FP)
	st.Guard = &guardState{ID: c.ID, Recall: recall, Precision: precision}
	if err := e.writeJSON(statePath, st); err != nil {
		return err
	}
	if err := e.audit("apply", c.ID); err != nil {
		return err
	}
	return e.setActive(c.Cutoffs)
}

func (e *Engine) setPrevious(c map[string]float64) error { return e.writeJSON(previousPath, c) }

func (e *Engine) monitor(st *State, live []Batch) (string, error) {
	var fresh promotion.Batch
	for _, b := range live {
		if st.Processed[b.Hash] {
			continue
		}
		st.Processed[b.Hash] = true
		fresh.TP, fresh.FN, fresh.FP, fresh.TN = fresh.TP+b.TP, fresh.FN+b.FN, fresh.FP+b.FP, fresh.TN+b.TN
	}
	g := st.Guard
	if g == nil {
		return "", nil
	}
	g.Seen.TP, g.Seen.FN, g.Seen.FP, g.Seen.TN = g.Seen.TP+fresh.TP, g.Seen.FN+fresh.FN, g.Seen.FP+fresh.FP, g.Seen.TN+fresh.TN
	guard, err := promotion.NewGuard(promotion.GuardConfig{
		BaselineRecall: g.Recall, BaselinePrecision: g.Precision, Window: e.Cfg.Window, HypothesisID: g.ID,
		Rollback: func() error {
			previous := map[string]float64{}
			if err := e.readJSON(previousPath, &previous); err != nil {
				return err
			}
			return e.setActive(previous)
		},
	})
	if err != nil {
		return "", err
	}
	state, err := guard.Observe(g.Seen)
	if err != nil {
		return "", err
	}
	switch state {
	case promotion.GuardRolledBack:
		st.Failed[g.ID], st.Guard = st.Cycle, nil
		return "rolled back " + g.ID, e.audit("rollback", g.ID)
	case promotion.GuardPassed:
		st.Guard = nil
		return "regression window passed for " + g.ID, e.audit("guard_passed", g.ID)
	}
	return "", nil
}

func (e *Engine) begin() (*State, func(), error) {
	if killswitch.Engaged(filepath.Join(e.RuntimeRoot, e.Cfg.KillFile)) {
		return nil, nil, errors.New("kill switch is engaged")
	}
	if err := e.verify(); err != nil {
		return nil, nil, err
	}
	if _, err := VerifyAudit(e.RuntimeRoot); err != nil {
		return nil, nil, err
	}
	lockPath, err := e.scope.Path("state/loop.lock", true)
	if err != nil {
		return nil, nil, err
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, err
	}
	// The OS releases this lock if the process dies, so a crash never blocks resume.
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, nil, errors.New("another cycle is running")
	}
	st := &State{}
	if err := e.readJSON(statePath, st); err != nil {
		lock.Close()
		return nil, nil, err
	}
	if st.Failed == nil {
		st.Failed = map[string]int{}
	}
	if st.Processed == nil {
		st.Processed = map[string]bool{}
	}
	return st, func() { lock.Close() }, nil
}

func (e *Engine) diskMB() int64 {
	var total int64
	for _, d := range []string{"artifacts", "logs", "proposals", "reports", "state"} {
		_ = filepath.WalkDir(filepath.Join(e.RuntimeRoot, d), func(_ string, entry fs.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				if info, err := entry.Info(); err == nil {
					total += info.Size()
				}
			}
			return nil
		})
	}
	return total >> 20
}

// RunCycle performs one bounded, resumable cycle and returns the report.
func (e *Engine) RunCycle(parent context.Context) (string, error) {
	st, release, err := e.begin()
	if err != nil {
		return "", err
	}
	defer release()
	ctx, cancel := killswitch.Context(parent, filepath.Join(e.RuntimeRoot, e.Cfg.KillFile))
	defer cancel()
	if day := time.Now().UTC().Format("2006-01-02"); st.Day != day {
		st.Day, st.Today = day, 0
	}
	if st.Today >= e.Cfg.MaxCyclesPerDay {
		return "", errors.New("daily cycle budget used")
	}
	if e.diskMB() >= int64(e.Cfg.MaxDiskMB) {
		return "", errors.New("disk budget exceeded")
	}
	st.Cycle++
	st.Today++
	// Persist the reservation first so a failed or killed cycle still counts against the budget.
	if err := e.writeJSON(statePath, st); err != nil {
		return "", err
	}

	active, err := e.active()
	if err != nil {
		return "", err
	}
	ev, err := e.Evaluate(ctx, active)
	if err != nil {
		return "", err
	}
	r := report.Cycle{Number: st.Cycle, Mode: e.Cfg.Mode, Cases: ev.Cases, Ungraded: ev.Ungraded, Causes: ev.Causes}
	if e.Cfg.Warning != "" {
		r.Notes = append(r.Notes, "settings invalid, fail-closed: "+e.Cfg.Warning)
	}
	for _, bad := range ev.Rejected {
		r.Notes = append(r.Notes, "rejected input "+bad)
	}
	// "off" observes only, but a previously applied change is still monitored.
	note, err := e.monitor(st, ev.Live)
	if err != nil {
		return "", err
	}
	if note != "" {
		r.Notes = append(r.Notes, note)
	}

	cfg := promotion.DefaultGateConfig()
	cfg.MinRecallGain, cfg.PrecisionFloor, cfg.MaxFPR = e.Cfg.MinRecallGain, e.Cfg.PrecisionFloor, e.Cfg.MaxFPR
	cfg.CPUBudgetSeconds, cfg.MemBudgetMB = float64(e.Cfg.MaxCPUSeconds), float64(e.Cfg.MaxMemoryMB)
	cfg = cfg.Clamp()
	applied := note != ""
	for _, c := range ev.Candidates {
		if ctx.Err() != nil {
			return "", fmt.Errorf("stopped: %w", ctx.Err())
		}
		if at, ok := st.Failed[c.ID]; ok && st.Cycle-at < e.Cfg.Cooldown {
			r.Decisions = append(r.Decisions, c.ID+": skipped (cooldown)")
			continue
		}
		gate := promotion.EvaluateGate(ev.Holdout.gate(), c.Holdout.gate(), c.RepeatRecalls, cfg)
		decision := autonomy.Decide(autonomy.Request{Mode: e.Cfg.Mode, Risk: c.Risk, GatePassed: gate.Promote})
		// One change at a time: never stack on a change that is still being monitored.
		if decision == autonomy.Apply && (applied || st.Guard != nil) {
			decision = autonomy.Propose
		}
		r.Decisions = append(r.Decisions, fmt.Sprintf("%s: %s. %s %s", c.ID, decision, c.Statement, strings.Join(gate.Reasons, "; ")))
		switch {
		case !gate.Promote:
			st.Failed[c.ID] = st.Cycle
		case decision == autonomy.Propose:
			err = e.writeJSON("proposals/loop_"+c.ID+".json", c)
		case decision == autonomy.Apply:
			err, applied = e.apply(st, c, ev.Holdout), true
		}
		if err != nil {
			return "", err
		}
	}

	recall, _ := report.Rate(ev.Holdout.TP, ev.Holdout.TP+ev.Holdout.FN)
	precision, _ := report.Rate(ev.Holdout.TP, ev.Holdout.TP+ev.Holdout.FP)
	fpr, _ := report.Rate(ev.Holdout.FP, ev.Holdout.FP+ev.Holdout.TN)
	st.History = append(st.History, report.Point{Cycle: st.Cycle, Recall: recall, Precision: precision, FPR: fpr})
	if len(st.History) > 50 {
		st.History = st.History[len(st.History)-50:]
	}
	r.History = st.History
	text := report.Markdown(r)
	if err := e.write(fmt.Sprintf("reports/cycle-%06d.md", st.Cycle), []byte(text)); err != nil {
		return "", err
	}
	if err := e.audit("cycle", fmt.Sprintf("%d data=%s", st.Cycle, ev.DataHash)); err != nil {
		return "", err
	}
	return text, e.writeJSON(statePath, st)
}

// Approve applies one proposal after re-testing it on current data.
func (e *Engine) Approve(ctx context.Context, id string) error {
	if e.Cfg.Mode == "off" {
		return errors.New("mode is off")
	}
	st, release, err := e.begin()
	if err != nil {
		return err
	}
	defer release()
	if st.Guard != nil {
		return errors.New("a change is still being monitored")
	}
	active, err := e.active()
	if err != nil {
		return err
	}
	ev, err := e.Evaluate(ctx, active)
	if err != nil {
		return err
	}
	cfg := promotion.DefaultGateConfig()
	cfg.MinRecallGain, cfg.PrecisionFloor, cfg.MaxFPR = e.Cfg.MinRecallGain, e.Cfg.PrecisionFloor, e.Cfg.MaxFPR
	for _, c := range ev.Candidates {
		if c.ID == id && promotion.EvaluateGate(ev.Holdout.gate(), c.Holdout.gate(), c.RepeatRecalls, cfg.Clamp()).Promote {
			return e.apply(st, c, ev.Holdout)
		}
	}
	return errors.New("proposal not found or no longer passes the gate")
}

// Latest returns the most recent evaluation point and data totals for the scorecard.
func (e *Engine) Latest(ctx context.Context) (report.Point, *Evaluation, error) {
	active, err := e.active()
	if err != nil {
		return report.Point{}, nil, err
	}
	ev, err := e.Evaluate(ctx, active)
	if err != nil {
		return report.Point{}, nil, err
	}
	var p report.Point
	p.Recall, _ = report.Rate(ev.Holdout.TP, ev.Holdout.TP+ev.Holdout.FN)
	p.Precision, _ = report.Rate(ev.Holdout.TP, ev.Holdout.TP+ev.Holdout.FP)
	p.FPR, _ = report.Rate(ev.Holdout.FP, ev.Holdout.FP+ev.Holdout.TN)
	return p, ev, nil
}
