package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestVersionCommandDoesNotRequireDatabaseOrWorker(t *testing.T) {
	root := t.TempDir()
	o := NewOrchestrator(root, "missing-python-binary", io.Discard)
	got, err := o.ExecuteLifecycle(context.Background(), "version", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "ok" || got.Version != EngineVersion {
		t.Fatalf("unexpected version response: %+v", got)
	}
}

func TestProposalCommandRejectsMissingIdentifier(t *testing.T) {
	source, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	root := filepath.Join(repo, "src", "riftavyr_evolution")
	if err := os.MkdirAll(root, 0750); err != nil {
		t.Fatal(err)
	}
	copyTreeForIntegration(t, source, root)
	if err := os.WriteFile(filepath.Join(repo, "INSTALLATION.txt"), []byte("test installation"), 0600); err != nil {
		t.Fatal(err)
	}
	o := NewOrchestrator(root, "python3", io.Discard)
	_, err = o.ExecuteLifecycle(context.Background(), "proposal", map[string]string{})
	if err == nil || !strings.Contains(err.Error(), "--proposal-id") {
		t.Fatalf("proposal inspection without identifier should fail clearly, got %v", err)
	}
}

func TestRestoreRequiresSourceBeforeOpeningStore(t *testing.T) {
	source, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	root := filepath.Join(repo, "src", "riftavyr_evolution")
	if err := os.MkdirAll(root, 0750); err != nil {
		t.Fatal(err)
	}
	copyTreeForIntegration(t, source, root)
	if err := os.WriteFile(filepath.Join(repo, "INSTALLATION.txt"), []byte("test installation"), 0600); err != nil {
		t.Fatal(err)
	}
	o := NewOrchestrator(root, "python3", io.Discard)
	_, err = o.ExecuteLifecycle(context.Background(), "restore", map[string]string{})
	if err == nil || !strings.Contains(err.Error(), "--src") {
		t.Fatalf("restore without --src must fail clearly, got %v", err)
	}
}

func copyTreeForIntegration(t *testing.T, source, destination string) {
	t.Helper()
	skip := map[string]bool{
		".git": true, "state": true, "workspaces": true, "logs": true,
		"proposals": true, "approvals": true, "releases": true, "rollback": true,
		"candidates": true, "__pycache__": true, "bin": true,
	}
	err := filepath.Walk(source, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if info.IsDir() && skip[info.Name()] {
			return filepath.SkipDir
		}
		target := filepath.Join(destination, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0750)
		}
		if strings.HasSuffix(path, ".pyc") || strings.HasSuffix(path, ".db") {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0750); err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPhase6NormalRunExecutesStandaloneLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end worker and SQLite workflow")
	}
	source, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	root := filepath.Join(repo, "src", "riftavyr_evolution")
	if err := os.MkdirAll(root, 0750); err != nil {
		t.Fatal(err)
	}
	copyTreeForIntegration(t, source, root)
	if err := os.WriteFile(filepath.Join(repo, "INSTALLATION.txt"), []byte("test installation"), 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	o := NewOrchestrator(root, "python3", io.Discard)
	first, err := o.ExecuteLifecycle(ctx, "run", map[string]string{})
	if err != nil {
		t.Fatalf("first normal run failed: %v", err)
	}
	if first.Command != "run" || len(first.SubRuns) < 2 {
		t.Fatalf("normal run did not execute the observe/discover lifecycle: %+v", first)
	}
	// A second independent controller instance proves that durable state is
	// consumed after a full process/controller restart.
	secondController := NewOrchestrator(root, "python3", io.Discard)
	second, err := secondController.ExecuteLifecycle(ctx, "run", map[string]string{})
	if err != nil {
		t.Fatalf("second normal run failed: %v", err)
	}
	if len(second.SubRuns) < 2 {
		t.Fatalf("second run did not execute lifecycle: %+v", second)
	}
	firstObserved := first.SubRuns[0].CrossRunSummary
	secondObserved := second.SubRuns[0].CrossRunSummary
	if firstObserved == nil || secondObserved == nil || secondObserved.TotalRuns <= firstObserved.TotalRuns {
		t.Fatalf("cross-run knowledge did not survive controller restart: first=%+v second=%+v", firstObserved, secondObserved)
	}
}

func TestLinuxProcessPerformanceMetricsAreAvailable(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process I/O and RSS metrics use Linux /proc")
	}
	if _, ok := processCPUSeconds(); !ok {
		t.Fatal("Go process CPU metric unavailable")
	}
	if _, _, ok := processIOBytes(); !ok {
		t.Fatal("Linux process I/O metrics unavailable")
	}
	if _, _, ok := processRSSBytes(); !ok {
		t.Fatal("Linux process RSS metrics unavailable")
	}
}

func TestPhase6StandaloneArchiveFindsPackagedInstallationInstructions(t *testing.T) {
	root := setupTestProject(t)
	repoRoot := filepath.Dir(filepath.Dir(root))
	if err := os.Remove(filepath.Join(repoRoot, "INSTALLATION.txt")); err != nil {
		t.Fatalf("remove repository-level installation file: %v", err)
	}

	if err := os.WriteFile(filepath.Join(root, "INSTALLATION.txt"), []byte("standalone package instructions\\n"), 0600); err != nil {
		t.Fatalf("write packaged installation file: %v", err)
	}
	controller := NewOrchestrator(root, "python3", io.Discard)
	if err := controller.VerifyLayout(); err != nil {
		t.Fatalf("standalone archive layout should validate using its packaged installation file: %v", err)
	}
}

func TestVerifyLayoutRejectsStaticAnalyzerImports(t *testing.T) {
	root := setupTestProject(t)
	source := []byte("from security_analyzer.ai import gateway\n")
	path := filepath.Join(root, "python", "forbidden_import.py")
	if err := os.WriteFile(path, source, 0600); err != nil {
		t.Fatalf("write forbidden import: %v", err)
	}

	err := NewOrchestrator(root, "python3", io.Discard).VerifyLayout()
	if err == nil || !strings.Contains(err.Error(), "statically imports") {
		t.Fatalf("expected static analyzer import to be rejected, got %v", err)
	}
}
