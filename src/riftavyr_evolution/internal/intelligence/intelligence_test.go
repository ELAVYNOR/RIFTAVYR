package intelligence

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func root(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestRejectsUnknownCommand(t *testing.T) {
	r := Runner{Root: root(t), PythonBin: "python3"}
	if _, err := r.Run(context.Background(), "rm-rf", "", "", nil, time.Second); err == nil {
		t.Fatal("expected error for unsupported command")
	}
}

func TestIndexCommandProducesGraph(t *testing.T) {
	r := Runner{Root: root(t), PythonBin: "python3"}
	res, err := r.Run(context.Background(), "index", "", "", nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if files, _ := res["files"].(float64); files < 10 {
		t.Fatalf("expected an index of the tree, got %v files", res["files"])
	}
}
