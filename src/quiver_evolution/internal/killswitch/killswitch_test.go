package killswitch

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestStops(t *testing.T) {
	p := filepath.Join(t.TempDir(), "KILL")
	ctx, cancel := Context(context.Background(), p)
	defer cancel()
	if err := Engage(p); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("not stopped")
	}
	if Clear(p); Engaged(p) {
		t.Fatal("not cleared")
	}
}
