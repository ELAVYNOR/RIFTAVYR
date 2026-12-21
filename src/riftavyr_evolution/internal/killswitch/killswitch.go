// Package killswitch is a file based stop control with no other dependencies.
package killswitch

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Engaged fails closed: if the file state cannot be determined, the switch counts as engaged.
func Engaged(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

func Engage(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte("stopped\n"), 0o600)
}

// Clear is for the human operator only; the loop never calls it.
func Clear(path string) error { return os.Remove(path) }

// Context is cancelled shortly after the switch is engaged.
func Context(parent context.Context, path string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	if Engaged(path) {
		cancel()
		return ctx, cancel
	}
	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if Engaged(path) {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}
