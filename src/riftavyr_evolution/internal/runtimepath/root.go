package runtimepath

import (
	"errors"
	"os"
	"path/filepath"
)

func Root(raw string) (string, error) {
	path, base, err := projectRoot(raw)
	if err != nil {
		return "", err
	}
	if base != "" {
		return filepath.Join(base, "QR upgradation"), nil
	}
	return path, nil
}

func Source(raw string) (string, error) {
	path, base, err := projectRoot(raw)
	if err != nil {
		return "", err
	}
	if base != "" {
		return filepath.Join(base, "src", "riftavyr_evolution"), nil
	}
	return path, nil
}

func projectRoot(raw string) (string, string, error) {
	path, err := filepath.Abs(raw)
	if err != nil {
		return "", "", err
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", "", errors.New("linked Evolution root")
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	for base := path; ; base = filepath.Dir(base) {
		src := filepath.Join(base, "src", "riftavyr_evolution")
		dst := filepath.Join(base, "QR upgradation")
		if path == base || path == src || path == dst {
			cfg, a := os.Stat(filepath.Join(base, "pyproject.toml"))
			dir, b := os.Stat(src)
			if a == nil && b == nil && cfg.Mode().IsRegular() && dir.IsDir() {
				if file, e := os.Lstat(dst); e == nil && (!file.IsDir() || file.Mode()&os.ModeSymlink != 0) {
					return "", "", errors.New("invalid Evolution output")
				} else if e != nil && !os.IsNotExist(e) {
					return "", "", e
				}
				return path, base, nil
			}
		}
		if base == filepath.Dir(base) {
			break
		}
	}
	return path, "", nil
}
