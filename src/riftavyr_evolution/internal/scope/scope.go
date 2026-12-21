// Package scope limits which files and tools the controller may touch.
package scope

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Scope struct {
	root      string
	dirs      []string
	tools     map[string]bool
	protected map[string]bool
	Denied    func(string)
}

func New(root string, dirs, tools, protected []string) (*Scope, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return nil, err
	}
	s := &Scope{root: abs, tools: map[string]bool{}, protected: map[string]bool{}}
	for _, d := range dirs {
		s.dirs = append(s.dirs, filepath.Join(abs, d))
	}
	for _, t := range tools {
		s.tools[t] = true
	}
	for _, p := range protected {
		s.protected[filepath.Join(abs, p)] = true
	}
	return s, nil
}

func (s *Scope) deny(why string) error {
	if s.Denied != nil {
		s.Denied(why)
	}
	return errors.New("scope: " + why)
}

// resolve follows symlinks of the longest existing prefix.
func resolve(path string) (string, error) {
	rest := ""
	for {
		if _, err := os.Lstat(path); err == nil {
			real, err := filepath.EvalSymlinks(path)
			if err != nil {
				return "", err
			}
			return filepath.Join(real, rest), nil
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", errors.New("unresolvable path")
		}
		rest = filepath.Join(filepath.Base(path), rest)
		path = parent
	}
}

// Path returns the real absolute path for a root-relative name, or an error.
func (s *Scope) Path(rel string, write bool) (string, error) {
	if filepath.IsAbs(rel) {
		return "", s.deny("absolute path " + rel)
	}
	real, err := resolve(filepath.Join(s.root, rel))
	if err != nil {
		return "", s.deny(err.Error())
	}
	if write && s.protected[real] {
		return "", s.deny("protected file " + rel)
	}
	for _, d := range s.dirs {
		if real == d || strings.HasPrefix(real, d+string(filepath.Separator)) {
			return real, nil
		}
	}
	return "", s.deny(fmt.Sprintf("%s is outside allowed_directories", rel))
}

func (s *Scope) Tool(name string) error {
	if !s.tools[name] {
		return s.deny("tool not allowed: " + name)
	}
	return nil
}
