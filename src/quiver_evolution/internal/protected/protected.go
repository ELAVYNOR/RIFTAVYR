// Package protected keeps a hash manifest of files the evolution engine should not change.
package protected

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type Manifest map[string]string

func hashFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Build records the current hash of each file.
func Build(root string, files []string) (Manifest, error) {
	manifest := Manifest{}
	for _, file := range files {
		sum, err := hashFile(filepath.Join(root, file))
		if err != nil {
			return nil, fmt.Errorf("hash %s: %w", file, err)
		}
		manifest[filepath.ToSlash(filepath.Clean(file))] = sum
	}
	return manifest, nil
}

// Verify returns the files that changed or disappeared.
func Verify(root string, manifest Manifest) []string {
	var invalid []string
	for file, expected := range manifest {
		actual, err := hashFile(filepath.Join(root, file))
		if err != nil || actual != expected {
			invalid = append(invalid, file)
		}
	}
	sort.Strings(invalid)
	return invalid
}

func (manifest Manifest) Contains(path string) bool {
	_, ok := manifest[filepath.ToSlash(filepath.Clean(path))]
	return ok
}

func Save(path string, manifest Manifest) error {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func Load(path string) (Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	manifest := Manifest{}
	return manifest, json.Unmarshal(data, &manifest)
}
