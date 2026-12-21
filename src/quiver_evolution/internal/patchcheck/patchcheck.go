// Package patchcheck applies simple static checks to a structured patch before it is tested.
package patchcheck

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

type Patch struct {
	File    string `json:"file"`
	Find    string `json:"find"`
	Replace string `json:"replace"`
}

type Config struct {
	AllowedFiles    []string
	ProtectedFiles  []string
	MaxReplaceBytes int
	Forbidden       []*regexp.Regexp
}

func DefaultConfig() Config {
	patterns := []string{
		`\bsocket\b`, `\burllib\b`, `\brequests\b`, `\bsubprocess\b`, `os\.system`,
		`\beval\(`, `\bexec\(`, `os\.remove`, `shutil\.rmtree`, `os\.environ`, `\b__import__\b`,
		`\bimportlib\b`, `\bfrom\s+os\b`, `\bos\.popen\b`, `\.unlink\(`, `\bopen\(`, `\bpathlib\b`, `\bctypes\b`,
	}
	var forbidden []*regexp.Regexp
	for _, pattern := range patterns {
		forbidden = append(forbidden, regexp.MustCompile(pattern))
	}
	return Config{MaxReplaceBytes: 4096, Forbidden: forbidden}
}

// Check returns every violation found. An empty slice means the patch is acceptable.
func Check(p Patch, cfg Config) []string {
	var violations []string
	clean := filepath.ToSlash(filepath.Clean(p.File))
	if p.File == "" || strings.HasPrefix(clean, "../") || filepath.IsAbs(p.File) {
		violations = append(violations, "file path escapes the working area")
	}
	for _, file := range cfg.ProtectedFiles {
		if clean == filepath.ToSlash(filepath.Clean(file)) {
			violations = append(violations, "file is protected: "+file)
		}
	}
	if len(cfg.AllowedFiles) > 0 {
		allowed := false
		for _, file := range cfg.AllowedFiles {
			if clean == filepath.ToSlash(filepath.Clean(file)) {
				allowed = true
			}
		}
		if !allowed {
			violations = append(violations, "file is not on the allowlist")
		}
	}
	if cfg.MaxReplaceBytes > 0 && len(p.Replace) > cfg.MaxReplaceBytes {
		violations = append(violations, fmt.Sprintf("replacement larger than %d bytes", cfg.MaxReplaceBytes))
	}
	for _, pattern := range cfg.Forbidden {
		if pattern.MatchString(p.Replace) && !pattern.MatchString(p.Find) {
			violations = append(violations, "forbidden construct: "+pattern.String())
		}
	}
	if strings.Count(p.Replace, "def test_") < strings.Count(p.Find, "def test_") {
		violations = append(violations, "patch reduces the number of tests")
	}
	return violations
}
