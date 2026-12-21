// Command qaee-index parses every Go file under a root with go/ast.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var skipDirs = map[string]bool{"__pycache__": true, ".git": true, "state": true, "logs": true, "workspaces": true, "releases": true, "candidates": true, "benchmarks": true, "node_modules": true, "bin": true}

type symbol struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Line    int    `json:"line"`
	EndLine int    `json:"end_line"`
}

type fileInfo struct {
	Language    string              `json:"language"`
	Symbols     []symbol            `json:"symbols"`
	Imports     []string            `json:"imports"`
	Calls       map[string][]string `json:"calls"`
	ModuleCalls []string            `json:"module_calls"`
	SyntaxError string              `json:"syntax_error"`
}

func receiverName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return receiverName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return receiverName(t.X)
	}
	return ""
}

func calleeName(expr ast.Expr) string {
	switch f := expr.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func parseFile(fset *token.FileSet, path string) fileInfo {
	info := fileInfo{Language: "go", Symbols: []symbol{}, Imports: []string{}, Calls: map[string][]string{}, ModuleCalls: []string{}}
	file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		info.SyntaxError = err.Error()
		return info
	}
	for _, imp := range file.Imports {
		info.Imports = append(info.Imports, strings.Trim(imp.Path.Value, "\""))
	}
	all := map[string]bool{}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name, kind := d.Name.Name, "function"
			if d.Recv != nil && len(d.Recv.List) > 0 {
				name, kind = receiverName(d.Recv.List[0].Type)+"."+d.Name.Name, "method"
			}
			info.Symbols = append(info.Symbols, symbol{name, kind, fset.Position(d.Pos()).Line, fset.Position(d.End()).Line})
			called := map[string]bool{}
			if d.Body != nil {
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						if c := calleeName(call.Fun); c != "" {
							called[c], all[c] = true, true
						}
					}
					return true
				})
			}
			list := make([]string, 0, len(called))
			for c := range called {
				list = append(list, c)
			}
			sort.Strings(list)
			info.Calls[name] = list
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					kind := "type"
					switch ts.Type.(type) {
					case *ast.StructType:
						kind = "struct"
					case *ast.InterfaceType:
						kind = "interface"
					}
					info.Symbols = append(info.Symbols, symbol{ts.Name.Name, kind, fset.Position(ts.Pos()).Line, fset.Position(ts.End()).Line})
				}
			}
		}
	}
	for c := range all {
		info.ModuleCalls = append(info.ModuleCalls, c)
	}
	sort.Strings(info.ModuleCalls)
	sort.Strings(info.Imports)
	return info
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: qaee-index <root>")
		os.Exit(2)
	}
	root, err := filepath.Abs(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fset := token.NewFileSet()
	out := map[string]fileInfo{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		out[filepath.ToSlash(rel)] = parseFile(fset, path)
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		os.Exit(1)
	}
}
