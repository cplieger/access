// Package golist reads go list for access's tests: a pattern's import
// closure, and a package's types and exported API from the export data the
// go command builds. Import it only from access's _test.go files.
package golist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// Within reports whether path is root or a package below it.
func Within(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

// Package is one package of a closure as go list reports it.
type Package struct {
	ImportPath string
	Module     string // the module's path; empty for the standard library
	export     string
	Imports    []string
	Standard   bool
}

// Deps answers the non-test import closure of each pattern, the matched
// packages included (go help list, -deps). It compiles every package, so a
// pattern that no longer builds fails t.
func Deps(t testing.TB, patterns ...string) []Package {
	t.Helper()
	args := append([]string{"list", "-deps", "-export", "-json=ImportPath,Module,Imports,Standard,Export"}, patterns...)
	cmd := exec.CommandContext(t.Context(), "go", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if _, isExit := errors.AsType[*exec.ExitError](err); isExit {
			t.Fatalf("go %v: %v\n%s", args, err, stderr.String())
		}
		t.Fatalf("go %v: %v", args, err)
	}
	var pkgs []Package
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var p struct {
			Module     *struct{ Path string }
			ImportPath string
			Export     string
			Imports    []string
			Standard   bool
		}
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("go list -json: %v", err)
		}
		pkg := Package{ImportPath: p.ImportPath, Imports: p.Imports, Standard: p.Standard, export: p.Export}
		if p.Module != nil {
			pkg.Module = p.Module.Path
		}
		pkgs = append(pkgs, pkg)
	}
	return pkgs
}

// Types answers path's package as the compiler exported it from its non-test
// files. path must be in pattern's closure.
func Types(t testing.TB, pattern, path string) *types.Package {
	t.Helper()
	files := map[string]string{}
	for _, p := range Deps(t, pattern) {
		files[p.ImportPath] = p.export
	}
	imp := importer.ForCompiler(token.NewFileSet(), "gc", func(p string) (io.ReadCloser, error) {
		if files[p] == "" {
			return nil, fmt.Errorf("no export data for %s", p)
		}
		return os.Open(files[p])
	})
	pkg, err := imp.Import(path)
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

// Exported answers path's exported package-level names and, as
// Type.Method, the exported methods of each exported type's method set,
// read from the export data of its non-test files, sorted. path must be in
// the current directory's closure.
func Exported(t testing.TB, path string) []string {
	t.Helper()
	pkg := Types(t, ".", path)
	var names []string
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		if !obj.Exported() {
			continue
		}
		names = append(names, name)
		if tn, isType := obj.(*types.TypeName); isType {
			names = append(names, methods(tn)...)
		}
	}
	slices.Sort(names)
	return names
}

// methods lists tn's exported methods as Type.Method: those of *T, whose
// method set holds T's, or of the interface itself.
func methods(tn *types.TypeName) []string {
	ms := types.NewMethodSet(types.NewPointer(tn.Type()))
	if types.IsInterface(tn.Type()) {
		ms = types.NewMethodSet(tn.Type())
	}
	var out []string
	for sel := range ms.Methods() {
		if sel.Obj().Exported() {
			out = append(out, tn.Name()+"."+sel.Obj().Name())
		}
	}
	return out
}
