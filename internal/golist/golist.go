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

// RootModules are the modules root access links, which every package of
// the module may link: the one list every closure test reads, so a new
// dependency of the root is added once.
var RootModules = []string{"github.com/cplieger/go/errcode", "github.com/cplieger/go/jsonx/v2", "golang.org/x/crypto", "golang.org/x/sync", "golang.org/x/sys", "golang.org/x/text"}

// Within reports whether path is root or a package below it.
func Within(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

// Package is one package of a closure as go list reports it.
type Package struct {
	ImportPath string
	Module     string // the module's path; empty for the standard library
	Dir        string
	export     string
	GoFiles    []string // the non-test files the build compiles, named within Dir
	Imports    []string
	Standard   bool
}

// Deps answers the non-test import closure of each pattern, the matched
// packages included (go help list, -deps). It compiles every package, so a
// pattern that no longer builds fails t.
func Deps(t testing.TB, patterns ...string) []Package {
	t.Helper()
	args := append([]string{"list", "-deps", "-export", "-json=ImportPath,Module,Dir,GoFiles,Imports,Standard,Export"}, patterns...)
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
			Dir        string
			Export     string
			GoFiles    []string
			Imports    []string
			Standard   bool
		}
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("go list -json: %v", err)
		}
		pkg := Package{ImportPath: p.ImportPath, Dir: p.Dir, GoFiles: p.GoFiles, Imports: p.Imports, Standard: p.Standard, export: p.Export}
		if p.Module != nil {
			pkg.Module = p.Module.Path
		}
		pkgs = append(pkgs, pkg)
	}
	return pkgs
}

// Importer answers a types.Importer over the export data of pkgs, as Deps
// listed them; it refuses any other package.
func Importer(pkgs []Package) types.Importer {
	files := map[string]string{}
	for _, p := range pkgs {
		files[p.ImportPath] = p.export
	}
	return importer.ForCompiler(token.NewFileSet(), "gc", func(p string) (io.ReadCloser, error) {
		if files[p] == "" {
			return nil, fmt.Errorf("no export data for %s", p)
		}
		return os.Open(files[p])
	})
}

// Types answers path's package as the compiler exported it from its non-test
// files. path must be in pattern's closure.
func Types(t testing.TB, pattern, path string) *types.Package {
	t.Helper()
	pkg, err := Importer(Deps(t, pattern)).Import(path)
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
