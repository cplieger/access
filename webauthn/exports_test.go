package webauthn_test

import (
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

// The Go Programming Language Specification, "Exported identifiers": the
// package's API is its exported package-level names and the exported methods
// of its exported types. It is closed to configuring a relying party and
// handing it to Method; Error and Unwrap on a listed error type are the error
// interface and errors.Unwrap's path, not new API.
func TestExportsAreClosed(t *testing.T) {
	t.Parallel()
	want := []string{
		"ErrIllegalRPID", "Method", "New", "OriginsError", "RPConfig",
		"RelyingParty", "RelyingParty.CheckOrigin", "RelyingParty.ID", "ValidateRPID",
	}
	got := slices.DeleteFunc(exported(t, "github.com/cplieger/access/webauthn"), func(name string) bool {
		typ, method, isMethod := strings.Cut(name, ".")
		return isMethod && (method == "Error" || method == "Unwrap") && slices.Contains(want, typ)
	})
	for _, name := range got {
		if !slices.Contains(want, name) {
			t.Errorf("exports %s, which the closed list does not name", name)
		}
	}
	for _, name := range want {
		if !slices.Contains(got, name) {
			t.Errorf("does not export %s", name)
		}
	}
}

// exported lists path's exported package-level names and, as Type.Method,
// the exported methods of each exported type's method set, read from the
// export data of its non-test files, sorted.
func exported(t *testing.T, path string) []string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".").Output()
	if err != nil {
		if exit, isExit := errors.AsType[*exec.ExitError](err); isExit {
			t.Fatalf("go list: %v\n%s", err, exit.Stderr)
		}
		t.Fatalf("go list: %v", err)
	}
	files := map[string]string{}
	for line := range strings.Lines(string(out)) {
		p, file, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		files[p] = file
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
	var names []string
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		if !obj.Exported() {
			continue
		}
		names = append(names, name)
		tn, isType := obj.(*types.TypeName)
		if !isType {
			continue
		}
		ms := types.NewMethodSet(types.NewPointer(tn.Type()))
		if types.IsInterface(tn.Type()) {
			ms = types.NewMethodSet(tn.Type())
		}
		for sel := range ms.Methods() {
			if sel.Obj().Exported() {
				names = append(names, name+"."+sel.Obj().Name())
			}
		}
	}
	slices.Sort(names)
	return names
}
