package wiring_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// go help list, -deps: the closure is every package wiring reaches. wiring
// imports only access, go/sealed and the standard library, so its closure
// holds nothing that root access or go/sealed does not already link.
func TestImportsAreAccessSealedAndTheStandardLibrary(t *testing.T) {
	t.Parallel()
	const (
		root   = "github.com/cplieger/access"
		sealed = "github.com/cplieger/go/sealed/v2"
		self   = root + "/internal/wiring"
	)
	pkgs := map[string]golist.Package{}
	for _, p := range golist.Deps(t, ".") {
		pkgs[p.ImportPath] = p
	}
	w, ok := pkgs[self]
	if !ok {
		t.Fatalf("go list -deps . holds no %s", self)
	}
	for _, imp := range w.Imports {
		if imp != root && imp != sealed && !pkgs[imp].Standard {
			t.Errorf("wiring imports %s", imp)
		}
	}
	linked := map[string]bool{}
	var walk func(string)
	walk = func(path string) {
		if linked[path] {
			return
		}
		linked[path] = true
		for _, imp := range pkgs[path].Imports {
			walk(imp)
		}
	}
	walk(root)
	walk(sealed)
	for _, path := range slices.Sorted(maps.Keys(pkgs)) {
		if path != self && !pkgs[path].Standard && !linked[path] {
			t.Errorf("wiring's closure holds %s, which neither access nor go/sealed links", path)
		}
	}
}
