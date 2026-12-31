package wiring_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// go help list, -deps: the closure is every package wiring reaches. wiring
// imports only access, the origins of core and the standard library, so its closure
// holds nothing else that root access does not already link.
func TestImportsAreAccessAndTheStandardLibrary(t *testing.T) {
	t.Parallel()
	const (
		root = "github.com/cplieger/access"
		self = root + "/internal/wiring"
		urls = "github.com/cplieger/go/core/urlform"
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
		if imp != root && imp != urls && !pkgs[imp].Standard {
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
	for _, path := range slices.Sorted(maps.Keys(pkgs)) {
		if path != self && path != urls && !pkgs[path].Standard && !linked[path] {
			t.Errorf("wiring's closure holds %s, which access does not link", path)
		}
	}
}
