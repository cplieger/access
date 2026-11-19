package wiring_test

import (
	"errors"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// go help list, -deps: the closure is every package wiring reaches. wiring
// imports only access and the standard library, so its closure holds nothing
// root access does not already link.
func TestImportsAreAccessAndTheStandardLibrary(t *testing.T) {
	t.Parallel()
	const (
		root = "github.com/cplieger/access"
		self = root + "/internal/wiring"
	)
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{.ImportPath}}\t{{.Standard}}\t{{join .Imports \" \"}}", ".")
	out, err := cmd.Output()
	if err != nil {
		if exit, isExit := errors.AsType[*exec.ExitError](err); isExit {
			t.Fatalf("go list: %v\n%s", err, exit.Stderr)
		}
		t.Fatalf("go list: %v", err)
	}
	type pkg struct {
		imports  []string
		standard bool
	}
	pkgs := map[string]pkg{}
	for line := range strings.Lines(string(out)) {
		path, rest, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		std, imports, _ := strings.Cut(rest, "\t")
		pkgs[path] = pkg{standard: std == "true", imports: strings.Fields(imports)}
	}
	w, ok := pkgs[self]
	if !ok {
		t.Fatalf("go list -deps . holds no %s", self)
	}
	for _, imp := range w.imports {
		if imp != root && !pkgs[imp].standard {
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
		for _, imp := range pkgs[path].imports {
			walk(imp)
		}
	}
	walk(root)
	for _, path := range slices.Sorted(maps.Keys(pkgs)) {
		if path != self && !pkgs[path].standard && !linked[path] {
			t.Errorf("wiring's closure holds %s, which access does not link", path)
		}
	}
}
