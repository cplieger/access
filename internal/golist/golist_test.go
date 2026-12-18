package golist_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// go help list, -deps and Package: the closure holds the matched package
// with its module, directory, non-test files and direct imports, and the
// standard library marked as such with no module.
func TestDeps(t *testing.T) {
	t.Parallel()
	const self = "github.com/cplieger/access/internal/golist"
	pkgs := map[string]golist.Package{}
	for _, p := range golist.Deps(t, ".") {
		pkgs[p.ImportPath] = p
	}
	got, ok := pkgs[self]
	if !ok {
		t.Fatalf("Deps(.) holds no %s", self)
	}
	if got.Module != "github.com/cplieger/access" || got.Standard {
		t.Errorf("%s: module %q, standard %v; want github.com/cplieger/access, false", self, got.Module, got.Standard)
	}
	if !slices.Contains(got.Imports, "go/types") {
		t.Errorf("%s imports %v, want go/types among them", self, got.Imports)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	isTest := func(name string) bool { return strings.HasSuffix(name, "_test.go") }
	if got.Dir != wd || !slices.Contains(got.GoFiles, "golist.go") || slices.ContainsFunc(got.GoFiles, isTest) {
		t.Errorf("%s: dir %q, files %v; want %q and golist.go with no test file", self, got.Dir, got.GoFiles, wd)
	}
	if std := pkgs["go/types"]; !std.Standard || std.Module != "" {
		t.Errorf("go/types: module %q, standard %v; want none, true", std.Module, std.Standard)
	}
}

// The Go Programming Language Specification, "Exported identifiers" and
// "Method sets": the package-level exported names, then each exported
// type's exported methods.
func TestExported(t *testing.T) {
	t.Parallel()
	got := golist.Exported(t, "github.com/cplieger/access/internal/golist")
	if want := []string{"Deps", "Exported", "Importer", "Package", "RootModules", "Types", "Within"}; !slices.Equal(got, want) {
		t.Errorf("Exported = %v, want %v", got, want)
	}
}

// go help list, -export: Importer reads each listed package from the
// compiler's export data and refuses a package the listing does not hold.
func TestImporter(t *testing.T) {
	t.Parallel()
	imp := golist.Importer(golist.Deps(t, "go/constant"))
	if pkg, err := imp.Import("go/constant"); err != nil || pkg.Scope().Lookup("StringVal") == nil {
		t.Errorf("Import(go/constant) = %v, %v; want the package holding StringVal", pkg, err)
	}
	if _, err := imp.Import("go/types"); err == nil {
		t.Error("Import(go/types) answers no error; want a refusal, since go/constant's closure does not hold it")
	}
}

// go help list, -export: Types reads the compiler's export data for any
// package of the pattern's closure, the pattern's own and its imports.
func TestTypes(t *testing.T) {
	t.Parallel()
	for path, name := range map[string]string{"github.com/cplieger/access/internal/golist": "Types", "go/types": "Package"} {
		pkg := golist.Types(t, ".", path)
		if pkg.Path() != path || pkg.Scope().Lookup(name) == nil {
			t.Errorf("Types(., %s) answers %s, which must be %s and hold %s", path, pkg.Path(), path, name)
		}
	}
}

// go help packages, "Import path syntax": a path's subtree is the paths
// below it, slash-separated.
func TestWithin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		path string
		want bool
	}{
		{path: "example.com/a", want: true},
		{path: "example.com/a/b/c", want: true},
		{path: "example.com/ab"},
		{path: "example.com"},
	} {
		if got := golist.Within(tc.path, "example.com/a"); got != tc.want {
			t.Errorf("Within(%q, example.com/a) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
