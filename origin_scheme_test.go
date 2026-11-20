package access_test

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// RFC 3986 §3.1 makes a scheme case-insensitive and RFC 6454 §6.2 lowers it
// in an origin's serialization, so a check on an origin's scheme reads
// Origin.Scheme() from the parsed value, never the scheme from text. No
// non-test file of the module, testdata programs included, does.
func TestNoCodeReadsTheSchemeFromText(t *testing.T) {
	t.Parallel()
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	patterns, err := moduleDirs(root)
	if err != nil {
		t.Fatal(err)
	}
	pkgs := golist.Deps(t, patterns...)
	imp := golist.Importer(pkgs)
	checked := 0
	for _, p := range pkgs {
		rel, err := filepath.Rel(root, p.Dir)
		if p.Standard || err != nil || !filepath.IsLocal(rel) {
			continue
		}
		fset := token.NewFileSet()
		var files []*ast.File
		for _, name := range p.GoFiles {
			f, err := parser.ParseFile(fset, filepath.Join(rel, name), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}}
		if _, err := (&types.Config{Importer: imp}).Check(p.ImportPath, fset, files, info); err != nil {
			t.Fatal(err)
		}
		for _, r := range schemeReads(fset, info, files) {
			t.Errorf("%s: %s; read Origin.Scheme() instead", r.pos, r.what)
		}
		checked += len(files)
	}
	if checked == 0 {
		t.Fatalf("checked no file of %v", patterns)
	}
}

const schemeFixture = `package fixture

import (
	"bytes"
	"fmt"
	"strings"
	str "strings"
)

const httpsPrefix = "https://"

func forms(s, scheme string, b []byte) {
	_ = strings.HasPrefix(s, "https://") // reported
	_ = strings.HasSuffix(s, "http://") // reported
	_, _ = strings.CutPrefix(s, "https://") // reported
	_ = strings.TrimPrefix(s, "http://") // reported
	_ = strings.Contains(s, "https://") // reported
	_ = strings.Index(s, "http://") // reported
	_ = strings.HasPrefix(s, "https://app.example") // reported
	_ = strings.EqualFold(s, "HTTPS://") // reported
	_ = str.HasPrefix(s, "http://") // reported
	_ = strings.HasPrefix(s, httpsPrefix) // reported
	_ = strings.HasPrefix(s, "https:"+"//") // reported
	_ = bytes.HasPrefix(b, []byte("https://")) // reported
	_ = s == "https://" // reported
	_ = "http://" != s // reported
	_ = s[:8] == "HTTPS://" // reported
	switch s {
	case "http://": // reported
	}
	_ = scheme == "https"
	_ = s == "https://app.example"
	_ = "https://" + s
	_ = fmt.Sprintf("https://%s", s)
	_ = strings.Join([]string{"https://", s}, "")
	var sb strings.Builder
	sb.WriteString("https://")
}
`

// RFC 3986 §3.1: each way a scheme is read from text is reported, its case
// folded or not, through a constant or an import name; building a URL, a
// whole-value comparison and a comparison of Origin.Scheme() are not.
func TestSchemeReadsReportEachForm(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "fixture.go", schemeFixture, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: golist.Importer(golist.Deps(t, "bytes", "fmt", "strings"))}
	if _, err := conf.Check("example.com/fixture", fset, []*ast.File{f}, info); err != nil {
		t.Fatal(err)
	}
	var want, got []int
	for i, line := range strings.Split(schemeFixture, "\n") {
		if strings.HasSuffix(line, "// reported") {
			want = append(want, i+1)
		}
	}
	for _, r := range schemeReads(fset, info, []*ast.File{f}) {
		got = append(got, r.pos.Line)
	}
	for _, line := range want {
		if !slices.Contains(got, line) {
			t.Errorf("line %d is not reported", line)
		}
	}
	for _, line := range got {
		if !slices.Contains(want, line) {
			t.Errorf("line %d is reported", line)
		}
	}
}

// go help packages: the directories ./... matches, with testdata entered,
// that hold a non-test .go file the go tool reads. ./... matches no
// directory named vendor, none whose name begins with "." or "_" and none
// holding its own go.mod, and the go tool ignores a file whose name begins
// with "." or "_".
func TestModuleDirs(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, name := range []string{
		"go.mod", "a.go", "pkg/b.go", "pkg/testdata/prog/main.go", "onlytests/c_test.go",
		"_skip/d.go", ".hidden/e.go", "vendor/x/f.go", "nested/go.mod", "nested/g.go", "docs/README.md",
		"onlyignored/_h.go", "onlyignored/.i.go",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := moduleDirs(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".", "./pkg", "./pkg/testdata/prog"}; !slices.Equal(got, want) {
		t.Errorf("moduleDirs = %v, want %v", got, want)
	}
}

// schemeRead is one place a file reads a scheme from text.
type schemeRead struct {
	what string
	pos  token.Position
}

var schemes = []string{"http://", "https://"}

// schemeReads reports each read of a scheme from text in the checked files:
// a constant that begins with a scheme, in any case, handed to a strings or
// bytes function, and an ==, != or switch case against a scheme alone. A
// comparison with a whole URL compares values, not schemes.
func schemeReads(fset *token.FileSet, info *types.Info, files []*ast.File) []schemeRead {
	var out []schemeRead
	report := func(n ast.Node, what string) {
		out = append(out, schemeRead{what: what, pos: fset.Position(n.Pos())})
	}
	isScheme := func(e ast.Expr) (string, bool) {
		s, ok := constantString(info, e)
		return s, ok && slices.ContainsFunc(schemes, func(p string) bool { return strings.EqualFold(s, p) })
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				fn := textFunc(info, n)
				for _, arg := range n.Args {
					if s, ok := constantString(info, arg); ok && fn != "" && schemeLed(s) {
						report(n, fmt.Sprintf("%s is handed %q", fn, s))
					}
				}
			case *ast.BinaryExpr:
				for _, side := range []ast.Expr{n.X, n.Y} {
					if s, ok := isScheme(side); ok && (n.Op == token.EQL || n.Op == token.NEQ) {
						report(n, fmt.Sprintf("%s %q", n.Op, s))
					}
				}
			case *ast.SwitchStmt:
				for _, clause := range n.Body.List {
					for _, e := range clause.(*ast.CaseClause).List {
						if s, ok := isScheme(e); ok && n.Tag != nil {
							report(e, fmt.Sprintf("case %q", s))
						}
					}
				}
			}
			return true
		})
	}
	return out
}

// constantString answers e's value when it is a string constant, looking
// through a conversion such as []byte("https://").
func constantString(info *types.Info, e ast.Expr) (string, bool) {
	if call, ok := ast.Unparen(e).(*ast.CallExpr); ok && len(call.Args) == 1 && info.Types[call.Fun].IsType() {
		e = call.Args[0]
	}
	v := info.Types[e].Value
	if v == nil || v.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(v), true
}

func schemeLed(s string) bool {
	return slices.ContainsFunc(schemes, func(p string) bool {
		return len(s) >= len(p) && strings.EqualFold(s[:len(p)], p)
	})
}

// textFunc answers "strings.Name" or "bytes.Name" when call calls a function
// of either package, and "" otherwise.
func textFunc(info *types.Info, call *ast.CallExpr) string {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Signature().Recv() != nil {
		return ""
	}
	if path := fn.Pkg().Path(); path == "strings" || path == "bytes" {
		return path + "." + fn.Name()
	}
	return ""
}

// moduleDirs answers, as go patterns and sorted, each directory under root
// that holds a non-test .go file and that ./... matches or would match but
// for a testdata directory on its path (go help packages).
func moduleDirs(root string) ([]string, error) {
	var dirs []string
	ignored := func(name string) bool { return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") }
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case path == root:
			return nil
		case d.IsDir():
			if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil || d.Name() == "vendor" || ignored(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		case !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") || ignored(d.Name()):
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		pattern := "./" + filepath.ToSlash(rel)
		if rel == "." {
			pattern = "."
		}
		if !slices.Contains(dirs, pattern) {
			dirs = append(dirs, pattern)
		}
		return nil
	})
	slices.Sort(dirs)
	return dirs, err
}
