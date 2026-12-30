package accesshttp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// TestSetsSession: a route's SetsSession is set exactly where its handler
// can reach setSession or clearSession, the two functions that write the
// session cookie.
func TestSetsSession(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string][]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					calls[fn.Name.Name] = append(calls[fn.Name.Name], n.Sel.Name)
				case *ast.Ident:
					calls[fn.Name.Name] = append(calls[fn.Name.Name], n.Name)
				}
				return true
			})
		}
	}
	reaches := map[string]bool{"setSessionCookie": true, "clearSession": true}
	for grew := true; grew; {
		grew = false
		for fn, called := range calls {
			for _, c := range called {
				if !reaches[fn] && reaches[c] && calls[c] != nil {
					reaches[fn], grew = true, true
				}
			}
		}
	}
	seen := 0
	for i := range specs {
		s := &specs[i]
		name := runtime.FuncForPC(reflect.ValueOf(s.serve).Pointer()).Name()
		name = name[strings.LastIndex(name, ".")+1:]
		if calls[name] == nil {
			t.Errorf("%s: its handler %s is no function of this package", s.name, name)
		}
		if s.setsSession != reaches[name] {
			t.Errorf("%s: setsSession = %t, but its handler %s can write the session cookie: %t", s.name, s.setsSession, name, reaches[name])
		}
		if reaches[name] {
			seen++
		}
	}
	if seen < 10 {
		t.Errorf("%d routes write the session cookie, want the sign-ins, the step-ups and the sign-out", seen)
	}
}
