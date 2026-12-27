package accesswire_test

import (
	"slices"
	"testing"

	"github.com/cplieger/go/httpwire"
)

// admittedShapes are the shape of each credential a Guard admits with no
// step-up, as the fixture stores them: alice the owner has every right, bob
// read, and a key what it and alice have.
var admittedShapes = []struct {
	cred, path string
	want       httpwire.Shape
}{
	{"admin", "/me", httpwire.Shape{Principal: httpwire.ShapeSession, Scopes: []string{rightAdmin, rightRead, rightWrite}}},
	{"admin stale", "/me", httpwire.Shape{Principal: httpwire.ShapeSession, Scopes: []string{rightAdmin, rightRead, rightWrite}}},
	{"user", "/me", httpwire.Shape{Principal: httpwire.ShapeSession, Scopes: []string{rightRead}}},
	{"user stale", "/me", httpwire.Shape{Principal: httpwire.ShapeSession, Scopes: []string{rightRead}}},
	{"key read", "/feed", httpwire.Shape{Principal: httpwire.ShapeKey, Scopes: []string{rightRead}}},
	{"key all", "/feed", httpwire.Shape{Principal: httpwire.ShapeKey, Scopes: []string{rightAdmin, rightRead, rightWrite}}},
	{"key none", "/feed", httpwire.Shape{Principal: httpwire.ShapeKey}},
}

func sameShape(a, b httpwire.Shape) bool {
	return a.Principal == b.Principal && slices.Equal(a.Scopes, b.Scopes)
}

// TestShape holds Shape to each admitted principal's kind and the
// rights that count for it, Public rows included, and a principal
// another guard built to its kind alone.
func TestShape(t *testing.T) {
	f := newFixture(t, setup{})
	for _, c := range admittedShapes {
		t.Run(c.cred, func(t *testing.T) {
			if f.do(t, c.path, credentialNamed(c.cred)); f.ran == nil {
				t.Fatalf("%s did not run as %s", c.path, c.cred)
			}
			if got := f.guard.Shape(f.ran.p); !sameShape(got, c.want) {
				t.Errorf("Shape = %+v, want %+v", got, c.want)
			}
		})
	}
	f.do(t, "/open", credentialNamed("admin"))
	if got := f.guard.Shape(f.ran.p); !sameShape(got, httpwire.Shape{Principal: httpwire.ShapeAnonymous}) {
		t.Errorf("Shape on a Public row = %+v, want anonymous", got)
	}
	if got := f.guard.Shape(httpwire.KeyPrincipal("key:other", "not this guard's")); !sameShape(got, httpwire.Shape{Principal: httpwire.ShapeKey}) {
		t.Errorf("Shape of another guard's key = %+v, want a key with no rights", got)
	}
	f.do(t, "/me", credentialNamed("admin"))
	if got := newFixture(t, setup{}).guard.Shape(f.ran.p); !sameShape(got, httpwire.Shape{Principal: httpwire.ShapeSession}) {
		t.Errorf("Shape of a session another Guard admitted = %+v, want a session with no rights", got)
	}
}

// TestShapes holds Shapes to the anonymous shape and every subset of
// the app's rights, sorted, for a session and a key: each shape Shape answers
// among them, and none twice.
func TestShapes(t *testing.T) {
	f := newFixture(t, setup{})
	got := f.guard.Shapes()
	if len(got) != 1+2*8 {
		t.Fatalf("Shapes answered %d shapes, want 17: %+v", len(got), got)
	}
	for i, s := range got {
		if !slices.IsSorted(s.Scopes) || len(slices.Compact(slices.Clone(s.Scopes))) != len(s.Scopes) {
			t.Errorf("shape %+v: rights not sorted or repeated", s)
		}
		for _, o := range got[:i] {
			if sameShape(o, s) {
				t.Errorf("shape %+v answered twice", s)
			}
		}
	}
	for _, c := range append(admittedShapes, struct {
		cred, path string
		want       httpwire.Shape
	}{"none", "/open", httpwire.Shape{Principal: httpwire.ShapeAnonymous}}) {
		if !slices.ContainsFunc(got, func(s httpwire.Shape) bool { return sameShape(s, c.want) }) {
			t.Errorf("Shapes lacks %s's shape %+v", c.cred, c.want)
		}
	}
}

// TestAdmits holds Admits to Admit over the fixture table: each admitted
// credential's shape passes exactly the rows tableWant runs it on but
// every RecentAuth row, anonymous only the Public row, and a right outside
// the app's list no row.
func TestAdmits(t *testing.T) {
	f := newFixture(t, setup{})
	col := map[string]int{}
	for i, c := range credentials {
		col[c.name] = i
	}
	anon := httpwire.Shape{Principal: httpwire.ShapeAnonymous}
	for _, rw := range rows {
		for _, c := range admittedShapes {
			want := tableWant[rw.name][col[c.cred]] == "" && rw.access.RecentAuth == 0
			if got := f.guard.Admits(c.want, rw.access); got != want {
				t.Errorf("%s: Admits(%s's shape) = %v, want %v", rw.name, c.cred, got, want)
			}
		}
		if got, want := f.guard.Admits(anon, rw.access), rw.access.Class == httpwire.Public; got != want {
			t.Errorf("%s: Admits(anonymous) = %v, want %v", rw.name, got, want)
		}
	}
	other := httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: "other"}
	for _, c := range admittedShapes {
		if f.guard.Admits(c.want, other) {
			t.Errorf("Admits(%s's shape) passes a right outside the list", c.cred)
		}
	}
}
