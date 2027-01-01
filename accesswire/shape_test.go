package accesswire_test

import (
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/go/httpwire"
)

// admittedShapes are the shape of each credential a Guard admits with no
// step-up, as the fixture stores them: alice the owner has every right, bob
// read, and a key what it and alice have.
var admittedShapes = []struct {
	cred, path string
	want       httpwire.Shape
}{
	{"admin", "/me", httpwire.Shape{Principal: httpwire.ShapeSession, Scopes: []string{rightAdmin, access.RightBackups, access.RightOwner, rightRead, access.RightSignIn, rightWrite}}},
	{"admin stale", "/me", httpwire.Shape{Principal: httpwire.ShapeSession, Scopes: []string{rightAdmin, access.RightBackups, access.RightOwner, rightRead, access.RightSignIn, rightWrite}}},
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
