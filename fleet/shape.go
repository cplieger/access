package fleet

import (
	"slices"

	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/httpwire"
)

// maxScopes bounds Config.Scopes, since Shapes answers every subset of it
// for each of a session and a key: 2^n shapes each.
const maxScopes = 12

var _ httpwire.ShapeGuard = (*Guard)(nil)

// Shape is the shape of p, a principal this Guard admitted: its kind and
// the Config.Scopes Allow passes for it, sorted. Anonymous and a principal
// another guard built have their kind and no scopes. The bypass, a
// development hook, has a session's shape though no Session row admits
// it, since httpwire names no third kind.
func (g *Guard) Shape(p httpwire.Principal) httpwire.Shape {
	x, ok := p.Ext().(ext)
	if !ok {
		return httpwire.Shape{Principal: p.Kind()}
	}
	var scopes []string
	for _, s := range g.scopes {
		if g.allow(x.p, s) {
			scopes = append(scopes, s)
		}
	}
	return httpwire.Shape{Principal: p.Kind(), Scopes: scopes}
}

// Shapes are the anonymous shape and, for each of a session and a key,
// one shape per subset of Config.Scopes, since Allow may pass any of them.
func (g *Guard) Shapes() []httpwire.Shape {
	n := len(g.scopes)
	out := make([]httpwire.Shape, 1, 1+2<<n)
	out[0] = httpwire.Shape{Principal: httpwire.ShapeAnonymous}
	for _, kind := range []httpwire.ShapeKind{httpwire.ShapeSession, httpwire.ShapeKey} {
		for set := range 1 << n {
			var scopes []string
			for i, s := range g.scopes {
				if set&(1<<i) != 0 {
					scopes = append(scopes, s)
				}
			}
			out = append(out, httpwire.Shape{Principal: kind, Scopes: scopes})
		}
	}
	return out
}

// Admits reports whether a principal of shape s passes a row with Access a
// with no step-up, as Admit decides it: every shape on a Public row, none
// on a RecentAuth row, as httpwire.ShapeGuard requires, and otherwise a
// session or a key the row's class and schemes admit, holding its Scope.
// No shape holds a Scope outside Config.Scopes.
func (*Guard) Admits(s httpwire.Shape, a httpwire.Access) bool {
	rt, sessionScope, ok := gateRoute(a)
	switch {
	case !ok:
		return true
	case a.RecentAuth:
		return false
	}
	var admits bool
	switch rt.Class {
	case gate.Session:
		admits = s.Principal == httpwire.ShapeSession && (sessionScope == "" || slices.Contains(s.Scopes, sessionScope))
	case gate.Key:
		admits = s.Principal == httpwire.ShapeKey && (rt.Scope == "" || slices.Contains(s.Scopes, rt.Scope))
	case gate.Scoped:
		admits = (s.Principal == httpwire.ShapeSession || s.Principal == httpwire.ShapeKey) && slices.Contains(s.Scopes, rt.Scope)
	case gate.Public:
	}
	return admits
}
