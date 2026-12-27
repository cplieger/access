package accesswire

import (
	"slices"

	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/go/httpwire"
)

var _ httpwire.ShapeGuard = (*Guard)(nil)

// Shape is the shape of p, a principal this Guard admitted: its kind and
// the app's rights it has, sorted. Anonymous and a principal another guard
// built have their kind and no rights.
func (g *Guard) Shape(p httpwire.Principal) httpwire.Shape {
	x, ok := p.Ext().(ext)
	if !ok || x.guard != g {
		return httpwire.Shape{Principal: p.Kind()}
	}
	var rights []string
	for _, right := range g.rights {
		if x.p.May(right) {
			rights = append(rights, right)
		}
	}
	return httpwire.Shape{Principal: p.Kind(), Scopes: rights}
}

// Shapes are the anonymous shape and, for each of a session and a key,
// one shape per subset of the app's rights, since each is ticked by itself:
// 2^n of them for n rights.
func (g *Guard) Shapes() []httpwire.Shape {
	n := len(g.rights)
	out := make([]httpwire.Shape, 1, 1+2<<n)
	out[0] = httpwire.Shape{Principal: httpwire.ShapeAnonymous}
	for _, kind := range []httpwire.ShapeKind{httpwire.ShapeSession, httpwire.ShapeKey} {
		for set := range 1 << n {
			var rights []string
			for i, right := range g.rights {
				if set&(1<<i) != 0 {
					rights = append(rights, right)
				}
			}
			out = append(out, httpwire.Shape{Principal: kind, Scopes: rights})
		}
	}
	return out
}

// Admits reports whether a principal of shape s passes a row with Access a
// with no step-up, as Admit decides it: every shape on a Public row, none
// on a RecentAuth row, as httpwire.ShapeGuard requires, and otherwise a
// session or a key the row takes, with the right its Scope names.
func (*Guard) Admits(s httpwire.Shape, a httpwire.Access) bool {
	row, ok := policy.RowOf(a)
	switch {
	case !ok:
		return true
	case a.RecentAuth != 0:
		return false
	}
	var takes bool
	switch s.Principal {
	case httpwire.ShapeSession:
		takes = row.Sessions
	case httpwire.ShapeKey:
		takes = row.Keys
	case httpwire.ShapeAnonymous:
	}
	return takes && (row.Gate.Right == "" || slices.Contains(s.Scopes, row.Gate.Right))
}
