package accesswire

import "github.com/cplieger/go/httpwire"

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
