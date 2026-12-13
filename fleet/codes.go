package fleet

import (
	"net/http"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// Codes are the codes the guard may answer on a row with Access a, in
// access.Codes order: the gate's for the row's class but its 405, which
// httpwire answers for a fleet row, then auth_recent_auth_required on a
// RecentAuth row and auth_forbidden for a PersonOnly row's Scope.
func (*Guard) Codes(a httpwire.Access) []errcode.Code { return codes(a) }

func codes(a httpwire.Access) []errcode.Code {
	rt, ok := gateRoute(a)
	if !ok {
		return nil
	}
	can := gate.Codes(rt)
	if a.RecentAuth {
		can = append(can, access.CodeRecentAuthRequired)
	}
	if a.Class == httpwire.Session && a.Scope != "" {
		can = append(can, access.CodeForbidden)
	}
	var out []errcode.Code
	for _, c := range access.Codes() {
		if c != access.CodeMethodNotAllowed && slices.Contains(can, c) {
			out = append(out, errcode.Code(c))
		}
	}
	return out
}

// gateRoute is the gate row that decides a row with Access a, false for a
// Public row, which reads no credential. It is a GET row, so the gate runs
// none of its own cross-origin check: httpserver's listener gates make the
// one check for every row of the table. A Session row's Scope is the
// guard's to check, since the gate's Session class takes none.
func gateRoute(a httpwire.Access) (gate.Route, bool) {
	rt := gate.Route{Name: "row", Method: http.MethodGet, Path: "/{$}", Scope: a.Scope, Passive: a.Passive}
	switch a.Class {
	case httpwire.Session:
		rt.Class, rt.Scope = gate.Session, ""
	case httpwire.Key:
		rt.Class = gate.Key
	case httpwire.Scoped:
		rt.Class = gate.Scoped
	default:
		return gate.Route{}, false
	}
	return rt, true
}
