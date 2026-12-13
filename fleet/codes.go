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
// access.Codes order: the gate's for the class that decides the row but
// its 405, which httpwire answers for a fleet row, then
// auth_recent_auth_required on a RecentAuth row that admits a session and
// auth_forbidden on a session-only row with a Scope.
func (*Guard) Codes(a httpwire.Access) []errcode.Code { return codes(a) }

func codes(a httpwire.Access) []errcode.Code {
	rt, sessionScope, ok := gateRoute(a)
	if !ok {
		return nil
	}
	can := gate.Codes(rt)
	if a.RecentAuth && rt.Class != gate.Key {
		can = append(can, access.CodeRecentAuthRequired)
	}
	if sessionScope != "" {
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
// Public row, which reads no credential, and the Scope a session it admits
// must pass Allow for, since the gate's Session class takes none. A Scoped
// row naming one of the two schemes is decided by the class admitting only
// that credential, so no principal is admitted by a scheme the row lacks.
// It is a GET row, so the gate runs none of its own cross-origin check:
// httpserver's listener gates make the one check for every row.
func gateRoute(a httpwire.Access) (rt gate.Route, sessionScope string, ok bool) {
	rt = gate.Route{Name: "row", Method: http.MethodGet, Path: "/{$}", Scope: a.Scope, Passive: a.Passive}
	sessions, keys := slices.Contains(a.Schemes, SchemeSession), slices.Contains(a.Schemes, SchemeKey)
	switch {
	case a.Class == httpwire.Session, a.Class == httpwire.Scoped && sessions && !keys:
		rt.Class, rt.Scope, sessionScope = gate.Session, "", a.Scope
	case a.Class == httpwire.Key, a.Class == httpwire.Scoped && keys && !sessions:
		rt.Class = gate.Key
	case a.Class == httpwire.Scoped:
		rt.Class = gate.Scoped
	default:
		return gate.Route{}, "", false
	}
	return rt, sessionScope, true
}
