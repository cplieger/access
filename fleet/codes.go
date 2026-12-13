package fleet

import (
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/fleet/internal/policy"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// Codes are the codes the guard may answer on a row with Access a, in
// access.Codes order: the gate's for the class that decides the row but
// its 405, which httpwire answers for a fleet row, then the refusals of a
// kind the row does not take, auth_recent_auth_required on a RecentAuth
// row that takes a session and auth_forbidden on a session-only row with
// a Scope.
func (*Guard) Codes(a httpwire.Access) []errcode.Code { return codes(a) }

func codes(a httpwire.Access) []errcode.Code {
	row, ok := policy.RowOf(a)
	if !ok {
		return nil
	}
	can := gate.Codes(row.Gate)
	if !row.Sessions {
		can = append(can, access.CodeKeyRequired)
	}
	if !row.Keys {
		can = append(can, access.CodePersonRequired)
	}
	if row.Sessions && row.Gate.Class == gate.Session && row.Scope != "" {
		can = append(can, access.CodeForbidden)
	}
	if a.RecentAuth && row.Sessions {
		can = append(can, access.CodeRecentAuthRequired)
	}
	var out []errcode.Code
	for _, c := range access.Codes() {
		if c != access.CodeMethodNotAllowed && slices.Contains(can, c) {
			out = append(out, errcode.Code(c))
		}
	}
	return out
}
