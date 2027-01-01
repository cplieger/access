package accesswire

import (
	"slices"
	"strconv"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpwire"
)

// Codes are the codes the guard may answer on a row with Access a, in
// access.Codes order: the gate's for the class that decides the row but
// its 405, which httpwire answers for its rows, then auth_key_required
// on a row taking no session, auth_forbidden on a row taking both kinds, for
// a principal that is neither, and auth_recent_auth_required on a RecentAuth
// row that takes a session. An Access without Schemes, by which httpwire asks for a
// row's PersonActions, has auth_right_required too.
//
// A [SetupAccess] row has accounts_unavailable and CodeSetupRefused, and Codes
// panics where a row takes the setup code beside anything else.
//
// It panics on a Scope that account.Config.Rights does not list, but for
// access.RightOwner on a Session row, access.RightSignIn and access.RightBackups: httpwire.New asks for each row's codes, so
// a misspelt right stops the start and never refuses a caller later.
func (g *Guard) Codes(a httpwire.Access) []errcode.Code {
	switch {
	case policy.IsSetup(a) && (a.Class != httpwire.Key || len(a.Schemes) != 1 || a.Scope != "" || a.RecentAuth != 0):
		panic("accesswire: a row takes the setup code and something else; its Access is SetupAccess() as it is")
	case a.Scope == access.RightOwner && a.Class != httpwire.Session:
		panic("accesswire: a row's Scope is " + strconv.Quote(a.Scope) + ", which only an owner's session has, and its Class is not Session")
	case a.Scope != "" && !slices.Contains(g.rights, a.Scope):
		panic("accesswire: a row's Scope " + strconv.Quote(a.Scope) + " is not in account.Config.Rights")
	}
	return codes(a)
}

func codes(a httpwire.Access) []errcode.Code {
	if policy.IsSetup(a) {
		return []errcode.Code{access.CodeAccountsUnavailable, CodeSetupRefused}
	}
	row, ok := policy.RowOf(a)
	if !ok && a.TakesSecret { // beside an API key sent in clear
		return []errcode.Code{access.CodeHTTPSRequired}
	}
	if !ok {
		return nil
	}
	can := gate.Codes(row.Gate)
	if !row.Sessions {
		can = append(can, access.CodeKeyRequired)
	}
	if row.Sessions && row.Keys { // a principal that is neither, which the gate's class admits
		can = append(can, access.CodeForbidden)
	}
	if a.RecentAuth != 0 && row.Sessions {
		can = append(can, access.CodeRecentAuthRequired)
	}
	if a.RecentAuth != 0 && len(a.Schemes) == 0 { // asked for a row's PersonActions, as Person answers them
		can = append(can, access.CodeRightRequired)
	}
	var out []errcode.Code
	for _, c := range access.Codes() {
		if c != access.CodeMethodNotAllowed && slices.Contains(can, c) {
			out = append(out, c)
		}
	}
	return out
}
