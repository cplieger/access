package accesswire

import (
	"context"
	"fmt"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/httpwire"
)

var _ httpwire.ListGuard = (*Guard)(nil)

// MayRead reports for each of reads whether p, a principal this Guard
// admitted, could call a row with that Access now, by what the accounts and
// the rules say at this moment: its kind, its right and the recent sign-in the
// row asks for. A page that stays open is told by it which lists it may still
// know of. It reads the session or key once for all of reads, and writes,
// counts and holds nothing.
//
// It asks for the session and not for its cookie: when another cookie takes the
// place of the one the page came with, the same person still reads, and Hold
// ends the call so that the page comes back with the new one.
//
// A principal that has ended may read a Public row alone, as may Anonymous and
// one another guard built. An error means that the accounts or the rules could
// not be read, so nothing is known of any row.
func (g *Guard) MayRead(ctx context.Context, p httpwire.Principal, reads []httpwire.Access) ([]bool, error) {
	may := make([]bool, len(reads))
	x, _ := p.Ext().(ext)
	stands := x.guard == g
	read := false
	for i := range reads {
		row, asks := policy.RowOf(reads[i])
		if !asks {
			may[i] = true
			continue
		}
		var err error
		if stands && !read {
			x.p, err = g.authn.Recheck(ctx, x.p)
			read, stands = true, err == nil
		}
		if stands {
			may[i], err = g.mayRead(&x.p, &row, reads[i].RecentAuth)
		}
		if err != nil && !isRefusal(err) {
			return nil, fmt.Errorf("accesswire: MayRead: %w", err)
		}
	}
	return may, nil
}

// mayRead is Admit's decision of p on row, without the gate's record of it.
func (g *Guard) mayRead(p *access.Principal, row *policy.Row, recent httpwire.Recency) (bool, error) {
	switch k := kindOf(p); {
	case k == session && !row.Sessions, k == key && !row.Keys, k == custom, row.Gate.Right != "" && !p.May(row.Gate.Right):
		return false, nil
	case recent == 0 || k == key:
		return true, nil
	}
	err := g.recentAuth(p, recent == httpwire.RecentFullSignIn)
	return err == nil, err
}

// isRefusal reports whether err says no, rather than that nobody could say.
func isRefusal(err error) bool {
	e, mapped := access.ErrorFor(err)
	return mapped && e.Code != access.CodeAccountsUnavailable
}

// PersonOf is the account.PersonID of the user p acts for, a session's or an
// API key's; empty for Anonymous and a principal another guard built.
func (g *Guard) PersonOf(p httpwire.Principal) string {
	x, ok := p.Ext().(ext)
	if !ok || x.guard != g {
		return ""
	}
	return account.PersonID(x.p.User.ID)
}
