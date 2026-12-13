package fleet

import (
	"context"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/go/httpwire"
)

// fullSignInActions are the person-only actions that need a recent full
// sign-in: the security standard's rule 4.2 (how anyone signs in, who the
// app believes a client is, where a secret goes) and rule 3.4 (rotating a
// key), as account.Service.RotateAPIKey requires.
var fullSignInActions = []string{"sign_in_methods", "trusted_proxies", "secret_retarget", "key_rotate"}

var _ httpwire.PersonGuard = (*Guard)(nil)

// Person answers nil when the session a Guard admitted for ctx signed in
// within the account service's recent sign-in window, by a full sign-in
// for sign_in_methods, trusted_proxies, secret_retarget and key_rotate,
// else auth_recent_auth_required, with the reason full_sign_in for those
// four. Any other principal, the bypass included, gets person_required.
// Another action that needs a full sign-in calls
// account.Service.RequireRecentFullAuth in its handler.
func (g *Guard) Person(ctx context.Context, action string) error {
	x, ok := httpwire.PrincipalOf(ctx).Ext().(ext)
	if !ok || !x.p.IsSession() {
		return wireError(new(access.NewError(access.CodePersonRequired, "", nil)))
	}
	if e, refused := g.stepUp(ctx, &x.p, slices.Contains(fullSignInActions, action)); refused {
		return wireError(&e)
	}
	return nil
}
