package accesswire

import (
	"context"
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/go/httpwire"
)

var _ httpwire.PersonGuard = (*Guard)(nil)

// Person answers nil when the session a Guard admitted for ctx may take action and
// signed in within the account service's recent sign-in window. Four actions are
// certain people's: sign_in_methods, trusted_proxies and secret_retarget an owner's, as
// access.RightSignIn says, and keep_fewer_backups an owner's or that of somebody who
// manages users, by access.RightBackups. Anybody else gets auth_right_required. These
// four and key_rotate need a full sign-in. A sign-in that is none gets
// auth_recent_auth_required, with the reason full_sign_in for those five; a key, or a
// context no Guard admitted, gets person_required.
// Config.Audit gets each refusal of a principal the Guard admitted as
// gate.Refuse records it, and none for accounts_unavailable. Another action
// that needs a full sign-in calls account.Service.RequireRecentFullAuth.
func (g *Guard) Person(ctx context.Context, action string) error {
	x, ok := httpwire.PrincipalOf(ctx).Ext().(ext)
	if !ok {
		return wireError(new(access.NewError(access.CodePersonRequired, "", nil)))
	}
	e, refused := access.NewError(access.CodePersonRequired, "", nil), true
	if x.p.IsSession() {
		if right := policy.ActionRight(action); right != "" && !x.p.May(right) {
			e = access.RightRequired(right, nil)
		} else {
			e, refused = g.stepUp(ctx, &x.p, policy.FullSignIn(action))
		}
	}
	if !refused {
		return nil
	}
	refuseAdmitted(x, e)
	return wireError(&e)
}

// KeyMay reports whether the API key a Guard admitted for ctx may take action, as
// httpwire asks for an action decided inside a row: when it has the right that
// [Guard.Person] asks of people, and its user has it too. An action without one is for
// people alone.
func (g *Guard) KeyMay(ctx context.Context, action string) bool {
	x, ok := httpwire.PrincipalOf(ctx).Ext().(ext)
	right := policy.ActionRight(action)
	return ok && right != "" && x.p.IsAPIKey() && x.p.May(right)
}

// refuseAdmitted records e, a refusal of the principal x names after its
// admission, as gate.Refuse records a handler's. Each call needs its own
// scratch admission, since the gate's callbacks write into it.
func refuseAdmitted(x ext, e access.Error) {
	ad := &admission{r: admissionOf(x.gate).r}
	refuse(headerWriter(http.Header{}), x.gate.WithContext(context.WithValue(x.gate.Context(), admissionKey{}, ad)), e)
}
