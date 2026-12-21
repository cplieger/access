package fleet

import (
	"context"
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/fleet/internal/policy"
	"github.com/cplieger/go/httpwire"
)

var _ httpwire.PersonGuard = (*Guard)(nil)

// Person answers nil when the session a Guard admitted for ctx signed in
// within the account service's recent sign-in window, by a full sign-in
// for sign_in_methods, trusted_proxies, secret_retarget and key_rotate,
// else auth_recent_auth_required, with the reason full_sign_in for those
// four; a key, or a context no Guard admitted, gets person_required.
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
		e, refused = g.stepUp(ctx, &x.p, policy.FullSignIn(action))
	}
	if !refused {
		return nil
	}
	refuseAdmitted(x, e)
	return wireError(&e)
}

// refuseAdmitted records e, a refusal of the principal x names after its
// admission, as gate.Refuse records a handler's, on the gate request that
// admitted it. Each call gets a new scratch admission, since a handler may
// refuse at once and the audit writes into the admission.
func refuseAdmitted(x ext, e access.Error) { //nolint:gocritic // hugeParam: as gate.Refuse
	ad := &admission{r: admissionOf(x.gate).r}
	refuse(headerWriter(http.Header{}), x.gate.WithContext(context.WithValue(x.gate.Context(), admissionKey{}, ad)), e)
}
