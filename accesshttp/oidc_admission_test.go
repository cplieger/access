package accesshttp

import (
	"net/http"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestOIDCCallbackAdmissionDenial: OWASP Authentication Cheat Sheet,
// "Authentication and Error Messages", a refusal answers the same whatever
// the store holds about the account. A sign-in callback for an identity the
// admission rule refuses lands on the sign-in page with
// auth_error=auth_forbidden, whether the identity is unlinked, linked, or
// linked to a disabled account, in a single-user and a multi-user app, and
// stores one oidc_not_admitted entry naming the account only when the
// identity is linked.
func TestOIDCCallbackAdmissionDenial(t *testing.T) {
	t.Parallel()
	for mode, policy := range map[string]account.Policy{"single_user": account.SingleOwnerPolicy{}, "multi_user": nil} {
		for _, state := range []string{"unlinked", "linked", "disabled"} {
			t.Run(mode+"/"+state, func(t *testing.T) {
				t.Parallel()
				opts := staffOnly
				if policy != nil {
					opts.edit = func(c *account.Config) { c.Policy = policy }
				}
				e := newEnv(t, opts)
				idp := e.useIdP(t, accesstest.IdPOptions{Groups: []string{"guests"}}, nil)
				e.createUser(t, "root@home", adminRights)
				var linkedID int64
				if state != "unlinked" {
					e.linkUser(t, "root@home", access.OIDCIdentity{Issuer: idp.Issuer(), Subject: accesstest.DefaultIdPSubject})
					u := e.user(t, "root@home")
					u.Enabled = state != "disabled"
					if err := e.mem.UpdateUser(t.Context(), u); err != nil {
						t.Fatalf("UpdateUser: %v", err)
					}
					linkedID = u.ID
				}
				w := e.signInFlow(t, newBrowser(t), idp, "")
				if w.Code != http.StatusFound || location(t, w) != "/signin?auth_error=auth_forbidden" {
					t.Errorf("callback = %d %q, want 302 /signin?auth_error=auth_forbidden", w.Code, location(t, w))
				}
				stored, err := e.mem.ListLog(t.Context(), account.LogRange{Limit: account.MaxLogPage})
				if err != nil {
					t.Fatalf("ListLog: %v", err)
				}
				var refused []account.Event
				for _, le := range stored {
					if le.Event.Kind == account.EventOIDCNotAdmitted {
						refused = append(refused, le.Event)
					}
				}
				if len(refused) != 1 || refused[0].UserID != linkedID {
					t.Errorf("stored oidc_not_admitted %+v, want one naming user %d", refused, linkedID)
				}
			})
		}
	}
}

// The standard's rule 1.4 through the handler: while a second factor is required, a
// callback signs in whatever its token says of one, since the provider manages it.
func TestSingleSignOnUnderTheSecondFactor(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOptions{rules: secondFactorOn})
	idp := e.useIdP(t, accesstest.IdPOptions{Claims: map[string]any{"amr": []string{"pwd"}}}, nil)
	e.createUser(t, "alice@home", userRights)
	e.linkUser(t, "alice@home", idpIdentity(testIssuer))
	w := e.signInFlow(t, newBrowser(t), idp, "")
	session, _ := e.names()
	if !slices.ContainsFunc(w.Result().Cookies(), func(c *http.Cookie) bool { return c.Name == session && c.Value != "" }) {
		t.Errorf("callback = %d %q, want a session cookie", w.Code, location(t, w))
	}
}
