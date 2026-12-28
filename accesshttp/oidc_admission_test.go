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
				e.createUser(t, "root@home", access.RoleAdmin)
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

// TestOIDCMultiFactorMounted: the standard's rules 1.4 and 12.5 through the
// handler. While a second factor is required with no multi-factor claim
// set, the sign-in start answers auth_oidc_unavailable with reason
// oidc_multi_factor_unset; with the claim set, a callback whose token
// lacks the evidence (OpenID Connect Core 1.0 section 2, amr) lands on the
// sign-in page with auth_error=auth_second_factor_required and sets no
// session cookie, and one carrying it signs in.
func TestOIDCMultiFactorMounted(t *testing.T) {
	t.Parallel()
	t.Run("claim_unset", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{rules: secondFactorOn})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		rt := e.route(t, "authOIDCStartSignIn")
		w := do(rt, signInStart(t, rt, ""))
		errs := e.errs.all()
		want := access.NewError(access.CodeOIDCUnavailable, ReasonOIDCMultiFactorUnset, nil)
		if w.Code != want.Status || len(errs) != 1 || errs[0].Code != want.Code || errs[0].Reason != want.Reason {
			t.Errorf("sign-in start = %d, errors %+v; want %d %s reason %s", w.Code, errs, want.Status, want.Code, want.Reason)
		}
	})
	for name, amr := range map[string][]string{"without_evidence": {"pwd"}, "with_evidence": {"pwd", "mfa"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{rules: requireMFA})
			idp := e.useIdP(t, accesstest.IdPOptions{Claims: map[string]any{"amr": amr}}, nil)
			e.createUser(t, "alice@home", access.RoleUser)
			e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			w := e.signInFlow(t, newBrowser(t), idp, "")
			session, _ := e.names()
			issued := slices.ContainsFunc(w.Result().Cookies(), func(c *http.Cookie) bool { return c.Name == session && c.Value != "" })
			if name == "with_evidence" {
				if !issued {
					t.Errorf("callback with the evidence = %d %q, want a session cookie", w.Code, location(t, w))
				}
				return
			}
			if got := location(t, w); got != "/signin?auth_error=auth_second_factor_required" || issued {
				t.Errorf("callback without the evidence = %q, session cookie %t; want /signin?auth_error=auth_second_factor_required and none", got, issued)
			}
		})
	}
}
