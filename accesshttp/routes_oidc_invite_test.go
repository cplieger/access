package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/go/core/masked"
)

// TestInviteAcceptOIDC accepts an invite by SSO through the routes: POST
// /start/invite {token}, the provider round trip, the callback.
func TestInviteAcceptOIDC(t *testing.T) {
	t.Parallel()
	t.Run("signs_in_the_invited_account", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		token := e.invite(t)
		b := newBrowser(t)
		cb := authorize(t, idp, e.startInvite(t, b, token))
		// OpenID Connect Core 1.0 §3.1.2.1: the invite asks for a fresh
		// sign-in, so a shared browser's provider session binds no one.
		if q := idp.Authorizations()[0]; q.Get("prompt") != "login" || q.Get("max_age") != "600" || q.Has("token") {
			t.Errorf("authorize request %v, want prompt=login and max_age=600 and no invite in it", q)
		}
		w := e.callback(t, b, cb)
		if loc := location(t, w); loc != "/" {
			t.Errorf("Location %q, want /", loc)
		}
		session := e.authn.Cookie()
		if c := cookieNamed(w, session.CookieName()); c == nil || c.Value == "" {
			t.Errorf("cookies %v, want a session cookie", w.Result().Cookies())
		}
		u := e.user(t, "invitee@home")
		if u.OIDC != idpIdentity(testIssuer) || u.May(access.RightUsers) {
			t.Errorf("created %+v, want the invite's a plain user linked to the IdP's identity", u)
		}
		e.wantInviteSpent(t, token)
	})
	// An invite flow that fails after its flow cookie opened returns to the
	// sign-in page, the page an invite link lands on.
	t.Run("failure_returns_to_sign_in", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		token := e.invite(t)
		b := newBrowser(t)
		cb := authorize(t, idp, e.startInvite(t, b, token))
		e.revoke(t, storedHash(token))
		if loc := location(t, e.callback(t, b, cb)); loc != "/signin?auth_error=auth_token_invalid" {
			t.Errorf("Location %q, want /signin?auth_error=auth_token_invalid", loc)
		}
	})
	// The create route answers a pending cookie that does not
	// open as not found, before any other check.
	t.Run("create_without_pending", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		rt := e.route(t, "authOIDCCreatePending")
		w := do(rt, request(rt, jsonBody(t, PendingCreateRequest{Attempt: noAttempt, Username: "x@home"})))
		if errs := e.errs.all(); w.Code != http.StatusNotFound || len(errs) != 1 || errs[0].Code != access.CodeNotFound {
			t.Errorf("status %d errors %+v, want 404 not_found", w.Code, errs)
		}
	})
}

// wantInviteSpent fails unless the invite token is no longer stored.
func (e *env) wantInviteSpent(t *testing.T, token masked.Secret) {
	t.Helper()
	if _, found, err := e.mem.OneTimeTokenByHash(t.Context(), access.NewHash(storedHash(token))); err != nil || found {
		t.Errorf("the invite is still stored (%t, %v) after its acceptance", found, err)
	}
}
