package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// issueForAdminLink stores the owner root and a plain user alice under SSOOnly,
// with the IdP on when idp, and returns the temporary password an admin
// issued alice out of band.
func (e *env) issueForAdminLink(t testing.TB, idp bool) masked.Secret {
	t.Helper()
	if idp {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
	}
	e.createUser(t, "root@home", adminRights)
	e.createUser(t, "alice@home", userRights)
	if err := e.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
		t.Fatalf("SetSSOMode: %v", err)
	}
	issued, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), e.user(t, "alice@home").ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	return issued.Password
}

// adminLink is authOIDCLinkByAdmin's post naming name with secret, holding
// the pending cookie of the default IdP identity, linked to no account and
// confirmed, when pending.
func (e *env) adminLink(t testing.TB, name, secret string, pending bool) *http.Request {
	t.Helper()
	rt := e.route(t, "authOIDCLinkByAdmin")
	var cookies []*http.Cookie
	if pending {
		cookies = append(cookies, e.confirmedCookie(t))
	}
	body := PendingLinkByAdminRequest{Attempt: e.attemptOf(t, cookies...), Username: name, TemporaryPassword: secret}
	return request(rt, jsonBody(t, body), cookies...)
}

// TestRouteAuthOIDCLinkByAdmin checks the admin-consent link on the wire,
// a missing pending cookie answering 404 before any hash, and the screens'
// pending-link rows.
func TestRouteAuthOIDCLinkByAdmin(t *testing.T) {
	// The session it answers is by OIDC, the identity is linked and the
	// record spent; the answer is SignedInResponse.
	t.Run("links", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		secret := e.issueForAdminLink(t, true)
		w := do(e.route(t, "authOIDCLinkByAdmin"), e.adminLink(t, "Alice@Home", secret.Reveal(), true))
		got := decoded[SignedInResponse](t, e, w, http.StatusOK)
		alice := e.user(t, "alice@home")
		if got.User.Username != "alice@home" || !got.User.OIDCLinked || alice.OIDC != idpIdentity(testIssuer) {
			t.Errorf("answer user %+v, stored link %+v; want alice linked to the pending identity", got.User, alice.OIDC)
		}
		session := e.authn.Cookie()
		if sc := cookieNamed(w, session.CookieName()); sc == nil || sc.Value == "" {
			t.Errorf("session cookie %v, want one set", sc)
		}
		if pc := cookieNamed(w, e.pendingCookieName()); pc == nil || pc.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want cleared", pc)
		}
		sessions, err := e.mem.SessionsByUserID(t.Context(), alice.ID)
		if err != nil || len(sessions) != 1 || sessions[0].AuthMethod != access.MethodOIDC {
			t.Errorf("alice's sessions %+v (%v), want one by %s", sessions, err, access.MethodOIDC)
		}
		if _, found, err := e.mem.TemporaryPasswordByUserID(t.Context(), alice.ID); err != nil || found {
			t.Errorf("record left (%t, %v), want it spent", found, err)
		}
	})
	// One ErrInvalidCredentials for a wrong secret; the pending state
	// is kept for another try.
	t.Run("wrong_secret", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.issueForAdminLink(t, true)
		w := do(e.route(t, "authOIDCLinkByAdmin"), e.adminLink(t, "alice@home", "AAAA-AAAA-AAAA-AAAA", true))
		e.requireRefused(t, w, access.CodeInvalidCredentials)
		if cookieNamed(w, e.pendingCookieName()) != nil {
			t.Errorf("cookies %v, want the pending cookie left as it was", w.Result().Cookies())
		}
		alice := e.user(t, "alice@home")
		if alice.OIDC != (access.OIDCIdentity{}) {
			t.Errorf("alice linked to %+v, want no link", alice.OIDC)
		}
		if evs := e.audits.all(); evs[len(evs)-1].UserID != alice.ID || evs[len(evs)-1].Username != "alice@home" || evs[len(evs)-1].UnknownName {
			t.Errorf("the refusal's event = %+v, want it to name alice", evs[len(evs)-1])
		}
	})
	// A mode that is no longer SSOOnly answers
	// auth_invalid_credentials.
	t.Run("mode_no_longer_only", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		secret := e.issueForAdminLink(t, true)
		if err := e.mem.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
			t.Fatalf("SetSSOMode: %v", err)
		}
		e.requireRefused(t, do(e.route(t, "authOIDCLinkByAdmin"), e.adminLink(t, "alice@home", secret.Reveal(), true)), access.CodeInvalidCredentials)
	})
	// No pending cookie answers 404 not_found with no hash.
	// The hash budget is held, so a hash would answer auth_busy.
	t.Run("no_pending_state", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		secret := e.issueForAdminLink(t, true)
		e.holdBudget(t)
		e.requireRefused(t, do(e.route(t, "authOIDCLinkByAdmin"), e.adminLink(t, "alice@home", secret.Reveal(), false)), access.CodeNotFound)
	})
	// The IP request window is charged before the pending
	// cookie is read.
	t.Run("limiter_before_pending_cookie", func(t *testing.T) {
		e := newEnv(t, limited)
		secret := e.issueForAdminLink(t, true)
		e.spendRequest(t)
		e.requireRefused(t, do(e.route(t, "authOIDCLinkByAdmin"), e.adminLink(t, "alice@home", secret.Reveal(), false)), access.CodeRateLimited)
	})
	// The temporary password is a required secret, as authLoginPassword's
	// password is.
	t.Run("empty_secret", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.issueForAdminLink(t, true)
		got := e.requireRefused(t, do(e.route(t, "authOIDCLinkByAdmin"), e.adminLink(t, "alice@home", "", true)), access.CodeInvalidBody)
		if fieldsText(got) != "temporary_password:required" {
			t.Errorf("fields %q, want temporary_password required", fieldsText(got))
		}
	})
}
