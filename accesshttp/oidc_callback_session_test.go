package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
)

// callbackWithoutSession serves the callback request r with b's cookies
// but its session cookie, as a browser that dropped it during the
// provider round trip sends the return, and keeps what it sets.
func (e *env) callbackWithoutSession(t testing.TB, b *browser, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	session, _ := e.names()
	for _, c := range b.jar.Cookies(b.app) {
		if c.Name != session {
			r.AddCookie(c)
		}
	}
	w := do(e.route(t, routeOIDCCallback), r)
	b.jar.SetCookies(b.app, w.Result().Cookies())
	return w
}

// editSessions stores name's sessions edited by edit, under the same IDs
// and tokens.
func (e *env) editSessions(t testing.TB, name string, edit func(*access.Session)) {
	t.Helper()
	u := e.user(t, name)
	sessions, err := e.mem.SessionsByUserID(t.Context(), u.ID)
	if err != nil {
		t.Fatalf("SessionsByUserID: %v", err)
	}
	for _, s := range sessions {
		if err := e.mem.DeleteSession(t.Context(), access.SessionRef{ID: s.ID, UserID: s.UserID}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		edit(&s)
		if err := e.mem.CreateSession(t.Context(), &s); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
	}
}

// requireMethods fails unless every stored session of name signed in by
// method.
func (e *env) requireMethods(t testing.TB, name string, method access.Method) {
	t.Helper()
	sessions, err := e.mem.SessionsByUserID(t.Context(), e.user(t, name).ID)
	if err != nil {
		t.Fatalf("SessionsByUserID: %v", err)
	}
	for _, s := range sessions {
		if s.AuthMethod != method {
			t.Errorf("%s's session %s signed in by %s, want %s", name, s.ID, s.AuthMethod, method)
		}
	}
}

// RFC 6265bis §5.2 and §8.8: a Lax session cookie rides the provider's
// cross-site return; a link or step-up commits at the callback only under
// the session that began it, and a return with another session or none
// commits nothing.
func TestOIDCCallbackInitiatingSession(t *testing.T) {
	for _, route := range []string{"authOIDCStartLink", "authOIDCStartStepUp"} {
		t.Run("another_session_"+route, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
			b := e.signedInBrowser(t, "alice@home")
			if route == "authOIDCStartStepUp" {
				e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			}
			e.createUser(t, "bob@home", userRights)
			w := e.sessionFlow(t, b, idp, route, "/settings", func() {
				b.jar.SetCookies(b.app, []*http.Cookie{e.sessionCookie(t, "bob@home")})
			})
			if loc := location(t, w); loc != "/settings?auth_error=person_required" {
				t.Errorf("callback Location %q, want /settings?auth_error=person_required", loc)
			}
			session, device := e.names()
			if cookieNamed(w, session) != nil || cookieNamed(w, device) != nil {
				t.Errorf("callback cookies %v, want no session or device cookie", w.Result().Cookies())
			}
			if route == "authOIDCStartLink" && !e.user(t, "alice@home").OIDC.IsZero() || !e.user(t, "bob@home").OIDC.IsZero() {
				t.Errorf("links alice %+v, bob %+v; want the callback to link nobody", e.user(t, "alice@home").OIDC, e.user(t, "bob@home").OIDC)
			}
			e.requireMethods(t, "alice@home", access.MethodPassword)
			if p := e.principal(t, e.jarSession(t, b)); p.User.Username != "bob@home" {
				t.Errorf("the browser's session is %s's, want bob's", p.User.Username)
			}
		})
	}
	for _, route := range []string{"authOIDCStartLink", "authOIDCStartStepUp"} {
		t.Run("no_session_cookie_"+route, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
			b := e.signedInBrowser(t, "alice@home")
			if route == "authOIDCStartStepUp" {
				e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			}
			cb := authorize(t, idp, e.startSession(t, b, route, "/settings"))
			w := e.callbackWithoutSession(t, b, cb)
			if loc := location(t, w); loc != "/settings?auth_error=person_required" {
				t.Errorf("callback Location %q, want /settings?auth_error=person_required", loc)
			}
			for _, c := range w.Result().Cookies() {
				if c.MaxAge >= 0 {
					t.Errorf("callback set %s, want only cleared cookies", c.Name)
				}
			}
			if route == "authOIDCStartLink" && !e.user(t, "alice@home").OIDC.IsZero() {
				t.Errorf("alice linked to %+v, want no link", e.user(t, "alice@home").OIDC)
			}
			e.requireMethods(t, "alice@home", access.MethodPassword)
		})
	}
	t.Run("own_session_finishes_at_the_callback", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		w := e.sessionFlow(t, b, idp, "authOIDCStartLink", "/settings", nil)
		if loc := location(t, w); loc != "/settings?oidc=link" {
			t.Errorf("callback Location %q, want /settings?oidc=link", loc)
		}
		e.requireLinkRotated(t, e.linkHeld(t, b), "alice@home")
	})
	t.Run("direct_link_rechecks_the_sessions_sign_in", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		w := e.sessionFlow(t, b, idp, "authOIDCStartLink", "/settings", func() {
			e.editSessions(t, "alice@home", func(s *access.Session) { s.AuthTime = time.Now().Add(-11 * time.Minute) })
		})
		if loc := location(t, w); loc != "/settings?auth_error=auth_recent_auth_required" {
			t.Errorf("callback Location %q, want /settings?auth_error=auth_recent_auth_required", loc)
		}
		if got := e.user(t, "alice@home").OIDC; !got.IsZero() {
			t.Errorf("alice linked to %+v, want no link", got)
		}
	})
}
