package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
)

// requireEnded fails unless w clears the flow and pending cookies, each in
// exactly one Set-Cookie line, so no earlier line of either name survives.
func (e *env) requireEnded(t testing.TB, w *httptest.ResponseRecorder) {
	t.Helper()
	for _, name := range []string{e.flowCookieName(), e.pendingCookieName()} {
		var lines []string
		for _, line := range w.Result().Header.Values("Set-Cookie") {
			if strings.HasPrefix(line, name+"=") {
				lines = append(lines, line)
			}
		}
		if c := cookieNamed(w, name); len(lines) != 1 || c == nil || c.MaxAge >= 0 || c.Value != "" {
			t.Errorf("%s Set-Cookie lines %q, want one that clears it", name, lines)
		}
	}
}

// inFlight is a browser holding alice's session, a flow cookie from a
// sign-in it began and did not finish, and a pending identity.
func (e *env) inFlight(t *testing.T) *browser {
	t.Helper()
	b := e.signedInBrowser(t, "alice@home")
	b.jar.SetCookies(b.app, []*http.Cookie{e.notLinkedCookie(t)})
	e.startSignIn(t, b, "/home")
	for _, name := range []string{e.flowCookieName(), e.pendingCookieName()} {
		if !b.holds(name) {
			t.Fatalf("browser cookies %v, want %s", b.jar.Cookies(b.app), name)
		}
	}
	return b
}

// holds reports whether b holds a cookie named name.
func (b *browser) holds(name string) bool {
	for _, c := range b.jar.Cookies(b.app) {
		if c.Name == name {
			return true
		}
	}
	return false
}

// TestLogoutClearsTheFlowCookies: logout ends the session and the state it
// carries (ASVS 5.0 V7.4.1; OWASP Session Management Cheat Sheet, "Manual
// Session Expiration"), so a single sign-on flow or pending identity begun
// in the browser does not outlive it.
func TestLogoutClearsTheFlowCookies(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.useIdP(t, accesstest.IdPOptions{Subject: new("subject-unlinked")}, nil)
	b := e.inFlight(t)
	w := b.send(e.route(t, "authLogout"), b.request(e.route(t, "authLogout"), ""))
	if w.Code != http.StatusNoContent {
		t.Fatalf("logout = %d %s, want 204", w.Code, w.Body.String())
	}
	e.requireCleared(t, w)
	e.requireEnded(t, w)
}

// TestSignInClearsTheFlowCookies: a sign-in replaces the browser's session
// and the state the previous one carried (ASVS 5.0 V7.4.2; OWASP Session
// Management Cheat Sheet, "Renew the Session ID After Any Privilege Level
// Change"), so the response that sets the new session cookie ends any flow
// and pending identity, the callback's own flow cookie in one line.
func TestSignInClearsTheFlowCookies(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{Subject: new("subject-unlinked")}, nil)
		b := e.inFlight(t)
		rt := e.route(t, "authLoginPassword")
		w := b.send(rt, b.request(rt, signInBody(t, "alice@home")))
		e.requireLoggedIn(t, w, "alice@home")
		e.requireEnded(t, w)
	})
	t.Run("single_sign_on", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, "bob@home", access.RoleUser)
		e.linkUser(t, "bob@home", idpIdentity(testIssuer))
		b := e.signedInBrowser(t, "alice@home")
		b.jar.SetCookies(b.app, []*http.Cookie{{Name: e.pendingCookieName(), Value: "held"}})
		w := e.signInFlow(t, b, idp, "/home")
		if loc := location(t, w); loc != "/home" {
			t.Fatalf("callback Location %q, want /home", loc)
		}
		e.requireEnded(t, w)
	})
}
