package accesshttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// continueCookieName is the continuation cookie's name on testOrigin.
func (e *env) continueCookieName() string {
	cfg := e.authn.Cookie().Derive("oidc_continue", http.SameSiteLaxMode)
	return cfg.CookieName(true)
}

// callbackWithoutSession serves the callback request r with b's cookies
// but its session cookie, as a browser holding a SameSite=Strict session
// cookie sends the provider's cross-site return, and keeps what it sets.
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

// oidcContinue serves authOIDCContinue from b.
func (e *env) oidcContinue(t testing.TB, b *browser) *httptest.ResponseRecorder {
	t.Helper()
	rt := e.route(t, "authOIDCContinue")
	return b.send(rt, b.request(rt, ""))
}

// lastCode is the code of the last Error the ErrorWriter got, "" for none.
func (e *env) lastCode() access.Code {
	errs := e.errs.all()
	if len(errs) == 0 {
		return ""
	}
	return errs[len(errs)-1].Code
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

// strictEnv is an env whose session cookie is SameSite=Strict, its
// account clock moved by skew, with trustLimits.
func strictEnv(t *testing.T, skew *atomic.Int64) *env {
	t.Helper()
	return newEnv(t, envOptions{
		limits: trustLimits.limits,
		authn: func(_ *env, c *access.Config) {
			c.Cookie = access.CookieConfig{Name: "app_session", SameSite: http.SameSiteStrictMode}
		},
		edit: func(c *account.Config) {
			c.Now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
		},
	})
}

// strictReturn begins route from alice's session (linked first for a
// step-up) and returns through the IdP without the session cookie, from
// an address that charges none of a scenario's limits: the callback must
// land on ?oidc=continue with the continuation cookie and nothing else. It
// answers alice's browser.
func (e *env) strictReturn(t *testing.T, route string) *browser {
	t.Helper()
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	b := e.signedInBrowser(t, "alice")
	if route == "authOIDCStartStepUp" {
		e.linkUser(t, "alice", idpIdentity(testIssuer))
	}
	cb := authorize(t, idp, e.startSession(t, b, route, "/settings"))
	cb.RemoteAddr = pendingCallbackRemote
	w := e.callbackWithoutSession(t, b, cb)
	if loc := location(t, w); loc != "/settings?oidc=continue" {
		t.Fatalf("callback Location %q, want /settings?oidc=continue", loc)
	}
	c := cookieNamed(w, e.continueCookieName())
	if c == nil || c.Value == "" || c.MaxAge != 120 || c.Path != "/" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("continuation cookie %+v, want a sealed value, Max-Age 120, Path /, Secure, HttpOnly, SameSite=Lax", c)
	}
	session, device := e.names()
	if cookieNamed(w, session) != nil || cookieNamed(w, device) != nil {
		t.Fatalf("callback cookies %v, want no session or device cookie", w.Result().Cookies())
	}
	return b
}

// continued fails unless w is the continue route's answer outcome with a
// rotated session cookie and the continuation cookie cleared.
func (e *env) continued(t *testing.T, w *httptest.ResponseRecorder, outcome OIDCContinueOutcome) {
	t.Helper()
	var out OIDCContinueResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Outcome != outcome {
		t.Fatalf("authOIDCContinue = %d %s (errors %+v), want 200 outcome %s", w.Code, w.Body.String(), e.errs.all(), outcome)
	}
	session, _ := e.names()
	if c := cookieNamed(w, session); c == nil || c.Value == "" {
		t.Errorf("authOIDCContinue cookies %v, want the rotated session cookie", w.Result().Cookies())
	}
	e.requireContinueCleared(t, w)
}

// requireContinueCleared fails unless w clears the continuation cookie.
func (e *env) requireContinueCleared(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if c := cookieNamed(w, e.continueCookieName()); c == nil || c.MaxAge >= 0 {
		t.Errorf("continuation cookie %+v, want it cleared", c)
	}
}

// refusedContinue fails unless w refused the continue with code, cleared
// the continuation cookie and left alice unlinked.
func (e *env) refusedContinue(t *testing.T, w *httptest.ResponseRecorder, code access.Code) {
	t.Helper()
	if w.Code == http.StatusOK || e.lastCode() != code {
		t.Fatalf("authOIDCContinue = %d, errors %+v; want %s", w.Code, e.errs.all(), code)
	}
	e.requireContinueCleared(t, w)
	if got := e.user(t, "alice").OIDC; !got.IsZero() {
		t.Errorf("alice linked to %+v, want no link", got)
	}
	e.requireMethods(t, "alice", access.MethodPassword)
}

// RFC 6265bis §5.2 and §8.8: a SameSite=Strict cookie is not sent on the
// provider's cross-site return, and a Lax one is; a link or step-up commits
// only under the session that began it, at the callback or, without the
// session cookie, at the same-origin continue route.
func TestOIDCCallbackInitiatingSession(t *testing.T) {
	for _, route := range []string{"authOIDCStartLink", "authOIDCStartStepUp"} {
		t.Run("another_session_"+route, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
			b := e.signedInBrowser(t, "alice")
			if route == "authOIDCStartStepUp" {
				e.linkUser(t, "alice", idpIdentity(testIssuer))
			}
			e.createUser(t, "bob", access.RoleUser)
			w := e.sessionFlow(t, b, idp, route, "/settings", func() {
				b.jar.SetCookies(b.app, []*http.Cookie{e.sessionCookie(t, "bob")})
			})
			if loc := location(t, w); loc != "/settings?auth_error=auth_session_required" {
				t.Errorf("callback Location %q, want /settings?auth_error=auth_session_required", loc)
			}
			session, device := e.names()
			if cookieNamed(w, session) != nil || cookieNamed(w, device) != nil || cookieNamed(w, e.continueCookieName()) != nil {
				t.Errorf("callback cookies %v, want no session, device or continuation cookie", w.Result().Cookies())
			}
			if route == "authOIDCStartLink" && !e.user(t, "alice").OIDC.IsZero() || !e.user(t, "bob").OIDC.IsZero() {
				t.Errorf("links alice %+v, bob %+v; want the callback to link nobody", e.user(t, "alice").OIDC, e.user(t, "bob").OIDC)
			}
			e.requireMethods(t, "alice", access.MethodPassword)
			if p := e.principal(t, e.jarSession(t, b)); p.User.Username != "bob" {
				t.Errorf("the browser's session is %s's, want bob's", p.User.Username)
			}
		})
	}
	t.Run("own_session_finishes_at_the_callback", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice")
		w := e.sessionFlow(t, b, idp, "authOIDCStartLink", "/settings", nil)
		if loc := location(t, w); loc != "/settings?oidc=linked" {
			t.Errorf("callback Location %q, want /settings?oidc=linked", loc)
		}
		if cookieNamed(w, e.continueCookieName()) != nil {
			t.Errorf("callback cookies %v, want no continuation cookie", w.Result().Cookies())
		}
		e.requireLinkRotated(t, w, "alice")
	})
	t.Run("continue_links", func(t *testing.T) {
		e := strictEnv(t, new(atomic.Int64))
		b := e.strictReturn(t, "authOIDCStartLink")
		if got := e.user(t, "alice").OIDC; !got.IsZero() {
			t.Fatalf("alice linked to %+v at the callback, want no link before the continue", got)
		}
		w := e.oidcContinue(t, b)
		e.continued(t, w, ContinueLinked)
		if got := e.user(t, "alice").OIDC; got != idpIdentity(testIssuer) {
			t.Errorf("alice linked to %+v, want the IdP's identity", got)
		}
		e.requireLinkRotated(t, w, "alice")
	})
	t.Run("continue_steps_up", func(t *testing.T) {
		e := strictEnv(t, new(atomic.Int64))
		b := e.strictReturn(t, "authOIDCStartStepUp")
		e.requireMethods(t, "alice", access.MethodPassword)
		w := e.oidcContinue(t, b)
		e.continued(t, w, ContinueSteppedUp)
		session, device := e.names()
		if p := e.principal(t, cookieNamed(w, session)); p.Method != access.MethodOIDC || time.Since(p.AuthTime) > time.Minute {
			t.Errorf("rotated session by %s at %v, want oidc now", p.Method, p.AuthTime)
		}
		e.requireTrustedDevice(t, "alice", cookieNamed(w, device))
	})
	t.Run("continue_refuses_bob", func(t *testing.T) {
		e := strictEnv(t, new(atomic.Int64))
		b := e.strictReturn(t, "authOIDCStartLink")
		e.createUser(t, "bob", access.RoleUser)
		b.jar.SetCookies(b.app, []*http.Cookie{e.sessionCookie(t, "bob")})
		e.refusedContinue(t, e.oidcContinue(t, b), access.CodeSessionRequired)
		if got := e.user(t, "bob").OIDC; !got.IsZero() {
			t.Errorf("bob linked to %+v, want no link", got)
		}
	})
	t.Run("continue_refuses_no_session", func(t *testing.T) {
		e := strictEnv(t, new(atomic.Int64))
		b := e.strictReturn(t, "authOIDCStartLink")
		bare := newBrowser(t, cookieIn(t, b, e.continueCookieName()))
		e.refusedContinue(t, e.oidcContinue(t, bare), access.CodeSessionRequired)
	})
	t.Run("continue_refuses_a_rotated_session", func(t *testing.T) {
		e := strictEnv(t, new(atomic.Int64))
		b := e.strictReturn(t, "authOIDCStartLink")
		rt := e.route(t, "authStepUpPassword")
		if w := b.send(rt, b.request(rt, jsonBody(t, PasswordRequest{Password: testPassword}))); w.Code != http.StatusNoContent {
			t.Fatalf("authStepUpPassword = %d, want 204", w.Code)
		}
		e.refusedContinue(t, e.oidcContinue(t, b), access.CodeSessionRequired)
	})
	t.Run("continue_refuses_a_replay", func(t *testing.T) {
		e := strictEnv(t, new(atomic.Int64))
		b := e.strictReturn(t, "authOIDCStartLink")
		used := cookieIn(t, b, e.continueCookieName())
		e.continued(t, e.oidcContinue(t, b), ContinueLinked)
		rotated := e.jarSession(t, b)
		b.jar.SetCookies(b.app, []*http.Cookie{used})
		w := e.oidcContinue(t, b)
		if w.Code == http.StatusOK || e.lastCode() != access.CodeSessionRequired {
			t.Fatalf("replayed authOIDCContinue = %d, errors %+v; want auth_session_required", w.Code, e.errs.all())
		}
		e.requireContinueCleared(t, w)
		if got := e.jarSession(t, b); got.Value != rotated.Value {
			t.Error("the replay changed the browser's session cookie")
		}
		if p := e.principal(t, rotated); p.User.Username != "alice" {
			t.Errorf("the rotated session is %s's after the replay, want alice's", p.User.Username)
		}
	})
	t.Run("continue_refuses_after_two_minutes", func(t *testing.T) {
		skew := new(atomic.Int64)
		e := strictEnv(t, skew)
		b := e.strictReturn(t, "authOIDCStartLink")
		skew.Store(int64(2*time.Minute + time.Second))
		e.refusedContinue(t, e.oidcContinue(t, b), access.CodeNotFound)
	})
	t.Run("continue_refuses_no_continuation", func(t *testing.T) {
		e := strictEnv(t, new(atomic.Int64))
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice")
		w := e.oidcContinue(t, b)
		if w.Code == http.StatusOK || e.lastCode() != access.CodeNotFound {
			t.Fatalf("authOIDCContinue = %d, errors %+v; want auth_not_found", w.Code, e.errs.all())
		}
	})
	for name, edit := range map[string]func(*http.Request){
		"plain":            func(r *http.Request) {},
		"cross_site_fetch": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"direct_navigation": func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Site", "none")
		},
	} {
		t.Run("continue_refuses_"+name+"_and_keeps_the_cookie", func(t *testing.T) {
			e := strictEnv(t, new(atomic.Int64))
			b := e.strictReturn(t, "authOIDCStartLink")
			rt := e.route(t, "authOIDCContinue")
			origin := testOrigin
			if name == "plain" {
				origin = "http://app.example.com"
			}
			r := b.with(requestAt(origin, rt.Path, rt, ""))
			edit(r)
			w := do(rt, r)
			want := access.CodeCrossOrigin
			if name == "plain" {
				want = access.CodeHTTPSRequired
			}
			if w.Code == http.StatusOK || e.lastCode() != want {
				t.Fatalf("authOIDCContinue = %d, errors %+v; want %s", w.Code, e.errs.all(), want)
			}
			if c := cookieNamed(w, e.continueCookieName()); c != nil {
				t.Errorf("refused request set %+v, want the continuation cookie untouched", c)
			}
			if got := e.user(t, "alice").OIDC; !got.IsZero() {
				t.Errorf("alice linked to %+v, want no link", got)
			}
			e.continued(t, e.oidcContinue(t, b), ContinueLinked)
		})
	}
	t.Run("direct_link_rechecks_the_sessions_sign_in", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice")
		w := e.sessionFlow(t, b, idp, "authOIDCStartLink", "/settings", func() {
			e.editSessions(t, "alice", func(s *access.Session) { s.AuthTime = time.Now().Add(-11 * time.Minute) })
		})
		if loc := location(t, w); loc != "/settings?auth_error=auth_recent_auth_required" {
			t.Errorf("callback Location %q, want /settings?auth_error=auth_recent_auth_required", loc)
		}
		if got := e.user(t, "alice").OIDC; !got.IsZero() {
			t.Errorf("alice linked to %+v, want no link", got)
		}
	})
	t.Run("continue_rechecks_the_sessions_sign_in", func(t *testing.T) {
		e := strictEnv(t, new(atomic.Int64))
		b := e.strictReturn(t, "authOIDCStartLink")
		e.editSessions(t, "alice", func(s *access.Session) { s.AuthTime = time.Now().Add(-11 * time.Minute) })
		e.refusedContinue(t, e.oidcContinue(t, b), access.CodeRecentAuthRequired)
	})
}

// cookieIn is b's cookie named name, failing when b holds none.
func cookieIn(t testing.TB, b *browser, name string) *http.Cookie {
	t.Helper()
	for _, c := range b.jar.Cookies(b.app) {
		if c.Name == name {
			return &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	t.Fatalf("the browser holds no %s cookie", name)
	return nil
}
