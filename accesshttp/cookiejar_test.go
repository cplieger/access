package accesshttp

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// The companion cookies' lifetimes in seconds.
const (
	deviceSeconds  = 180 * 24 * 60 * 60
	flowSeconds    = 10 * 60
	pendingSeconds = 10 * 60
)

// jarNames are the four cookie names a request to the app uses.
type jarNames struct{ session, device, flow, pending string }

func (e *env) jarNames() jarNames {
	cfg := e.authn.Cookie()
	name := func(suffix string) string {
		d := cfg.Derive(suffix, http.SameSiteLaxMode)
		return d.CookieName()
	}
	return jarNames{session: cfg.CookieName(), device: name("device"), flow: name("oidc"), pending: name("oidc_pending")}
}

// setCookies parses every Set-Cookie line of w, by cookie name.
func setCookies(t testing.TB, w *httptest.ResponseRecorder) map[string]*http.Cookie {
	t.Helper()
	out := map[string]*http.Cookie{}
	for _, line := range w.Header().Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			t.Fatalf("Set-Cookie %q: %v", line, err)
		}
		if out[c.Name] != nil {
			t.Errorf("Set-Cookie sets %s twice", c.Name)
		}
		out[c.Name] = c
	}
	return out
}

// walked is what cookieWalk's browser was sent: the last cookie set under
// each name, a clear excluded.
type walked struct {
	b   *browser
	set map[string]*http.Cookie
}

// cookieWalk is the cookie-jar run from a new browser at origin: alice,
// who must exist, signs in by password, an OIDC sign-in for an identity no
// user holds leaves a pending link, and a link flow begins and is left
// open. Each step must set only its own cookies, and the jar must end
// holding four, its session still alice's.
func (e *env) cookieWalk(t *testing.T, idp *accesstest.IdP, origin string) walked {
	t.Helper()
	n := e.jarNames()
	wk := walked{b: newBrowserAt(t, origin), set: map[string]*http.Cookie{}}
	step := func(what string, rt Route, r *http.Request, status int, names ...string) (*httptest.ResponseRecorder, map[string]*http.Cookie) {
		t.Helper()
		w := wk.b.send(rt, r)
		if w.Code != status {
			t.Fatalf("%s at %s: status %d, errors %+v, want %d", what, origin, w.Code, e.errs.all(), status)
		}
		got := setCookies(t, w)
		if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, slices.Sorted(slices.Values(names))) {
			t.Fatalf("%s at %s set %v, want exactly %v", what, origin, keys, names)
		}
		for name, c := range got {
			if c.MaxAge >= 0 {
				wk.set[name] = c
			}
		}
		return w, got
	}
	login := e.route(t, "authLoginPassword")
	_, signed := step("password sign-in", login, wk.b.request(login, signInBody(t, "alice@home")), http.StatusOK, n.session, n.device, n.flow, n.pending)
	for _, name := range []string{n.flow, n.pending} {
		if signed[name].MaxAge >= 0 {
			t.Errorf("password sign-in at %s set %q, want it cleared", origin, signed[name].Raw)
		}
	}
	start := e.route(t, "authOIDCStartSignIn")
	w, _ := step("OIDC sign-in start", start, wk.b.request(start, jsonBody(t, RedirectRequest{})), http.StatusOK, n.flow)
	cb := authorize(t, idp, startURL(t, w))
	callback := e.route(t, "authOIDCCallback")
	w, got := step("OIDC callback", callback, httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin+cb.URL.RequestURI(), nil), http.StatusFound, n.flow, n.pending)
	if loc := w.Header().Get("Location"); loc != "/signin?oidc=not_linked" {
		t.Fatalf("callback at %s landed on %q, want /signin?oidc=not_linked", origin, loc)
	}
	if got[n.flow].MaxAge >= 0 {
		t.Errorf("callback at %s set the flow cookie %q, want it cleared", origin, got[n.flow].Raw)
	}
	link := e.route(t, "authOIDCStartLink")
	step("link start", link, wk.b.request(link, jsonBody(t, RedirectRequest{Redirect: "/settings"})), http.StatusOK, n.flow)

	var held []string
	values := map[string]bool{}
	for _, c := range wk.b.jar.Cookies(wk.b.app) {
		held = append(held, c.Name)
		values[c.Value] = true
	}
	if want := slices.Sorted(slices.Values([]string{n.session, n.device, n.flow, n.pending})); !slices.Equal(slices.Sorted(slices.Values(held)), want) || len(values) != len(want) {
		t.Errorf("jar at %s holds %v with %d distinct values, want %v, each its own", origin, held, len(values), want)
	}
	if me := e.meOf(t, wk.b); me.User.Username != "alice@home" {
		t.Errorf("the jar's session at %s is %s's, want alice's", origin, me.User.Username)
	}
	return wk
}

// meOf is the authMe answer to b's cookies, which must be 200.
func (e *env) meOf(t *testing.T, b *browser) MeResponse {
	t.Helper()
	rt := e.route(t, "authMe")
	return decoded[MeResponse](t, e, b.send(rt, b.request(rt, "")), http.StatusOK)
}

// jarSession is b's session cookie.
func (e *env) jarSession(t *testing.T, b *browser) *http.Cookie {
	t.Helper()
	name := e.jarNames().session
	for _, c := range b.jar.Cookies(b.app) {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("the jar holds no %s", name)
	return nil
}

func TestCookieJarCoexistence(t *testing.T) {
	t.Run("four_cookies", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, "alice@home", userRights)
		wk := e.cookieWalk(t, idp, testOrigin)
		want := []string{"__Host-auth_session", "__Host-auth_session_device", "__Host-auth_session_oidc", "__Host-auth_session_oidc_pending"}
		if got := slices.Sorted(maps.Keys(wk.set)); !slices.Equal(got, want) {
			t.Errorf("cookies %v, want %v", got, want)
		}
	})
	abandoned := func(route string) func(t *testing.T) {
		return func(t *testing.T) {
			e := newEnv(t, envOptions{})
			e.useIdP(t, accesstest.IdPOptions{}, nil)
			b := e.signedInBrowser(t, "alice@home")
			if route == "authOIDCStartStepUp" {
				e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			}
			before := e.jarSession(t, b)
			rt := e.route(t, route)
			w := b.send(rt, b.request(rt, jsonBody(t, RedirectRequest{Redirect: "/settings"})))
			if keys := slices.Sorted(maps.Keys(setCookies(t, w))); w.Code != http.StatusOK || !slices.Equal(keys, []string{e.flowCookieName()}) {
				t.Fatalf("start: status %d set %v, want 200 setting the flow cookie alone", w.Code, keys)
			}
			b.jar.SetCookies(b.app, []*http.Cookie{{Name: e.flowCookieName(), Path: "/", MaxAge: -1}})
			if after := e.jarSession(t, b); after.Value != before.Value {
				t.Errorf("an abandoned flow replaced the session cookie")
			}
			if me := e.meOf(t, b); me.Session.ID != e.sessionIDOf(t, before) {
				t.Errorf("session after an abandoned flow is %q, want the original %q", me.Session.ID, e.sessionIDOf(t, before))
			}
		}
	}
	t.Run("abandoned_link", abandoned("authOIDCStartLink"))
	t.Run("abandoned_step_up", abandoned("authOIDCStartStepUp"))
	t.Run("completed_link", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		if loc := location(t, e.sessionFlow(t, b, idp, "authOIDCStartLink", "/settings", nil)); loc != "/settings?oidc=link" {
			t.Fatalf("link landed on %q, want /settings?oidc=link", loc)
		}
		e.linkHeld(t, b)
		if me := e.meOf(t, b); !me.User.OIDCLinked {
			t.Errorf("after the link the jar's session shows %+v, want alice linked", me.User)
		}
	})
	t.Run("completed_step_up", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		e.linkUser(t, "alice@home", idpIdentity(testIssuer))
		before := e.jarSession(t, b)
		if loc := location(t, e.sessionFlow(t, b, idp, "authOIDCStartStepUp", "/settings", nil)); loc != "/settings?oidc=stepped_up" {
			t.Fatalf("step-up landed on %q, want /settings?oidc=stepped_up", loc)
		}
		after := e.jarSession(t, b)
		if after.Value == before.Value || e.authenticates(t, before) {
			t.Errorf("a step-up left the session cookie unrotated")
		}
		if me := e.meOf(t, b); me.Session.ID != e.sessionIDOf(t, after) || me.Session.Method != access.MethodOIDC {
			t.Errorf("after the step-up the jar's session is %+v, want the rotated one, by oidc", me.Session)
		}
	})
}

// refusedScope is the cookies of a sign-in that the provider refuses because the app
// asked for a lasting key.
func (e *env) refusedScope(t *testing.T) map[string]*http.Cookie {
	t.Helper()
	b := newBrowserAt(t, testOrigin)
	start := e.route(t, "authOIDCStartSignIn")
	u := startURL(t, b.send(start, b.request(start, jsonBody(t, RedirectRequest{}))))
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	back := testCallback + "?state=" + url.QueryEscape(parsed.Query().Get("state")) + "&error=invalid_scope"
	set := setCookies(t, b.send(e.route(t, "authOIDCCallback"), httptest.NewRequestWithContext(t.Context(), http.MethodGet, back, nil)))
	maps.DeleteFunc(set, func(_ string, c *http.Cookie) bool { return c.MaxAge < 0 })
	return set
}

// TestCookieNamesAreTheSetOnes: CookieConfig.Names is exactly the set of
// cookies a password sign-in with its device cookie, a single sign-on flow, a
// pending link, a sign-in that the provider refuses over a scope and an authenticator
// app's enrolment set, the session cookie first, so a plain listener
// that refuses those names refuses every cookie access sets.
func TestCookieNamesAreTheSetOnes(t *testing.T) {
	for name, o := range map[string]envOptions{"default": {}, "own_name": ownCookie} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, with(totpOn, o))
			idp := e.useIdP(t, accesstest.IdPOptions{LastingKeys: true}, nil)
			e.createUser(t, "alice@home", userRights)
			set := e.cookieWalk(t, idp, testOrigin).set
			maps.Copy(set, e.refusedScope(t))
			maps.Copy(set, setCookies(t, do(e.route(t, "authTOTPBegin"), e.post(t, "authTOTPBegin", "", e.sessionCookie(t, "alice@home")))))
			cfg := e.authn.Cookie()
			names := cfg.Names()
			if len(names) == 0 || names[0] != cfg.CookieName() {
				t.Fatalf("Names() = %q, want the session cookie %q first", names, cfg.CookieName())
			}
			if got, want := slices.Sorted(slices.Values(names)), slices.Sorted(maps.Keys(set)); !slices.Equal(got, want) {
				t.Errorf("Names() = %q, want the names the flows set, %q", got, want)
			}
		})
	}
}

// plainOrigins are the plain-HTTP hosts an app's port can be reached at:
// loopback and a LAN address.
var plainOrigins = []string{"http://localhost", "http://192.168.1.77:9847"}

// strictCookie is a session cookie of the app's own name set Strict, with
// single sign-on unwired, as account.New requires of a Strict cookie.
var strictCookie = envOptions{
	authn: func(_ *env, c *access.Config) {
		c.Cookie = access.CookieConfig{Name: "app_session", SameSite: http.SameSiteStrictMode}
	},
	edit: unwireOIDC,
}

// ownCookie is a session cookie of the app's own name, Lax.
var ownCookie = envOptions{authn: func(_ *env, c *access.Config) {
	c.Cookie = access.CookieConfig{Name: "app_session"}
}}

// TestCookiesHTTPSOnly walks the HTTPS origin's four cookies, each
// __Host- and Secure (RFC 6265bis sec. 4.1.3.2), and refuses a password
// sign-in at each plain origin with 403 auth_https_required and no cookie;
// the HTTPS session presented there is refused the same way.
func TestCookiesHTTPSOnly(t *testing.T) {
	e := newEnv(t, ownCookie)
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	e.createUser(t, "alice@home", userRights)
	want := map[string]http.SameSite{
		"__Host-app_session":              http.SameSiteLaxMode,
		"__Host-app_session_device":       http.SameSiteLaxMode,
		"__Host-app_session_oidc":         http.SameSiteLaxMode,
		"__Host-app_session_oidc_pending": http.SameSiteLaxMode,
	}
	set := e.cookieWalk(t, idp, testOrigin).set
	if got := slices.Sorted(maps.Keys(set)); !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
		t.Fatalf("cookies %v, want %v", got, slices.Sorted(maps.Keys(want)))
	}
	for name, c := range set {
		if !c.Secure || c.SameSite != want[name] {
			t.Errorf("%q, want Secure and SameSite %v", c.Raw, want[name])
		}
	}
	session := set["__Host-app_session"]
	me := e.route(t, "authMe")
	login := e.route(t, "authLoginPassword")
	for _, origin := range plainOrigins {
		w := do(login, requestAt(origin, login.Path, login, signInBody(t, "alice@home")))
		if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: sign-in status %d, Set-Cookie %v; want 403 and none", origin, w.Code, w.Result().Cookies())
		}
		if w := do(me, requestAt(origin, me.Path, me, "", &http.Cookie{Name: session.Name, Value: session.Value})); w.Code != http.StatusForbidden {
			t.Errorf("the HTTPS session presented at %s: status %d, want 403", origin, w.Code)
		}
	}
	if w := do(me, requestAt(testOrigin, me.Path, me, "", &http.Cookie{Name: session.Name, Value: session.Value})); w.Code != http.StatusOK {
		t.Errorf("the HTTPS session presented over HTTPS: status %d, want 200", w.Code)
	}
}

// sessionCookieCases are the passthrough cases whose answer sets a session
// cookie: all but the refused sign-in, the key-authenticated mint, which
// has no session to rotate, a link's callback, which leaves the link to the
// person's yes, and a temporary password's replacements, which issue none.
func sessionCookieCases() []passthroughCase {
	sessionless := []string{"key_mint_key", "oidc_link", "set_credential_password", "set_credential_passkey"}
	return slices.DeleteFunc(passthroughCases(), func(c passthroughCase) bool { return c.want != "" || slices.Contains(sessionless, c.name) })
}

// TestSessionCookieLifetimeHTTP pins each cookie's lifetime on a secure
// request: every route's session cookie, each companion, and a clear.
func TestSessionCookieLifetimeHTTP(t *testing.T) {
	t.Run("routes", func(t *testing.T) {
		for _, tc := range sessionCookieCases() {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				e := newEnv(t, tc.opts)
				got := setCookies(t, tc.run(t, e))
				sessionName, deviceName := e.names()
				session := got[sessionName]
				if session == nil || session.Value == "" {
					t.Fatalf("Set-Cookie %v, want a session cookie", slices.Sorted(maps.Keys(got)))
				}
				if session.MaxAge != 0 || strings.Contains(session.Raw, "Max-Age") || strings.Contains(session.Raw, "Expires") {
					t.Errorf("session cookie %q, want one the browser drops when it closes", session.Raw)
				}
				if d := got[deviceName]; d != nil && d.MaxAge != deviceSeconds {
					t.Errorf("device cookie %q, want Max-Age %d", d.Raw, deviceSeconds)
				}
			})
		}
	})
	t.Run("companions_keep_their_lifetimes", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, "alice@home", userRights)
		wk := e.cookieWalk(t, idp, testOrigin)
		n := e.jarNames()
		for name, seconds := range map[string]int{n.session: 0, n.device: deviceSeconds, n.flow: flowSeconds, n.pending: pendingSeconds} {
			if c := wk.set[name]; c.MaxAge != seconds {
				t.Errorf("%q, want Max-Age %d", c.Raw, seconds)
			}
		}
	})
	t.Run("clear_sends_max_age_zero", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		w := do(e.route(t, "authLogout"), e.post(t, "authLogout", "", e.aliceSession(t)))
		sessionName, _ := e.names()
		if c := setCookies(t, w)[sessionName]; c == nil || !strings.Contains(c.Raw, "Max-Age=0") {
			t.Errorf("logout's session Set-Cookie %v, want Max-Age=0", c)
		}
	})
}

// requireFailureOnBrowser checks that a password failure presenting device
// counts on that browser: under trustLimits a failure of a new one spends
// name's whole budget of those, so the new browser's sign-in after it is
// admitted only when the failure counted on the known one.
func (e *env) requireFailureOnBrowser(t *testing.T, name string, device *http.Cookie) {
	t.Helper()
	if device == nil || device.Value == "" {
		t.Fatal("no device cookie set")
	}
	rt := e.route(t, "authLoginPassword")
	wrong := jsonBody(t, LoginRequest{Username: name, Password: "not-" + testPassword})
	if w := do(rt, e.post(t, "authLoginPassword", wrong, &http.Cookie{Name: device.Name, Value: device.Value})); w.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong password presenting the device cookie answered %d, want 401", w.Code)
	}
	if w := do(rt, e.post(t, "authLoginPassword", signInBody(t, name))); w.Code != http.StatusOK {
		t.Errorf("a new browser's sign-in after that failure answered %d, errors %+v; want 200, the failure counted on the known one", w.Code, e.errs.all())
	}
}

// lockable lets one window of new browsers' failures reach FailureCap, which
// the default account rate, below it, masks first.
func lockable(c *ratelimit.Config) {
	c.Account = ratelimit.Rate{Limit: account.FailureCap, Window: time.Hour}
}

// lockNewBrowsers signs alice in from a browser, which keeps its device cookie,
// then fails FailureCap password attempts without one from as many addresses,
// which locks alice's password for new browsers under lockable. waited ends the wait that
// each asks for.
func (e *env) lockNewBrowsers(t *testing.T, waited func()) *browser {
	t.Helper()
	b := newBrowser(t)
	login := e.route(t, "authLoginPassword")
	if w := b.send(login, b.request(login, signInBody(t, "alice@home"))); w.Code != http.StatusOK {
		t.Fatalf("browser sign-in: status %d, errors %+v", w.Code, e.errs.all())
	}
	wrong := jsonBody(t, LoginRequest{Username: "alice@home", Password: "not-" + testPassword})
	for i := range account.FailureCap {
		r := e.post(t, "authLoginPassword", wrong)
		r.RemoteAddr = fmt.Sprintf("198.18.%d.%d:4000", i/200, i%200+1)
		if w := do(login, r); w.Code != http.StatusUnauthorized {
			t.Fatalf("a new browser's failure %d: status %d, errors %+v, want 401", i, w.Code, e.errs.all())
		}
		waited()
	}
	return b
}

// requireNewBrowsersLocked checks that alice's password is locked for new
// browsers, by the limiter's full window when limiter is set (a 401 whose
// audit names account_limited), else by the persisted failure cap alone,
// that /me shows the lock, and that b, presenting its device cookie, still
// signs in.
func (e *env) requireNewBrowsersLocked(t *testing.T, b *browser, limiter bool) {
	t.Helper()
	login := e.route(t, "authLoginPassword")
	r := e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
	r.RemoteAddr = "198.18.9.9:4000"
	w := do(login, r)
	errs, audits := e.errs.all(), e.audits.all()
	if len(errs) == 0 || len(audits) == 0 {
		t.Fatalf("a new browser's sign-in answered %d with no refusal recorded", w.Code)
	}
	last, audit := errs[len(errs)-1], audits[len(audits)-1]
	switch {
	case limiter:
		if w.Code != http.StatusUnauthorized || last.Code != access.CodeInvalidCredentials || audit.Reason != "account_limited" {
			t.Errorf("a new browser's sign-in answered %d %+v, audit %+v; want 401 from the limiter's full window (account_limited)", w.Code, last, audit)
		}
	case w.Code != http.StatusUnauthorized || last.Code != access.CodeInvalidCredentials || audit.Reason != "method_locked":
		t.Errorf("a new browser's sign-in answered %d %+v, audit %+v; want 401 from the persisted lock (method_locked)", w.Code, last, audit)
	}
	if locks := e.meOf(t, b).Methods.Locks; !slices.Equal(locks, []access.Method{access.MethodPassword}) {
		t.Errorf("locks %v, want the password alone", locks)
	}
	if w := b.send(login, b.request(login, signInBody(t, "alice@home"))); w.Code != http.StatusOK {
		t.Errorf("the known browser's sign-in answered %d, errors %+v; want 200", w.Code, e.errs.all())
	}
}

func TestDeviceCookieEveryMethod(t *testing.T) {
	methods := []struct {
		run  func(t *testing.T, e *env) *httptest.ResponseRecorder
		name string
	}{
		{name: "password_sign_in", run: func(t *testing.T, e *env) *httptest.ResponseRecorder {
			e.createUser(t, "alice@home", userRights)
			return do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", signInBody(t, "alice@home")))
		}},
		{name: "passkey_sign_in", run: func(t *testing.T, e *env) *httptest.ResponseRecorder {
			return do(e.route(t, "authLoginPasskeyFinish"), e.loginFinish(t, nil))
		}},
		{name: "oidc_sign_in", run: func(t *testing.T, e *env) *httptest.ResponseRecorder {
			idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
			e.createUser(t, "alice@home", userRights)
			e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			return e.signInFlow(t, newBrowser(t), idp, "")
		}},
		{name: "password_step_up", run: func(t *testing.T, e *env) *httptest.ResponseRecorder {
			cookie := e.aliceSession(t)
			return do(e.route(t, "authStepUpPassword"), e.post(t, "authStepUpPassword", jsonBody(t, PasswordRequest{Password: testPassword}), cookie))
		}},
		{name: "passkey_step_up", run: func(t *testing.T, e *env) *httptest.ResponseRecorder {
			cookie := e.aliceSession(t)
			return do(e.route(t, "authStepUpPasskeyFinish"), e.stepUpFinish(t, cookie, e.enrol(t, "alice@home"), nil, nil))
		}},
		{name: "oidc_step_up", run: func(t *testing.T, e *env) *httptest.ResponseRecorder {
			idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
			b := e.signedInBrowser(t, "alice@home")
			e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			return e.sessionFlow(t, b, idp, "authOIDCStartStepUp", "/settings", nil)
		}},
	}
	t.Run("methods", func(t *testing.T) {
		for _, tc := range methods {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				e := newEnv(t, with(trustLimits, passkeys))
				w := tc.run(t, e)
				if w.Code >= http.StatusBadRequest || (w.Code == http.StatusFound && redirectedCode(t, w) != "") {
					t.Fatalf("status %d, errors %+v, Location %q; want success", w.Code, e.errs.all(), w.Header().Get("Location"))
				}
				_, deviceName := e.names()
				device := cookieNamed(w, deviceName)
				e.requireFailureOnBrowser(t, "alice@home", device)
				e.requireKnownBrowser(t, "alice@home", device)
			})
		}
	})
	t.Run("one_browser_over_two_methods", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, "alice@home", userRights)
		e.linkUser(t, "alice@home", idpIdentity(testIssuer))
		stored := func(want int) access.Browser {
			t.Helper()
			u, found, err := e.mem.UserByUsername(t.Context(), "alice@home")
			if err != nil || !found {
				t.Fatalf("UserByUsername = %t, %v", found, err)
			}
			list, err := accesstest.Direct(e.mem).BrowsersByUserID(t.Context(), u.ID)
			if err != nil || len(list) != want {
				t.Fatalf("alice's browsers = %+v, %v, want %d", list, err, want)
			}
			return list[0]
		}
		b := newBrowser(t)
		login := e.route(t, "authLoginPassword")
		b.send(login, b.request(login, signInBody(t, "alice@home")))
		first := stored(1)
		e.signInFlow(t, b, idp, "")
		if again := stored(1); again.ID != first.ID || again.TokenHash.Equal(first.TokenHash) {
			t.Errorf("after an OIDC sign-in the browser is %+v, want %s with another cookie", again, first.ID)
		}
		e.signInFlow(t, newBrowser(t), idp, "")
		stored(2)
	})
	// A known browser is a row of the store, so it outlives the program and
	// every key it holds.
	t.Run("new_browsers_locked", func(t *testing.T) {
		var later atomic.Int64
		first := newEnv(t, envOptions{limits: lockable, edit: func(c *account.Config) {
			c.Now = func() time.Time { return time.Now().Add(time.Duration(later.Load())) }
		}})
		first.createUser(t, "root@home", adminRights)
		first.createUser(t, "alice@home", userRights)
		b := first.lockNewBrowsers(t, func() { later.Add(int64(12 * time.Hour)) })
		first.requireNewBrowsersLocked(t, b, true)
		if err := first.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		rebuilt := newEnv(t, envOptions{limits: lockable, mem: first.mem})
		rebuilt.requireNewBrowsersLocked(t, b, false)
	})
}
