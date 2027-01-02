package accesshttp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/sealed"
)

// linkedAlice is an env whose alice is linked to the default IdP's
// identity, and that IdP.
func linkedAlice(t *testing.T, o envOptions) (*env, *accesstest.IdP) {
	t.Helper()
	e := newEnv(t, o)
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	e.createUser(t, "alice@home", userRights)
	e.linkUser(t, "alice@home", idpIdentity(testIssuer))
	return e, idp
}

func TestOIDCSignInCallback(t *testing.T) {
	e, idp := linkedAlice(t, trustLimits)
	b := newBrowser(t)
	w := e.signInFlow(t, b, idp, "/home?tab=1")
	if loc := location(t, w); loc != "/home?tab=1" {
		t.Errorf("Location %q, want the sealed /home?tab=1", loc)
	}
	session, device := e.names()
	sc := cookieNamed(w, session)
	if sc == nil || sc.Value == "" || cookieNamed(w, device) == nil {
		t.Fatalf("Set-Cookie %v, want a session and a device cookie", w.Result().Cookies())
	}
	if p := e.principal(t, sc); p.User.Username != "alice@home" || p.Method != access.MethodOIDC {
		t.Errorf("session for %s by %s, want alice by oidc", p.User.Username, p.Method)
	}
	if sc.MaxAge != 0 {
		t.Errorf("session cookie Max-Age %d, want one the browser drops when it closes", sc.MaxAge)
	}
	if fc := cookieNamed(w, e.flowCookieName()); fc == nil || fc.MaxAge >= 0 {
		t.Errorf("flow cookie %v, want cleared", fc)
	}
	audits := e.audits.all()
	if len(audits) != 1 || audits[0].Kind != "oidc.callback.success" || audits[0].UserID != e.user(t, "alice@home").ID || audits[0].SessionID == "" {
		t.Errorf("audits %+v, want one oidc.callback.success for alice's session", audits)
	}
	e.requireKnownBrowser(t, "alice@home", cookieNamed(w, device))
}

// TestRecoverMounted: authOIDCStartRecover answers the provider URL, and
// its callback lands on SignInPath with the pending marker and the pending
// cookie alone under provisioning too, a fresh identity for the admin link
// (the standard's rule 6.4) and no account or session.
func TestRecoverMounted(t *testing.T) {
	e := newEnv(t, envOptions{rules: provisionOn})
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	users, err := e.mem.UserCount(t.Context())
	if err != nil {
		t.Fatalf("UserCount: %v", err)
	}
	b := newBrowser(t)
	rt := e.route(t, "authOIDCStartRecover")
	if rt.Method != http.MethodPost || rt.Path != "/api/auth/oidc/start/recover" || rt.Class != ClassPublic {
		t.Errorf("route %s %s class %v, want POST /api/auth/oidc/start/recover, public", rt.Method, rt.Path, rt.Class)
	}
	w := b.send(rt, request(rt, ""))
	var out OIDCStartResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.URL == "" {
		t.Fatalf("start = %d %q, want 200 OIDCStartResponse", w.Code, w.Body.String())
	}
	if set := setCookies(t, w); len(set) != 1 || set[e.flowCookieName()] == nil {
		t.Errorf("start set %v, want the flow cookie alone", w.Result().Cookies())
	}
	w = e.callback(t, b, authorize(t, idp, out.URL))
	if loc := location(t, w); loc != "/signin?oidc=not_linked" {
		t.Errorf("callback Location %q, want /signin?oidc=not_linked", loc)
	}
	set := setCookies(t, w)
	session, device := e.names()
	if c := set[e.pendingCookieName()]; c == nil || c.MaxAge <= 0 || set[session] != nil || set[device] != nil {
		t.Errorf("callback set %v, want the pending cookie and no session or device cookie", w.Result().Cookies())
	}
	if n, err := e.mem.UserCount(t.Context()); err != nil || n != users {
		t.Errorf("UserCount after the recovery = %d, %v; want %d", n, err, users)
	}
	pending := e.route(t, "authOIDCPending")
	got := decoded[PendingLinkResponse](t, e, b.send(pending, get(pending, "")), http.StatusOK)
	if !got.Fresh || got.CanCreate {
		t.Errorf("pending %+v, want fresh with no creation offered", got)
	}
}

func TestCallbackRedirects(t *testing.T) {
	stale := accesstest.IdPOptions{AuthTimeOffset: -time.Hour}
	// session runs one link or step-up flow from alice's session back to
	// target and returns the callback's Location.
	session := func(t *testing.T, o accesstest.IdPOptions, route, target string, linked bool) (*env, *httptest.ResponseRecorder) {
		t.Helper()
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, o, nil)
		b := e.signedInBrowser(t, "alice@home")
		if linked {
			e.linkUser(t, "alice@home", idpIdentity(testIssuer))
		}
		return e, e.sessionFlow(t, b, idp, route, target, nil)
	}
	t.Run("stepped_up", func(t *testing.T) {
		e := newEnv(t, trustLimits)
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		old := e.signedInBrowser(t, "alice@home")
		e.linkUser(t, "alice@home", idpIdentity(testIssuer))
		before := old.jar.Cookies(old.app)
		w := e.sessionFlow(t, old, idp, "authOIDCStartStepUp", "/keys?new=1", nil)
		if loc := location(t, w); loc != "/keys?new=1&oidc=stepped_up" {
			t.Errorf("Location %q, want /keys?new=1&oidc=stepped_up", loc)
		}
		name, device := e.names()
		sc := cookieNamed(w, name)
		if sc == nil || cookieNamed(w, device) == nil || slices.ContainsFunc(before, func(c *http.Cookie) bool { return c.Value == sc.Value }) {
			t.Fatalf("Set-Cookie %v, want a new session cookie and a device cookie", w.Result().Cookies())
		}
		if p := e.principal(t, sc); p.Method != access.MethodOIDC || time.Since(p.AuthTime) > time.Minute {
			t.Errorf("rotated session by %s at %v, want oidc now", p.Method, p.AuthTime)
		}
		if sc.MaxAge != 0 {
			t.Errorf("session cookie Max-Age %d, want one the browser drops when it closes", sc.MaxAge)
		}
		e.requireKnownBrowser(t, "alice@home", cookieNamed(w, device))
	})
	t.Run("link", func(t *testing.T) {
		e := newEnv(t, trustLimits)
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		w := e.sessionFlow(t, b, idp, "authOIDCStartLink", "/settings", nil)
		if loc := location(t, w); loc != "/settings?oidc=link" {
			t.Errorf("Location %q, want /settings?oidc=link", loc)
		}
		name, device := e.names()
		if cookieNamed(w, name) != nil || cookieNamed(w, device) != nil || !e.user(t, "alice@home").OIDC.IsZero() {
			t.Fatalf("the callback set %v and linked %+v, want no session and no link yet", w.Result().Cookies(), e.user(t, "alice@home").OIDC)
		}
		w = e.linkHeld(t, b)
		if got := e.user(t, "alice@home"); got.OIDC != idpIdentity(testIssuer) || got.OIDCName != accesstest.DefaultIdPEmail {
			t.Errorf("alice linked to %+v called %q, want the IdP's identity and email", got.OIDC, got.OIDCName)
		}
		var me MeResponse
		if json.Unmarshal(w.Body.Bytes(), &me) != nil || me.User.OIDCName != accesstest.DefaultIdPEmail || !me.User.OIDCLinked {
			t.Errorf("the answer %s, want the link and its name", w.Body)
		}
		e.requireLinkRotated(t, w, "alice@home")
	})
	for _, tc := range []struct {
		name, route, target, want string
		o                         accesstest.IdPOptions
		linked                    bool
	}{
		{"stale_link", "authOIDCStartLink", "/settings", "/settings?auth_error=auth_oidc_failed", stale, false},
		{"stale_step_up", "authOIDCStartStepUp", "/settings", "/settings?auth_error=auth_oidc_failed", stale, true},
		{"one_oidc_marker", "authOIDCStartLink", "/settings?oidc=x", "/settings?oidc=link", accesstest.IdPOptions{}, false},
		{"success_drops_auth_error", "authOIDCStartStepUp", "/p?auth_error=x", "/p?oidc=stepped_up", accesstest.IdPOptions{}, true},
		{"failure_drops_oidc", "authOIDCStartLink", "/p?oidc=stepped_up", "/p?auth_error=auth_oidc_failed", stale, false},
		{"other_pairs_survive", "authOIDCStartLink", "/x?a=%zz&b=1", "/x?a=%zz&b=1&oidc=link", accesstest.IdPOptions{}, false},
		{"fragment_kept", "authOIDCStartLink", "/a#x?y", "/a?oidc=link#x?y", accesstest.IdPOptions{}, false},
		{"fragment_dot_segments_kept", "authOIDCStartLink", "/settings#/../../admin", "/settings?oidc=link#/../../admin", accesstest.IdPOptions{}, false},
		{"non_ascii_escaped", "authOIDCStartLink", "/caf\u00e9#\u00e9", "/caf%C3%A9?oidc=link#%C3%A9", accesstest.IdPOptions{}, false},
		{"redirect_512_bytes", "authOIDCStartLink", "/" + strings.Repeat("a", 511), "/" + strings.Repeat("a", 511) + "?oidc=link", accesstest.IdPOptions{}, false},
		{"escaped_path_link", "authOIDCStartLink", "/A%2Fb?x=1", "/A%2Fb?x=1&oidc=link", accesstest.IdPOptions{}, false},
		{"escaped_path_step_up", "authOIDCStartStepUp", "/A%2Fb?x=1", "/A%2Fb?x=1&oidc=stepped_up", accesstest.IdPOptions{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, w := session(t, tc.o, tc.route, tc.target, tc.linked)
			if loc := location(t, w); loc != tc.want {
				t.Errorf("Location %q, want %q", loc, tc.want)
			}
		})
	}
	t.Run("sealed_path_bytes", func(t *testing.T) {
		app, err := url.Parse("https://app.example/")
		if err != nil {
			t.Fatal(err)
		}
		for _, seed := range []string{"/%2Fevil.com/|", "/%2f</@", "/%2F%2Fevil.com x", "/a#x?y", "/A%2Fb?x=1", "/settings#/../../admin", "/a/../b/", "/caf\u00e9#\u00e9", "/a\xff"} {
			sealed := access.ValidateRedirectURI(seed)
			for _, target := range []string{
				sealed,
				withMarker(sealed, markerOIDC, "link"),
				withMarker(sealed, markerOIDC, "stepped_up"),
				withMarker(sealed, markerError, "x"),
			} {
				w := httptest.NewRecorder()
				redirect(w, http.StatusFound, target)
				loc := w.Header().Get("Location")
				if want := asciiLocation(target); loc != want {
					t.Errorf("seed %q: Location %q, want %q", seed, loc, want)
				}
				ref, err := url.Parse(browserNormalised(loc))
				if err != nil {
					t.Errorf("seed %q: Location %q does not parse: %v", seed, loc, err)
					continue
				}
				if got := app.ResolveReference(ref); got.Scheme != "https" || got.Host != "app.example" {
					t.Errorf("seed %q: Location %q resolves to %s", seed, loc, got)
				}
			}
		}
	})
	t.Run("forged_flow_cookie", func(t *testing.T) {
		e, idp := linkedAlice(t, envOptions{})
		b := newBrowser(t)
		cb := authorize(t, idp, e.startSignIn(t, b, ""))
		b.jar.SetCookies(b.app, []*http.Cookie{{Name: e.flowCookieName(), Value: "forged"}})
		if loc := location(t, e.callback(t, b, cb)); loc != "/signin?auth_error=auth_oidc_state_lost" {
			t.Errorf("Location %q, want /signin?auth_error=auth_oidc_state_lost", loc)
		}
	})
	t.Run("sign_in_path_refused", func(t *testing.T) {
		for _, signIn := range []string{"", "https://evil.example/login", "//evil.example/login"} {
			handler := envOptions{handler: func(c *Config) { c.SignInPath = signIn }}
			e, idp := linkedAlice(t, handler)
			b := newBrowser(t)
			cb := authorize(t, idp, e.startSignIn(t, b, ""))
			b.jar.SetCookies(b.app, []*http.Cookie{{Name: e.flowCookieName(), Value: "forged"}})
			if loc := location(t, e.callback(t, b, cb)); loc != "/?auth_error=auth_oidc_state_lost" {
				t.Errorf("SignInPath %q: failure Location %q, want /?auth_error=auth_oidc_state_lost", signIn, loc)
			}
			e = newEnv(t, handler)
			idp = e.useIdP(t, accesstest.IdPOptions{}, nil)
			if loc := location(t, e.signInFlow(t, newBrowser(t), idp, "")); loc != "/?oidc=not_linked" {
				t.Errorf("SignInPath %q: not-linked Location %q, want /?oidc=not_linked", signIn, loc)
			}
		}
	})
	t.Run("provider_changed", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		sealer := sealed.NewEphemeral()
		idp := e.useIdP(t, accesstest.IdPOptions{}, sealer)
		b := e.signedInBrowser(t, "alice@home")
		w := e.sessionFlow(t, b, idp, "authOIDCStartLink", "/settings", func() {
			e.useIdP(t, accesstest.IdPOptions{URL: "https://idp2.example.com"}, sealer)
		})
		if loc := location(t, w); loc != "/signin?auth_error=auth_oidc_failed" {
			t.Errorf("Location %q, want /signin?auth_error=auth_oidc_failed: the flow never opened", loc)
		}
	})
	t.Run("redirect_too_long", func(t *testing.T) {
		for _, route := range []string{"authOIDCStartSignIn", "authOIDCStartLink", "authOIDCStartStepUp"} {
			e := newEnv(t, envOptions{})
			e.useIdP(t, accesstest.IdPOptions{}, nil)
			b := e.signedInBrowser(t, "alice@home")
			e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			rt := e.route(t, route)
			w := b.send(rt, request(rt, jsonBody(t, RedirectRequest{Redirect: "/" + strings.Repeat("a", 512)})))
			errs := e.errs.all()
			if w.Code != http.StatusBadRequest || len(errs) != 1 || errs[0].Code != access.CodeInvalidBody || errs[0].Reason != "redirect_too_long" {
				t.Errorf("%s: status %d errors %+v, want 400 invalid_body redirect_too_long", route, w.Code, errs)
			}
			if fc := cookieNamed(w, e.flowCookieName()); fc != nil {
				t.Errorf("%s set the flow cookie %v", route, fc)
			}
		}
	})
	t.Run("sign_in_redirect", func(t *testing.T) {
		for _, tc := range []struct{ redirect, want string }{
			{"/ok", "/ok"},
			{"", "/"},
			{"//evil.com", "/"},
			{"/settings#/../../admin", "/settings#/../../admin"},
			{"/#/../\r/evil.com", "/"},
			{"/caf\u00e9#\u00e9", "/caf%C3%A9#%C3%A9"},
		} {
			e, idp := linkedAlice(t, envOptions{})
			if loc := location(t, e.signInFlow(t, newBrowser(t), idp, tc.redirect)); loc != tc.want {
				t.Errorf("%q: Location %q, want %q", tc.redirect, loc, tc.want)
			}
		}
	})
	t.Run("not_linked", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		w := e.signInFlow(t, newBrowser(t), idp, "")
		if loc := location(t, w); loc != "/signin?oidc=not_linked" {
			t.Errorf("Location %q, want /signin?oidc=not_linked", loc)
		}
		pc := cookieNamed(w, e.pendingCookieName())
		if pc == nil || pc.Value == "" {
			t.Fatalf("Set-Cookie %v, want the pending cookie", w.Result().Cookies())
		}
		if pc.MaxAge != 600 || !pc.HttpOnly || pc.SameSite != http.SameSiteLaxMode {
			t.Errorf("pending cookie %+v, want HttpOnly, Lax, Max-Age 600", pc)
		}
	})
}

func TestCrossSiteOIDCStart(t *testing.T) {
	for _, route := range []string{"authOIDCStartLink", "authOIDCStartStepUp"} {
		for name, set := range map[string]func(*http.Request){
			"sec_fetch_site_cross_site": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
			"sec_fetch_site_same_site":  func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
			"sec_fetch_site_none":       func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "none") },
			"foreign_origin":            func(r *http.Request) { r.Header.Del("Sec-Fetch-Site"); r.Header.Set("Origin", evilOrigin) },
		} {
			t.Run(route+"/"+name, func(t *testing.T) {
				e := newEnv(t, envOptions{})
				e.useIdP(t, accesstest.IdPOptions{}, nil)
				b := e.signedInBrowser(t, "alice@home")
				e.linkUser(t, "alice@home", idpIdentity(testIssuer))
				rt := e.route(t, route)
				r := request(rt, jsonBody(t, RedirectRequest{Redirect: "/settings"}))
				set(r)
				w := b.send(rt, r)
				errs := e.errs.all()
				if w.Code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeCrossOrigin {
					t.Errorf("status %d errors %+v, want 403 auth_cross_origin", w.Code, errs)
				}
				if fc := cookieNamed(w, e.flowCookieName()); fc != nil {
					t.Errorf("flow cookie %v set", fc)
				}
				if strings.Contains(w.Body.String(), "authorize") || w.Header().Get("Location") != "" {
					t.Errorf("an IdP redirect was answered: %q %q", w.Header().Get("Location"), w.Body.String())
				}
			})
		}
		t.Run(route+"/get", func(t *testing.T) {
			e := newEnv(t, envOptions{})
			rt := e.route(t, route)
			if w := do(rt, get(rt, "")); w.Code != http.StatusMethodNotAllowed {
				t.Errorf("GET %s = %d, want 405", route, w.Code)
			}
		})
	}
}

// TestSignInStartIsAGuardedPost: the security standard's rule 11.3 has the
// start of every flow prove it came from the app's own origin, by
// Sec-Fetch-Site: same-origin (W3C Fetch Metadata) or an exact Origin, and
// refuses one with neither; a start a cross-site page can trigger sets a
// flow cookie for a login CSRF (RFC 9700 section 4.7.1). The sign-in start
// is a POST answering the provider URL, whose query carries the state and
// nonce that bind the callback (OpenID Connect Core 1.0 section 3.1.2.1).
func TestSignInStartIsAGuardedPost(t *testing.T) {
	start := func(t *testing.T) (*env, Route) {
		t.Helper()
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		return e, e.route(t, "authOIDCStartSignIn")
	}
	t.Run("get", func(t *testing.T) {
		_, rt := start(t)
		w := do(rt, get(rt, "redirect=/x"))
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost || len(w.Result().Cookies()) != 0 {
			t.Errorf("GET = %d Allow %q Set-Cookie %v, want 405 Allow POST and none", w.Code, w.Header().Get("Allow"), w.Result().Cookies())
		}
	})
	for name, set := range map[string]func(*http.Request){
		"cross_site":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"foreign_origin": func(r *http.Request) { r.Header.Del("Sec-Fetch-Site"); r.Header.Set("Origin", evilOrigin) },
		"neither":        func(r *http.Request) { r.Header.Del("Sec-Fetch-Site"); r.Header.Del("Origin") },
	} {
		t.Run(name, func(t *testing.T) {
			e, rt := start(t)
			r := signInStart(t, rt, "/x")
			set(r)
			w := do(rt, r)
			errs := e.errs.all()
			if w.Code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeCrossOrigin || len(w.Result().Cookies()) != 0 {
				t.Errorf("= %d errors %+v Set-Cookie %v, want 403 auth_cross_origin and none", w.Code, errs, w.Result().Cookies())
			}
		})
	}
	t.Run("same_origin", func(t *testing.T) {
		e, rt := start(t)
		w := do(rt, signInStart(t, rt, "/x"))
		u, err := url.Parse(startURL(t, w))
		if err != nil || !strings.HasPrefix(u.String(), testIssuer) || u.Query().Get("state") == "" || u.Query().Get("nonce") == "" {
			t.Errorf("url %v (%v), want the provider's authorization URL with a state and a nonce", u, err)
		}
		if fc := cookieNamed(w, e.flowCookieName()); fc == nil || fc.Value == "" {
			t.Errorf("Set-Cookie %v, want the flow cookie", w.Result().Cookies())
		}
	})
}

func TestOIDCProviderSwap(t *testing.T) {
	e := newEnv(t, envOptions{})
	b := e.signedInBrowser(t, "alice@home")
	starts := func(t *testing.T) []*httptest.ResponseRecorder {
		t.Helper()
		link := e.route(t, "authOIDCStartLink")
		return []*httptest.ResponseRecorder{
			b.send(e.route(t, "authOIDCStartSignIn"), signInStart(t, e.route(t, "authOIDCStartSignIn"), "")),
			b.send(link, request(link, jsonBody(t, RedirectRequest{}))),
		}
	}
	for _, w := range starts(t) {
		if w.Code != http.StatusBadRequest || len(w.Result().Cookies()) != 0 {
			t.Errorf("OIDC off: status %d Set-Cookie %v, want 400 and none", w.Code, w.Result().Cookies())
		}
	}
	cb := do(e.route(t, "authOIDCCallback"), e.bareCallback(t))
	if loc := location(t, cb); loc != "/signin?auth_error=auth_oidc_unavailable" || len(cb.Result().Cookies()) != 0 {
		t.Errorf("OIDC off callback: Location %q Set-Cookie %v, want /signin?auth_error=auth_oidc_unavailable and none", loc, cb.Result().Cookies())
	}
	for _, er := range e.errs.all() {
		if er.Code != access.CodeOIDCUnavailable {
			t.Errorf("OIDC off answered %s, want auth_oidc_unavailable", er.Code)
		}
	}
	first := e.useIdP(t, accesstest.IdPOptions{}, nil)
	for _, w := range starts(t) {
		if fc := cookieNamed(w, e.flowCookieName()); fc == nil || fc.Value == "" {
			t.Errorf("first provider: status %d, no flow cookie named %s", w.Code, e.flowCookieName())
		}
	}
	authURL := e.startSignIn(t, b, "")
	cbReq := authorize(t, first, authURL)
	e.useIdP(t, accesstest.IdPOptions{URL: "https://idp2.example.com"}, nil)
	if loc := location(t, e.callback(t, b, cbReq)); loc != "/signin?auth_error=auth_oidc_state_lost" {
		t.Errorf("flow begun under the first provider, finished under the second with its own sealer: Location %q, want auth_oidc_state_lost", loc)
	}
}

func TestFlowSealerAcrossRebuild(t *testing.T) {
	e := newEnv(t, envOptions{})
	sealer := sealed.NewEphemeral()
	idp := e.useIdP(t, accesstest.IdPOptions{}, sealer)
	e.createUser(t, "alice@home", userRights)
	e.linkUser(t, "alice@home", idpIdentity(testIssuer))
	for _, tc := range []struct {
		name   string
		sealer *sealed.Sealer
		want   string
	}{
		{"same_sealer", sealer, "/home"},
		{"nil_sealer", nil, "/signin?auth_error=auth_oidc_state_lost"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBrowser(t)
			cb := authorize(t, idp, e.startSignIn(t, b, "/home"))
			e.provider.Store(newProvider(t, idp, tc.sealer))
			if loc := location(t, e.callback(t, b, cb)); loc != tc.want {
				t.Errorf("Location %q, want %q", loc, tc.want)
			}
			e.provider.Store(newProvider(t, idp, sealer))
		})
	}
}

func TestOIDCStartFloodNoState(t *testing.T) {
	cs := &countingStore{}
	e := newEnv(t, envOptions{edit: func(c *account.Config) { cs.wrap(c.Store); c.Store = cs }})
	e.useIdP(t, accesstest.IdPOptions{}, nil)
	limit := ratelimit.DefaultConfig().Request.Limit
	rt := e.route(t, "authOIDCStartSignIn")
	before := cs.calls.Load()
	var admitted, refused int
	for range 1000 {
		w := do(rt, signInStart(t, rt, ""))
		switch {
		case w.Code == http.StatusOK:
			admitted++
		case w.Code == http.StatusTooManyRequests && len(w.Result().Cookies()) == 0:
			refused++
		default:
			t.Fatalf("start = %d with Set-Cookie %v, want 200 or a cookieless 429", w.Code, w.Result().Cookies())
		}
	}
	if admitted != limit || refused != 1000-limit {
		t.Errorf("%d admitted, %d refused, want %d and %d", admitted, refused, limit, 1000-limit)
	}
	if n := cs.calls.Load() - before; n != 0 {
		t.Errorf("the flood made %d store calls, want none", n)
	}
	errs := e.errs.all()
	if len(errs) != refused || slices.ContainsFunc(errs, func(er access.Error) bool { return er.Code != access.CodeRateLimited }) {
		t.Errorf("%d refusals not all rate_limited: %+v", len(errs), errs[:min(3, len(errs))])
	}
}

func TestHEADRefused(t *testing.T) {
	e := newEnv(t, envOptions{limits: ipLimit})
	e.useIdP(t, accesstest.IdPOptions{}, nil)
	for name, allow := range map[string]string{"authOIDCStartSignIn": http.MethodPost, "authOIDCCallback": http.MethodGet} {
		rt := e.route(t, name)
		w := do(rt, httptest.NewRequest(http.MethodHead, testOrigin+rt.Path, nil))
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != allow || len(w.Result().Cookies()) != 0 {
			t.Errorf("HEAD %s = %d Allow %q Set-Cookie %v, want 405 Allow %s and none", name, w.Code, w.Header().Get("Allow"), w.Result().Cookies(), allow)
		}
	}
	// ipLimit admits one request: the HEADs charged nothing.
	b := newBrowser(t)
	if authURL := e.startSignIn(t, b, ""); !strings.HasPrefix(authURL, testIssuer) {
		t.Errorf("the start after the HEADs answered %q, want the IdP", authURL)
	}
}

func TestNotLinkedIdenticalShape(t *testing.T) {
	answer := func(t *testing.T, nameExists bool) (status int, loc, body string, cookies []string) {
		t.Helper()
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		if nameExists {
			e.createUser(t, accesstest.DefaultIdPEmail, userRights)
		}
		w := e.signInFlow(t, newBrowser(t), idp, "")
		value := regexp.MustCompile(`^([^=]+)=([^;]*)`)
		for _, sc := range w.Result().Header.Values("Set-Cookie") {
			m := value.FindStringSubmatch(sc)
			cookies = append(cookies, m[1]+"=<"+strconv.Itoa(len(m[2]))+" bytes>"+strings.TrimPrefix(sc, m[0]))
		}
		return w.Code, w.Header().Get("Location"), w.Body.String(), cookies
	}
	s1, l1, b1, c1 := answer(t, true)
	s2, l2, b2, c2 := answer(t, false)
	if s1 != s2 || l1 != l2 || b1 != b2 || !slices.Equal(c1, c2) {
		t.Errorf("name exists: %d %q %q %v\nname missing: %d %q %q %v", s1, l1, b1, c1, s2, l2, b2, c2)
	}
	if l1 != "/signin?oidc=not_linked" {
		t.Errorf("Location %q, want /signin?oidc=not_linked", l1)
	}
}

func TestExchangeErrorClassAudited(t *testing.T) {
	failure := func(t *testing.T, e *env) access.AuditEvent {
		t.Helper()
		audits := e.audits.all()
		if len(audits) != 1 || audits[0].Kind != "oidc.callback.failure" {
			t.Fatalf("audits %+v, want one oidc.callback.failure", audits)
		}
		return audits[0]
	}
	t.Run("exchange_failed", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{Token: accesstest.IdPEndpoint{BodyBytes: 2 << 20}}, nil)
		w := e.signInFlow(t, newBrowser(t), idp, "")
		if loc := location(t, w); loc != "/signin?auth_error=auth_oidc_provider_unavailable" {
			t.Errorf("Location %q, want auth_oidc_provider_unavailable", loc)
		}
		if ev := failure(t, e); ev.Reason != "exchange_failed" {
			t.Errorf("Reason %q, want exchange_failed", ev.Reason)
		}
	})
	t.Run("provider_error", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := newBrowser(t)
		state := authState(t, e.startSignIn(t, b, ""))
		const description = "the-provider-said-something-private"
		r := get(e.route(t, "authOIDCCallback"), "state="+state+"&error=access_denied&error_description="+description)
		w := e.callback(t, b, r)
		if loc := location(t, w); loc != "/signin?auth_error=auth_oidc_failed" {
			t.Errorf("Location %q, want auth_oidc_failed", loc)
		}
		ev := failure(t, e)
		if ev.Reason != "provider_error:access_denied" || strings.Contains(ev.Reason+ev.Username+ev.Kind, description) {
			t.Errorf("audit %+v, want Reason provider_error:access_denied and no error_description", ev)
		}
	})
}

// authState is the state parameter of an authorization URL.
func authState(t *testing.T, authURL string) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("authorization URL %q: %v", authURL, err)
	}
	return u.Query().Get("state")
}

func TestCallbackPassesDecodedQuery(t *testing.T) {
	q, err := decodeQuery(specNamed(t, "authOIDCCallback"), httptest.NewRequest(http.MethodGet, "/cb?state=s&code=c&error=e&iss=https%3A%2F%2Fidp.example.com&session_state=z", nil))
	if err != nil {
		t.Fatalf("decodeQuery: %v", err)
	}
	if got := q.Interface(); got != (OIDCCallbackQuery{State: "s", Code: "c", Error: "e"}) {
		t.Errorf("decoded %+v, want exactly state, code and error", got)
	}
	// code is the callback query the IdP sent for a fresh sign-in flow, and
	// its browser.
	code := func(t *testing.T, e *env, idp *accesstest.IdP) (*browser, url.Values) {
		t.Helper()
		b := newBrowser(t)
		return b, authorize(t, idp, e.startSignIn(t, b, "/home")).URL.Query()
	}
	for _, tc := range []struct {
		name  string
		query func(v url.Values) string
		want  string
		ended bool
	}{
		{"iss_ignored", func(v url.Values) string { return v.Encode() }, "/home", true},
		{"state_wrong", func(v url.Values) string {
			return "state=other&code=" + v.Get("code")
		}, "/signin?auth_error=auth_oidc_failed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, idp := linkedAlice(t, envOptions{})
			b, v := code(t, e, idp)
			if !v.Has("iss") {
				t.Fatalf("the IdP's redirect carries no iss: %v", v)
			}
			w := e.callback(t, b, get(e.route(t, "authOIDCCallback"), tc.query(v)))
			if loc := location(t, w); loc != tc.want {
				t.Errorf("Location %q, want %q", loc, tc.want)
			}
			if fc := cookieNamed(w, e.flowCookieName()); tc.ended != (fc != nil && fc.MaxAge < 0) || (!tc.ended && fc != nil) {
				t.Errorf("flow cookie %v, want cleared %t and otherwise untouched", fc, tc.ended)
			}
		})
	}
}

// TestPendingTooLarge oversizes the one group the admission rule lists, which
// the pending link carries whole: the callback answers auth_oidc_failed with
// pending_too_large and sets no pending cookie, whether or not the token's
// email names a user.
func TestPendingTooLarge(t *testing.T) {
	group := strings.Repeat("u", 4<<10)
	lists := func(r *account.Rules) {
		r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{group}}
	}
	for _, exists := range []bool{true, false} {
		t.Run("local_user_"+map[bool]string{true: "yes", false: "no"}[exists], func(t *testing.T) {
			e := newEnv(t, envOptions{rules: lists})
			idp := e.useIdP(t, accesstest.IdPOptions{Groups: []string{group}}, nil)
			if exists {
				e.createUser(t, accesstest.DefaultIdPEmail, userRights)
			}
			w := e.signInFlow(t, newBrowser(t), idp, "")
			if loc := location(t, w); loc != "/signin?auth_error=auth_oidc_failed" {
				t.Errorf("Location %q, want /signin?auth_error=auth_oidc_failed", loc)
			}
			if pc := cookieNamed(w, e.pendingCookieName()); pc != nil {
				t.Errorf("pending cookie %v set", pc)
			}
			audits := e.audits.all()
			if len(audits) != 1 || audits[0].Reason != "pending_too_large" {
				t.Errorf("audits %+v, want one with Reason pending_too_large", audits)
			}
			if recs := e.logs.Records("access.oidc.pending_too_long"); len(recs) != 1 || recs[0].Level != slog.LevelWarn {
				t.Errorf("logs %v, want one WARN", recs)
			}
		})
	}
}

func TestOIDCPendingRoutes(t *testing.T) {
	notLinked := func(t *testing.T) (*env, *browser) {
		t.Helper()
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		if loc := location(t, e.signInFlow(t, b, idp, "")); loc != "/signin?oidc=not_linked" {
			t.Fatalf("Location %q, want not_linked", loc)
		}
		return e, b
	}
	t.Run("pending_shows_identity", func(t *testing.T) {
		e, b := notLinked(t)
		rt := e.route(t, "authOIDCPending")
		w := b.send(rt, get(rt, ""))
		var got PendingLinkResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("status %d body %q, want 200 PendingLinkResponse", w.Code, w.Body.String())
		}
		want := PendingLinkResponse{Attempt: got.Attempt, Issuer: testIssuer, UsernameHint: accesstest.DefaultIdPEmail}
		if got != want || len(got.Attempt) != 22 {
			t.Errorf("pending %+v, want %+v", got, want)
		}
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("Set-Cookie %v on a passive read", w.Result().Cookies())
		}
	})
	t.Run("link_consumes", func(t *testing.T) {
		e, b := notLinked(t)
		e.confirmIn(t, b)
		rt := e.route(t, "authOIDCLinkPending")
		w := b.send(rt, request(rt, attemptBody(t, b.attempt(t, e))))
		var me MeResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &me) != nil {
			t.Fatalf("status %d body %q, want 200 MeResponse", w.Code, w.Body.String())
		}
		if !me.User.OIDCLinked || !me.Methods.OIDCLinked || !me.Methods.OIDCAvailable || me.CanLinkOIDC || me.User.Username != "alice@home" {
			t.Errorf("Me %+v, want alice linked with OIDC available", me)
		}
		if got := e.user(t, "alice@home").OIDC; got != idpIdentity(testIssuer) {
			t.Errorf("alice linked to %+v, want the pending identity", got)
		}
		if pc := cookieNamed(w, e.pendingCookieName()); pc == nil || pc.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want cleared", pc)
		}
		e.requireLinkRotated(t, w, "alice@home")
	})
	t.Run("pending_does_not_open", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		other := newEnv(t, envOptions{})
		other.useIdP(t, accesstest.IdPOptions{}, nil)
		foreign := other.notLinkedCookie(t).Value
		for name, value := range map[string]string{"forged": "forged", "foreign_sealer": foreign} {
			rt := e.route(t, "authOIDCPending")
			r := get(rt, "")
			r.AddCookie(&http.Cookie{Name: e.pendingCookieName(), Value: value})
			w := do(rt, r)
			errs := e.errs.all()
			if w.Code != http.StatusNotFound || len(errs) == 0 || errs[len(errs)-1].Code != access.CodeNotFound {
				t.Errorf("%s: status %d errors %+v, want 404 not_found", name, w.Code, errs)
			}
			if len(w.Result().Cookies()) != 0 {
				t.Errorf("%s: Set-Cookie %v, want the cookie left as it is", name, w.Result().Cookies())
			}
		}
	})
	t.Run("store_error_rolls_back", func(t *testing.T) {
		var inUpdate, single atomic.Bool
		e := newEnv(t, envOptions{edit: func(c *account.Config) {
			c.Store = passkeyReadsFail{Store: c.Store, inUpdate: &inUpdate, single: &single}
		}})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		if loc := location(t, e.signInFlow(t, b, idp, "")); loc != "/signin?oidc=not_linked" {
			t.Fatalf("Location %q, want not_linked", loc)
		}
		e.confirmIn(t, b)
		rt := e.route(t, "authOIDCLinkPending")
		body := attemptBody(t, b.attempt(t, e))
		inUpdate.Store(true)
		w := b.send(rt, request(rt, body))
		inUpdate.Store(false)
		if errs := e.errs.all(); w.Code != http.StatusServiceUnavailable || len(errs) != 1 || errs[0].Code != access.CodeAccountsUnavailable {
			t.Errorf("status %d errors %+v, want 503 accounts_unavailable", w.Code, errs)
		}
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("Set-Cookie %v on a link that rolled back", w.Result().Cookies())
		}
		if got := e.user(t, "alice@home").OIDC; !got.IsZero() {
			t.Errorf("alice linked to %+v by a rolled-back link", got)
		}
		single.Store(true)
		w = b.send(rt, request(rt, body))
		var me MeResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &me) != nil || !me.Methods.OIDCLinked {
			t.Errorf("retry with reads outside the Update failing: status %d body %q, want 200 with the committed view", w.Code, w.Body.String())
		}
	})
	t.Run("refused_link_keeps_cookie", func(t *testing.T) {
		e, b := notLinked(t)
		e.confirmIn(t, b)
		e.linkUser(t, "alice@home", otherIdentity)
		rt := e.route(t, "authOIDCLinkPending")
		w := b.send(rt, request(rt, attemptBody(t, b.attempt(t, e))))
		if errs := e.errs.all(); w.Code != http.StatusConflict || len(errs) != 1 || errs[0].Code != access.CodeAlreadyLinked {
			t.Errorf("status %d errors %+v, want 409 auth_already_linked", w.Code, errs)
		}
		if pc := cookieNamed(w, e.pendingCookieName()); pc != nil {
			t.Errorf("pending cookie %v touched by a refused link", pc)
		}
	})
	t.Run("unlink", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		e.linkUser(t, "alice@home", idpIdentity(testIssuer))
		rt := e.route(t, "authOIDCUnlink")
		if w := b.send(rt, request(rt, "")); w.Code != http.StatusNoContent {
			t.Errorf("unlink = %d, want 204", w.Code)
		}
		if got := e.user(t, "alice@home").OIDC; !got.IsZero() {
			t.Errorf("alice still linked to %+v", got)
		}
	})
	t.Run("plain_refused", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		sealed := e.notLinkedCookie(t)
		rt := e.route(t, "authOIDCPending")
		r := requestAt(plainOrigin, rt.Path, rt, "", &http.Cookie{Name: e.pendingCookieName(), Value: sealed.Value})
		w := do(rt, r)
		if errs := e.errs.all(); w.Code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeHTTPSRequired {
			t.Errorf("plain pending read: status %d errors %+v body %q, want 403 auth_https_required", w.Code, errs, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("Set-Cookie %v, want the pending cookie left as it is", w.Result().Cookies())
		}
	})
	t.Run("oidc_off", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		rt := e.route(t, "authOIDCPending")
		r := get(rt, "")
		r.AddCookie(e.notLinkedCookie(t))
		e.provider.Store(nil)
		w := do(rt, r)
		want := access.NewError(access.CodeOIDCUnavailable, "", nil).Status
		if errs := e.errs.all(); w.Code != want || len(errs) != 1 || errs[0].Code != access.CodeOIDCUnavailable {
			t.Errorf("pending read with OIDC off: status %d errors %+v, want %d auth_oidc_unavailable", w.Code, errs, want)
		}
	})
	t.Run("charges_limiter", func(t *testing.T) {
		read := func(t *testing.T, e *env) errcode.Code {
			t.Helper()
			before := len(e.errs.all())
			rt := e.route(t, "authOIDCPending")
			do(rt, get(rt, ""))
			if errs := e.errs.all()[before:]; len(errs) == 1 {
				return errs[0].Code
			}
			return ""
		}
		two := newEnv(t, envOptions{limits: func(c *ratelimit.Config) { c.Request = ratelimit.Rate{Limit: 2, Window: c.Request.Window} }})
		two.useIdP(t, accesstest.IdPOptions{}, nil)
		if got := read(t, two); got != access.CodeNotFound {
			t.Fatalf("first read answered %q, want not_found", got)
		}
		two.spendRequest(t)
		if got := read(t, two); got != access.CodeRateLimited {
			t.Errorf("a read after the window's second request answered %q, want rate_limited: one read is one request", got)
		}
		one := newEnv(t, limited)
		one.useIdP(t, accesstest.IdPOptions{}, nil)
		read(t, one)
		if got := read(t, one); got != access.CodeRateLimited {
			t.Errorf("the second read under a window of one answered %q, want rate_limited", got)
		}
	})
}

// passkeyReadsFail is a Store whose PasskeysByUserID fails inside an Update
// while inUpdate is set, and inside a View while single is set.
type passkeyReadsFail struct {
	account.Store
	inUpdate, single *atomic.Bool
}

func (s passkeyReadsFail) View(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.View(ctx, func(tx account.Tx) error { return fn(passkeyReadsFailTx{Tx: tx, armed: s.single}) })
}

func (s passkeyReadsFail) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.Update(ctx, func(tx account.Tx) error { return fn(passkeyReadsFailTx{Tx: tx, armed: s.inUpdate}) })
}

type passkeyReadsFailTx struct {
	account.Tx
	armed *atomic.Bool
}

func (t passkeyReadsFailTx) PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error) {
	if t.armed.Load() {
		return nil, errPasskeyRead
	}
	return t.Tx.PasskeysByUserID(ctx, userID)
}

var errPasskeyRead = errors.New("test store: passkey read failed")
