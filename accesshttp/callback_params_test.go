package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/masked"
)

// useIdPThrough starts an IdP presenting testIssuer, its clock now (nil:
// time.Now), and makes the Provider Rules.OIDC resolves to, its outbound
// calls carried by wrap of the IdP's transport and its clock now too.
func (e *env) useIdPThrough(t testing.TB, now func() time.Time, wrap func(next http.RoundTripper) http.RoundTripper) *accesstest.IdP {
	t.Helper()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: testIssuer, Now: now})
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: masked.NewSecret(idp.ClientSecret()),
		RedirectURL: testCallback, HTTPClient: &http.Client{Transport: wrap(idp.Client().Transport)}, Name: "Authelia", Now: now,
	})
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	e.provider.Store(p)
	e.idp = idp
	return idp
}

// countingTokens wraps a transport, counting the token calls it carries in n.
func countingTokens(n *atomic.Int32) func(http.RoundTripper) http.RoundTripper {
	return func(next http.RoundTripper) http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/token" {
				n.Add(1)
			}
			return next.RoundTrip(r)
		})
	}
}

// RFC 6749 §3.1 and §4.1.2 with erratum 5708, OpenID Connect Core 1.0
// §3.1.2.5 and RFC 9207 §2.4: a callback that repeats a parameter those
// define, or carries a code beside an error, is refused before any token
// call, landing a link or step-up on its own page; a repeated parameter
// none defines changes nothing. A callback carrying the flow's own state
// once ends that flow, whatever else it repeats; a repeated state names no
// flow, so that refusal leaves the browser's flow cookie (RFC 6749 §10.12:
// a callback that is not the flow's changes nothing of it).
func TestOIDCCallbackStrictParameters(t *testing.T) {
	// signIn is an env whose alice is linked, its token-call count, and a
	// fresh sign-in flow's browser and the callback query the IdP sent.
	signIn := func(t *testing.T) (*env, *atomic.Int32, *browser, url.Values) {
		t.Helper()
		e := newEnv(t, envOptions{})
		var tokens atomic.Int32
		idp := e.useIdPThrough(t, nil, countingTokens(&tokens))
		e.createUser(t, "alice@home", userRights)
		e.linkUser(t, "alice@home", idpIdentity(testIssuer))
		b := newBrowser(t)
		v := authorize(t, idp, e.startSignIn(t, b, "/home")).URL.Query()
		if !v.Has("code") || !v.Has("state") || !v.Has("iss") {
			t.Fatalf("the IdP's redirect carries %v, want code, state and iss", v)
		}
		return e, &tokens, b, v
	}
	refused := func(t *testing.T, e *env, tokens *atomic.Int32, w *httptest.ResponseRecorder, want string, ended bool) {
		t.Helper()
		if loc := location(t, w); loc != want {
			t.Errorf("Location %q, want %q", loc, want)
		}
		if fc := cookieNamed(w, e.flowCookieName()); ended != (fc != nil && fc.MaxAge < 0) || (!ended && fc != nil) {
			t.Errorf("flow cookie %v, want cleared %t and otherwise untouched", fc, ended)
		}
		if n := tokens.Load(); n != 0 {
			t.Errorf("%d token calls, want 0", n)
		}
		session, _ := e.names()
		if sc := cookieNamed(w, session); sc != nil && sc.Value != "" {
			t.Errorf("session cookie %v, want none", sc)
		}
		if audits := e.audits.all(); len(audits) != 1 || audits[0].Kind != "oidc.callback.failure" || audits[0].Reason != ReasonFlowInvalid {
			t.Errorf("audits %+v, want one oidc.callback.failure with Reason %s", audits, ReasonFlowInvalid)
		}
	}
	for _, tc := range []struct {
		name  string
		query func(v url.Values) string
	}{
		{"state_twice", func(v url.Values) string { return v.Encode() + "&state=" + url.QueryEscape(v.Get("state")) }},
		{"code_twice", func(v url.Values) string { return v.Encode() + "&code=" + url.QueryEscape(v.Get("code")) }},
		{"iss_twice", func(v url.Values) string { return v.Encode() + "&iss=" + url.QueryEscape(v.Get("iss")) }},
		{"error_twice", func(v url.Values) string {
			return "state=" + url.QueryEscape(v.Get("state")) + "&error=access_denied&error=access_denied"
		}},
		{"error_description_twice", func(v url.Values) string { return v.Encode() + "&error_description=a&error_description=b" }},
		{"error_uri_twice", func(v url.Values) string {
			return v.Encode() + "&error_uri=https%3A%2F%2Fidp.example.com%2Fe&error_uri=https%3A%2F%2Fidp.example.com%2Fe"
		}},
		{"code_with_error", func(v url.Values) string { return v.Encode() + "&error=access_denied" }},
		{"code_malformed_beside", func(v url.Values) string { return v.Encode() + "&code=%ZZ" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, tokens, b, v := signIn(t)
			w := e.callback(t, b, get(e.route(t, "authOIDCCallback"), tc.query(v)))
			refused(t, e, tokens, w, "/signin?auth_error=auth_oidc_failed", tc.name != "state_twice")
		})
	}
	for name, extra := range map[string]string{"once_each": "", "unknown_repeated": "&session_state=a&session_state=b"} {
		t.Run(name, func(t *testing.T) {
			e, tokens, b, v := signIn(t)
			w := e.callback(t, b, get(e.route(t, "authOIDCCallback"), v.Encode()+extra))
			if loc := location(t, w); loc != "/home" {
				t.Errorf("Location %q, want /home", loc)
			}
			if n := tokens.Load(); n != 1 {
				t.Errorf("%d token calls, want 1", n)
			}
		})
	}
	for _, tc := range []struct {
		name, route, target, repeat string
		linked                      bool
	}{
		{"link_state_twice", "authOIDCStartLink", "/settings", "state", false},
		{"step_up_code_twice", "authOIDCStartStepUp", "/keys", "code", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			var tokens atomic.Int32
			idp := e.useIdPThrough(t, nil, countingTokens(&tokens))
			b := e.signedInBrowser(t, "alice@home")
			if tc.linked {
				e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			}
			v := authorize(t, idp, e.startSession(t, b, tc.route, tc.target)).URL.Query()
			w := e.callback(t, b, get(e.route(t, "authOIDCCallback"), v.Encode()+"&"+tc.repeat+"="+url.QueryEscape(v.Get(tc.repeat))))
			refused(t, e, &tokens, w, tc.target+"?auth_error=auth_oidc_failed", tc.repeat != "state")
			if got := e.user(t, "alice@home").OIDC; tc.linked != (got == idpIdentity(testIssuer)) {
				t.Errorf("alice linked to %+v after the refused callback", got)
			}
		})
	}
}
