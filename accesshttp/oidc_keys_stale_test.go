package accesshttp

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// OpenID Connect Core 1.0 §10.1.1: a provider can withdraw a signing key at
// any time, so from 7 days after the key set's last good fetch a sign-in or
// step-up callback lands auth_oidc_provider_unavailable, while a session signed in
// before keeps verifying from the store; the next good fetch ends it.
func TestOIDCKeysStaleAnswersUnavailable(t *testing.T) {
	e := newEnv(t, envOptions{})
	clk := &clock{}
	start := time.Now()
	clk.at.Store(&start)
	var jwksDown atomic.Bool
	var jwksCalls atomic.Int32
	idp := e.useIdPThrough(t, clk.now, func(next http.RoundTripper) http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/jwks" {
				jwksCalls.Add(1)
				if jwksDown.Load() {
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
				}
			}
			return next.RoundTrip(r)
		})
	})
	e.createUser(t, "alice@home", userRights)
	e.linkUser(t, "alice@home", idpIdentity(testIssuer))
	first := e.signInFlow(t, newBrowser(t), idp, "/home")
	if loc := location(t, first); loc != "/home" {
		t.Fatalf("the first sign-in landed %q, want /home", loc)
	}
	session, _ := e.names()
	sc := cookieNamed(first, session)

	jwksDown.Store(true)
	clk.advance(7 * 24 * time.Hour)
	if loc := location(t, e.signInFlow(t, newBrowser(t), idp, "/home")); loc != "/signin?auth_error=auth_oidc_provider_unavailable" {
		t.Errorf("a sign-in on a 7-day-old key set landed %q, want /signin?auth_error=auth_oidc_provider_unavailable", loc)
	}
	b := newBrowser(t, sc)
	if loc := location(t, e.sessionFlow(t, b, idp, "authOIDCStartStepUp", "/keys", nil)); loc != "/keys?auth_error=auth_oidc_provider_unavailable" {
		t.Errorf("a step-up on a 7-day-old key set landed %q, want /keys?auth_error=auth_oidc_provider_unavailable", loc)
	}
	if p := e.principal(t, sc); p.User.Username != "alice@home" {
		t.Errorf("the session signed in before is %s's, want alice's", p.User.Username)
	}
	if n := jwksCalls.Load(); n < 2 {
		t.Errorf("%d JWKS calls, want the stale set refetched", n)
	}

	jwksDown.Store(false)
	clk.advance(time.Minute)
	if loc := location(t, e.signInFlow(t, newBrowser(t), idp, "/home")); loc != "/home" {
		t.Errorf("a sign-in after a good fetch landed %q, want /home", loc)
	}
}

// The security standard's rule 12.5 and docs/oidc-checks.md "The key cache": when
// the provider rotates its signing key while its key set answers 503, the
// sign-in that needed the new key lands auth_oidc_provider_unavailable, the provider
// being down, never auth_oidc_failed as a forged token would; once the key
// set answers again the sign-in completes.
func TestOIDCKeyRolloverDuringOutageAnswersUnavailable(t *testing.T) {
	e := newEnv(t, envOptions{})
	clk := &clock{}
	start := time.Now()
	clk.at.Store(&start)
	var jwksDown atomic.Bool
	idp := e.useIdPThrough(t, clk.now, func(next http.RoundTripper) http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/jwks" && jwksDown.Load() {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
			}
			return next.RoundTrip(r)
		})
	})
	e.createUser(t, "alice@home", userRights)
	e.linkUser(t, "alice@home", idpIdentity(testIssuer))

	jwksDown.Store(true)
	idp.RotateKey()
	if loc := location(t, e.signInFlow(t, newBrowser(t), idp, "/home")); loc != "/signin?auth_error=auth_oidc_provider_unavailable" {
		t.Errorf("a sign-in under a key the down key set cannot serve landed %q, want /signin?auth_error=auth_oidc_provider_unavailable", loc)
	}

	jwksDown.Store(false)
	clk.advance(time.Minute)
	if loc := location(t, e.signInFlow(t, newBrowser(t), idp, "/home")); loc != "/home" {
		t.Errorf("a sign-in once the key set answers landed %q, want /home", loc)
	}
}
