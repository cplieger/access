package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
)

// requireTrust checks the one session name holds and the cookie w set for it:
// a trusted device's stays in the browser, any other goes when it closes.
func (e *env) requireTrust(t *testing.T, w *httptest.ResponseRecorder, name string, trusted bool) *http.Cookie {
	t.Helper()
	sessions, err := e.mem.SessionsByUserID(t.Context(), e.user(t, name).ID)
	if err != nil || len(sessions) != 1 || sessions[0].TrustedDevice != trusted {
		t.Fatalf("%s's sessions = %+v, %v; want one, trusted %t", name, sessions, err, trusted)
	}
	limit := access.DefaultIdleTimeout
	maxAge := 0
	if trusted {
		limit, maxAge = access.DefaultTrustedIdleTimeout, trustedCookieMaxAge
	}
	if s := sessions[0]; s.IdleCap != limit || s.AbsoluteCap != 0 {
		t.Errorf("the session's caps = %v and %v, want %v and no fixed end", s.IdleCap, s.AbsoluteCap, limit)
	}
	session, _ := e.names()
	c := cookieNamed(w, session)
	if c == nil || c.MaxAge != maxAge {
		t.Fatalf("session cookie %v, want Max-Age %d", c, maxAge)
	}
	me := decoded[MeResponse](t, e, do(e.route(t, "authMe"), request(e.route(t, "authMe"), "", c)), http.StatusOK)
	if me.Session.TrustedDevice != trusted {
		t.Errorf("me says trusted %t, want %t", me.Session.TrustedDevice, trusted)
	}
	return c
}

func TestTheTickAtTheSignIn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		header  []string
		trusted bool
	}{
		"no_header": {}, "true": {header: []string{"true"}, trusted: true}, "false": {header: []string{"false"}}, "one": {header: []string{"1"}}, "upper_case": {header: []string{"TRUE"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{})
			e.createUser(t, "alice@home", userRights)
			r := e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
			r.Header[TrustedDeviceHeader] = tc.header
			e.requireTrust(t, do(e.route(t, "authLoginPassword"), r), "alice@home", tc.trusted)
		})
	}
}

// The request that completes the sign-in says it, and a change of the session
// later keeps it whatever its own header says.
func TestTheTickAtTheLastStepAndAfter(t *testing.T) {
	t.Parallel()
	e := newEnv(t, totpOn)
	r := e.pendingTOTPFinish(t, e.recoveredTicket(t, "alice@home"))
	r.Header.Set(TrustedDeviceHeader, "true")
	c := e.requireTrust(t, do(e.route(t, "authPendingTOTPFinish"), r), "alice@home", true)
	w := do(e.route(t, "authPasswordSet"), e.post(t, "authPasswordSet", passwordSetBody(t, testPassword, newPassword), c))
	e.requireTrust(t, w, "alice@home", true)
}

// At the provider the start says it, and the way back, a link the provider
// sends, cannot.
func TestTheTickThroughTheProvider(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ start, callback, trusted bool }{
		"start": {start: true, trusted: true}, "neither": {}, "callback_alone": {callback: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, idp := linkedAlice(t, envOptions{})
			b := newBrowser(t)
			rt := e.route(t, "authOIDCStartSignIn")
			start := signInStart(t, rt, "/")
			if tc.start {
				start.Header.Set(TrustedDeviceHeader, "true")
			}
			cb := authorize(t, idp, startURL(t, b.send(rt, start)))
			if tc.callback {
				cb.Header.Set(TrustedDeviceHeader, "true")
			}
			e.requireTrust(t, e.callback(t, b, cb), "alice@home", tc.trusted)
		})
	}
}

// An account made after the way back keeps what the start said, though the
// page of the name says nothing.
func TestTheTickThroughAPendingLink(t *testing.T) {
	t.Parallel()
	e := newEnv(t, provisioning)
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	e.createUser(t, accesstest.DefaultIdPEmail, userRights)
	b := newBrowser(t)
	rt := e.route(t, "authOIDCStartSignIn")
	start := signInStart(t, rt, "/")
	start.Header.Set(TrustedDeviceHeader, "true")
	e.callback(t, b, authorize(t, idp, startURL(t, b.send(rt, start))))
	create := e.route(t, "authOIDCCreatePending")
	w := b.send(create, request(create, jsonBody(t, PendingCreateRequest{Attempt: b.attempt(t, e), Username: "alice_2@home"})))
	e.requireTrust(t, w, "alice_2@home", true)
}
