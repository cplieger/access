package accesshttp

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// TestSignInAccountWindowMounted is the standard's rule 1.7 at the route:
// once others filled a name's window of attempts without a device cookie,
// a sign-in on it answers as one on a fresh name, in status, code, reason
// and Retry-After, the right password included. Only the audit event names
// the window.
func TestSignInAccountWindowMounted(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOptions{limits: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 2, Window: time.Hour} }})
	e.createUser(t, "alice@home", access.RoleUser)
	login := func(username, password, peer string) (*httptest.ResponseRecorder, access.Error) {
		t.Helper()
		r := e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: username, Password: password}))
		r.RemoteAddr = peer
		before := len(e.errs.all())
		w := do(e.route(t, "authLoginPassword"), r)
		errs := e.errs.all()
		if len(errs) != before+1 {
			t.Fatalf("%s from %s = %d with no refusal, want one", username, peer, w.Code)
		}
		return w, errs[len(errs)-1]
	}
	for _, peer := range []string{"198.51.100.1:1000", "198.51.100.2:1000"} {
		login("alice@home", "not-the-password-1", peer)
	}
	full, fullErr := login("alice@home", testPassword, "203.0.113.9:1000")
	fresh, freshErr := login("nobody", testPassword, "203.0.113.9:1000")
	if full.Code != fresh.Code || fullErr.Code != freshErr.Code || fullErr.Reason != freshErr.Reason || fullErr.RetryAfter != freshErr.RetryAfter {
		t.Errorf("a full window answers %d %s %q retry %s, a fresh name %d %s %q retry %s; want the same answer", full.Code, fullErr.Code, fullErr.Reason, fullErr.RetryAfter, fresh.Code, freshErr.Code, freshErr.Reason, freshErr.RetryAfter)
	}
	if fullErr.Code != access.CodeInvalidCredentials {
		t.Errorf("a full window answers %s, want %s", fullErr.Code, access.CodeInvalidCredentials)
	}
	audits := e.audits.all()
	if n := len(audits); n < 2 || audits[n-2].Kind != "login.failure" || audits[n-2].Reason != "account_limited" || audits[n-1].Reason != "invalid_credentials" {
		t.Errorf("audits = %+v, want login.failure with account_limited for the full window, then invalid_credentials", audits)
	}
}
