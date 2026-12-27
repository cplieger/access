package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// TestRefusalsReachTheLog checks the standard's rule 10.5 through the
// mounted handler: every refused sign-in is recorded in the security log's
// refusal class with the attempted method, and a rate-limited burst is
// recorded once.
func TestRefusalsReachTheLog(t *testing.T) {
	e := newEnv(t, envOptions{limits: func(c *ratelimit.Config) { c.IP = ratelimit.Rate{Limit: 2, Window: c.IP.Window} }})
	e.createUser(t, "alice", access.RoleUser)
	alice, _, err := e.mem.UserByUsername(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	rt := e.route(t, "authLoginPassword")
	codes, before := []int{}, len(e.audits.all())
	for range 5 {
		codes = append(codes, do(rt, request(rt, jsonBody(t, LoginRequest{Username: "alice", Password: "wrong-password-for-alice"}))).Code)
	}
	if codes[0] != http.StatusUnauthorized || codes[1] != http.StatusUnauthorized || codes[2] != http.StatusTooManyRequests || codes[4] != http.StatusTooManyRequests {
		t.Fatalf("statuses %v, want two 401s, then 429s", codes)
	}
	for _, a := range e.audits.all()[before:] {
		if a.Method != access.MethodPassword {
			t.Errorf("audit event %+v, want the attempted method, password", a)
		}
	}
	stored, err := e.mem.ListLog(t.Context(), account.LogRange{Limit: account.MaxLogPage})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for i := range stored {
		s := &stored[i]
		if s.Class != account.LogClassRefusal {
			continue
		}
		got = append(got, s.Event.Refusal+" "+s.Detail)
		if s.Event.Kind != account.EventRefused || s.Event.UserID != alice.ID || s.Event.Method != access.MethodPassword || s.IP != testClientIP {
			t.Errorf("entry %+v, want a refused entry for alice's password from the test client", s)
		}
	}
	want := []string{"login.failure invalid_credentials", "login.failure invalid_credentials", "login.rate_limited rate_limited"}
	if len(got) != len(want) {
		t.Fatalf("refusal class %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}
}
