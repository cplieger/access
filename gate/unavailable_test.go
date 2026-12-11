package gate_test

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/cplieger/access/gate"
)

// TestAccountsUnavailableNeverCounted is the standard's rule 12.2 and
// RFC 9110 §15.6.4 with §10.2.3 on a gate row: a credential store that fails
// answers 503 accounts_unavailable with a positive Retry-After, and the
// refusal is audited as no failed sign-in.
func TestAccountsUnavailableNeverCounted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	log := &auditLog{}
	g := mustGate(t, gate.Config{Authenticator: f.authn, Audit: log.record, Logger: f.logger()}, classRoutes, &served{})
	a := do(t, f, g, http.MethodGet, "/sess", withAgent("down"))
	if a.status != http.StatusServiceUnavailable || a.code != "accounts_unavailable" {
		t.Errorf("GET /sess = %d %q, want 503 accounts_unavailable", a.status, a.code)
	}
	if s, err := strconv.Atoi(a.header.Get("Retry-After")); err != nil || s <= 0 {
		t.Errorf("Retry-After %q, want a positive number of seconds", a.header.Get("Retry-After"))
	}
	if ev := log.all(); len(ev) != 0 {
		t.Errorf("audited %+v, want no event", ev)
	}
}
