package accesshttp

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// OWASP Secure Coding Practices, "fail securely": a reload that publishes
// invalid Rules makes the routes that read them answer accounts_unavailable
// until a valid value is published.
func TestInvalidRulesUnavailableMounted(t *testing.T) {
	t.Parallel()
	var invalid atomic.Bool
	e := newEnv(t, envOptions{rules: func(r *account.Rules) {
		if invalid.Load() {
			r.RecentAuth = time.Second
		}
	}})
	e.createUser(t, "alice@home", access.RoleUser)
	state := func() int { return do(e.route(t, "authState"), e.post(t, "authState", "")).Code }
	login := func() int {
		return do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: "alice@home", Password: testPassword}))).Code
	}
	invalid.Store(true)
	before := len(e.errs.all())
	if got := state(); got != access.NewError(access.CodeAccountsUnavailable, "", nil).Status {
		t.Errorf("authState under invalid Rules = %d, want accounts_unavailable's status", got)
	}
	if got := login(); got != access.NewError(access.CodeAccountsUnavailable, "", nil).Status {
		t.Errorf("authLoginPassword under invalid Rules = %d, want accounts_unavailable's status", got)
	}
	errs := e.errs.all()[before:]
	if len(errs) != 2 || errs[0].Code != access.CodeAccountsUnavailable || errs[1].Code != access.CodeAccountsUnavailable {
		t.Errorf("errors written %+v, want accounts_unavailable twice", errs)
	}
	invalid.Store(false)
	if got := state(); got != http.StatusOK {
		t.Errorf("authState under valid Rules = %d, want 200", got)
	}
	if got := login(); got != http.StatusOK {
		t.Errorf("authLoginPassword under valid Rules = %d, want 200", got)
	}
}
