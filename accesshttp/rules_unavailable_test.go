package accesshttp

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// NIST SP 800-63B-4 §2.2.2: a reload that turns the second-factor rule on
// with no HTTPS address makes the routes that read the rules answer
// auth_unavailable, as any invalid Rules value does, until the address is
// set.
func TestRulesSecondFactorNeedsHTTPSOriginMounted(t *testing.T) {
	t.Parallel()
	var origin atomic.Pointer[string]
	var rule atomic.Bool
	e := newEnv(t, envOptions{totp: true, rules: func(r *account.Rules) {
		r.RequireSecondFactor = rule.Load()
		if o := origin.Load(); o != nil {
			r.HTTPSOrigin = *o
		}
	}})
	e.createUser(t, "alice", access.RoleUser)
	state := func() int { return do(e.route(t, "authState"), e.post(t, "authState", "")).Code }
	login := func() int {
		return do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: "alice", Password: testPassword}))).Code
	}
	rule.Store(true)
	before := len(e.errs.all())
	if got := state(); got != access.NewError(access.CodeUnavailable, "", nil).Status {
		t.Errorf("authState under the rule with no address = %d, want auth_unavailable's status", got)
	}
	if got := login(); got != access.NewError(access.CodeUnavailable, "", nil).Status {
		t.Errorf("authLoginPassword under the rule with no address = %d, want auth_unavailable's status", got)
	}
	errs := e.errs.all()[before:]
	if len(errs) != 2 || errs[0].Code != access.CodeUnavailable || errs[1].Code != access.CodeUnavailable {
		t.Errorf("errors written %+v, want auth_unavailable twice", errs)
	}
	o := testOrigin
	origin.Store(&o)
	if got := state(); got != http.StatusOK {
		t.Errorf("authState with the address set = %d, want 200", got)
	}
}
