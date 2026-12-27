package accesshttp

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestSecondFactorRuleEndsWeakSessionMounted: the standard's rule 1.4 and
// NIST SP 800-63B-4 sec. 2.2.3. Once the app's rules turn the second factor
// on, a session whose sign-in was a password alone answers 401
// auth_session_expired on every route that reads it, and a session that
// proved two factors still answers.
func TestSecondFactorRuleEndsWeakSessionMounted(t *testing.T) {
	t.Parallel()
	on := &atomic.Bool{}
	e := newEnv(t, with(totpOn, flag(on, func(r *account.Rules) { r.RequireSecondFactor, r.HTTPSOrigin = true, testOrigin })))
	weak := e.aliceSession(t)
	e.createUser(t, "bob@home", access.RoleUser)
	strong := e.storedSession(t, "bob@home", 0, 0)
	on.Store(true)
	rt := e.route(t, "authMe")
	before := len(e.errs.all())
	w := do(rt, requestFor(rt, "", "", weak))
	errs := e.errs.all()[before:]
	if w.Code != http.StatusUnauthorized || len(errs) != 1 || errs[0].Code != access.CodeSessionExpired {
		t.Errorf("authMe on a password-only session under the rule: status %d, errors %+v; want 401 auth_session_expired", w.Code, errs)
	}
	if w := do(rt, requestFor(rt, "", "", strong)); w.Code != http.StatusOK {
		t.Errorf("authMe on a session that proved two factors: status %d %s, want 200", w.Code, w.Body)
	}
}
