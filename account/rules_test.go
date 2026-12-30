package account_test

import (
	"testing"

	"github.com/cplieger/access/account"
)

// NIST SP 800-63B-4 §2.2.2: at AAL2 the claimant and the verifier talk over
// an authenticated protected channel. Every credential operation already
// refuses a plain request, so the second-factor rule needs no HTTPS address
// declared: Validate, CheckRules and New each accept it without one.
func TestRulesSecondFactorWithoutOrigin(t *testing.T) {
	t.Parallel()
	rule := account.Rules{RequireSecondFactor: true}
	if err := rule.Validate(); err != nil {
		t.Errorf("Validate() of RequireSecondFactor with no HTTPSOrigin = %v, want nil", err)
	}
	f := newSF(t, account.Rules{}, pwOptions{})
	if err := f.svc.CheckRules(t.Context(), f.mem, f.next(rule)); err != nil {
		t.Errorf("CheckRules(RequireSecondFactor, no HTTPSOrigin) = %v, want nil", err)
	}
	cfg := ownAuthenticator(t, f.cfg)
	setRules(&cfg, func() account.Rules { return rule })
	svc, err := account.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New(RequireSecondFactor, no HTTPSOrigin) = %v, want a Service", err)
	}
	if err := svc.Shutdown(t.Context()); err != nil {
		t.Errorf("Shutdown = %v", err)
	}
	passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	f.set(rule)
	if _, err := f.step1(t.Context(), localClient, "alice@home", goodPassword); err == nil {
		t.Error("PasswordLogin under the reloaded rule signed in with a password alone")
	}
}
