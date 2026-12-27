package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// NIST SP 800-63B-4 §2.2.2: at AAL2 the claimant and the verifier talk over
// an authenticated protected channel. Every credential operation already
// refuses a plain request, so the second-factor rule needs no HTTPS address
// declared: Validate, CheckRules and New each accept it without one.
func TestRulesSecondFactorWithoutOrigin(t *testing.T) {
	t.Parallel()
	rule := account.Rules{}
	if err := rule.Validate(); err != nil {
		t.Errorf("Validate() of the second-factor rule with no HTTPSOrigin = %v, want nil", err)
	}
	f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
	if err := f.svc.CheckRules(t.Context(), rule); err != nil {
		t.Errorf("CheckRules(the second-factor rule, no HTTPSOrigin) = %v, want nil", err)
	}
	cfg := ownAuthenticator(t, f.cfg)
	cfg.Rules = func() account.Rules { return rule }
	svc, err := account.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New(the second-factor rule, no HTTPSOrigin) = %v, want a Service", err)
	}
	if err := svc.Shutdown(t.Context()); err != nil {
		t.Errorf("Shutdown = %v", err)
	}
	passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	f.set(rule)
	if _, err := f.step1(t.Context(), localClient, "alice", goodPassword); err == nil {
		t.Error("PasswordLogin under the reloaded rule signed in with a password alone")
	}
}

// TestOIDCMultiFactorRuleOnSave: the standard's rule 12.1 starts the app
// whatever its configuration holds and fails closed, so New accepts the
// second-factor rule with single sign-on wired and no multi-factor claim;
// CheckRules refuses only a save that would hold single sign-on that is on
// now off for want of the claim, and accepts any other save of an install
// already held off. Under rule 12.5 single sign-on whose provider func
// answers none is unavailable, so it holds no save back.
func TestOIDCMultiFactorRuleOnSave(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	claim := account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
	on := account.Rules{}
	onWithClaim := account.Rules{OIDCMultiFactor: claim}
	t.Run("new_accepts", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{edit: rig.withOIDC})
		cfg := ownAuthenticator(t, f.cfg)
		cfg.Rules = func() account.Rules { return on }
		svc, err := account.New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New(the second-factor rule, single sign-on wired, no claim) = %v, want a Service", err)
		}
		if err := svc.Shutdown(t.Context()); err != nil {
			t.Errorf("Shutdown = %v", err)
		}
	})
	for name, tc := range map[string]struct {
		current, save       account.Rules
		unwired, offNow, ok bool
	}{
		"turn_on_without_claim":  {save: on, current: account.Rules{SecondFactorOptional: true}},
		"clear_claim":            {current: onWithClaim, save: on},
		"turn_on_with_claim":     {save: onWithClaim, ok: true, current: account.Rules{SecondFactorOptional: true}},
		"unwired":                {save: on, unwired: true, ok: true, current: account.Rules{SecondFactorOptional: true}},
		"configured_off_now":     {save: on, offNow: true, ok: true, current: account.Rules{SecondFactorOptional: true}},
		"clear_claim_off_now":    {current: onWithClaim, save: on, offNow: true, ok: true},
		"held_off_other_setting": {current: on, save: account.Rules{RecentAuth: 20 * time.Minute}, ok: true},
		"set_claim_later":        {current: on, save: onWithClaim, ok: true},
		"turn_off":               {current: on, save: account.Rules{SecondFactorOptional: true}, ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var o pwOptions
			switch {
			case tc.offNow:
				o.edit = func(c *account.Config) { c.OIDC = oidc.Method(func() *oidc.Provider { return nil }) }
			case !tc.unwired:
				o.edit = rig.withOIDC
			}
			f := newSF(t, tc.current, o)
			err := f.svc.CheckRules(t.Context(), tc.save)
			var re *account.RulesError
			switch {
			case tc.ok && err != nil:
				t.Errorf("CheckRules = %v, want nil", err)
			case !tc.ok && (!errors.As(err, &re) || re.Field != "OIDCMultiFactor" || !errors.Is(err, account.ErrRulesInvalid)):
				t.Errorf("CheckRules = %v, want a *RulesError on OIDCMultiFactor", err)
			}
		})
	}
}
