package account_test

import (
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestSignInAsksForTheScopeARuleNeeds: a provider that sends groups only to a
// client asking for the scope groups (Authelia's claims, and OpenID Connect
// Core 1.0 §5.4 for the scope as the way to ask) is asked for it at every
// start of a flow while a rule reads groups, and at none while no rule does.
func TestSignInAsksForTheScopeARuleNeeds(t *testing.T) {
	t.Parallel()
	needScope := accesstest.IdPOptions{Groups: []string{"staff"}, GroupsNeedScope: true}
	asked := func(f *oidcFixture) string {
		all := f.rig.idp.Authorizations()
		return all[len(all)-1].Get("scope")
	}
	const withGroups, without = "openid profile email groups", "openid profile email"

	t.Run("a sign-in", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, needScope), pwOptions{rules: rulesWith(staffAdmission)})
		linkIdentity(t, f.mem, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword), f.rig.identity())
		if out, err := f.complete(t, localClient, f.signInFlow(t)); err != nil || out.Kind != account.OutcomeSignedIn {
			t.Errorf("OIDCFinish = %+v, %v; want alice of staff signed in", out, err)
		}
		if got := asked(f); got != withGroups {
			t.Errorf("scope = %q, want %q", got, withGroups)
		}
	})
	t.Run("a step-up", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, needScope), pwOptions{rules: rulesWith(staffAdmission)})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, alice, f.rig.identity())
		p, _ := f.signedInVia(t, alice, access.MethodPassword)
		if _, err := f.complete(t, localClient, f.sessionFlow(t, startStepUp, p)); err != nil {
			t.Errorf("a step-up = %v, want it done", err)
		}
		if got := asked(f); got != withGroups {
			t.Errorf("scope = %q, want %q", got, withGroups)
		}
	})
	t.Run("no rule reads groups", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, needScope), pwOptions{})
		f.signInFlow(t)
		if got := asked(f); got != without {
			t.Errorf("scope = %q, want %q", got, without)
		}
	})
	t.Run("a rule for the rights", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, needScope), pwOptions{rules: rulesWith(func(r *account.Rules) {
			r.Provisioning.RightsClaim, r.Provisioning.RightsByValue, r.Provisioning.SyncRights = "groups", map[string][]string{"staff": adminRights}, true
		})})
		f.signInFlow(t)
		if got := asked(f); got != withGroups {
			t.Errorf("scope = %q, want %q", got, withGroups)
		}
	})
	t.Run("a provider that lists no such scope", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: rulesWith(staffAdmission)})
		linkIdentity(t, f.mem, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword), f.rig.identity())
		for range 2 {
			if _, err := f.complete(t, localClient, f.signInFlow(t)); !errors.Is(err, account.ErrNotAdmitted) {
				t.Errorf("OIDCFinish without the claim = %v, want ErrNotAdmitted", err)
			}
		}
		if got := asked(f); got != without {
			t.Errorf("scope = %q, want %q: an unlisted scope can fail the request", got, without)
		}
		if warned := len(f.logs.Records("states no claim that a rule reads")); warned != 1 {
			t.Errorf("warnings of a claim the provider never sent = %d, want one for two sign-ins", warned)
		}
	})
}
