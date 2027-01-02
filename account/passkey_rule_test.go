package account_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// TestPasskeyAddAsksTheRule: an app whose Rules.MethodUsable allows somebody no
// passkey offers them none and stores none, also when the rule changed after
// the registration began, and nothing else happens beside the refusal.
func TestPasskeyAddAsksTheRule(t *testing.T) {
	t.Parallel()
	open := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
	shut := open
	shut.MethodUsable = func(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
		return m != access.MethodPasskey
	}
	world := func(t *testing.T) (*sfFixture, *access.User, access.Principal) {
		f := newSF(t, open, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		return f, u, f.sessionPrincipal(t, u, time.Now())
	}
	untouched := func(t *testing.T, f *sfFixture, u *access.User, pr access.Principal) {
		t.Helper()
		requireNoCode(t, f, u, masked.Secret{}, false)
		if n := len(passkeysOf(t, f.mem, u.ID)); n != 0 {
			t.Errorf("alice holds %d passkeys, want none", n)
		}
		if got := storedSession(t, f.mem, u.ID, pr.SessionID); !got.TokenHash.Equal(pr.SessionTokenHash()) {
			t.Error("the refusal gave alice's session a new token")
		}
		if evs := f.events.all(); len(evs) != 0 {
			t.Errorf("events = %+v, want none", evs)
		}
	}
	t.Run("offered_while_allowed", func(t *testing.T) {
		t.Parallel()
		f, _, pr := world(t)
		if me, err := f.svc.Me(t.Context(), localClient, pr); err != nil || !me.Methods.PasskeysAvailable {
			t.Errorf("Me = %+v, %v; want passkeys offered", me.Methods, err)
		}
	})
	t.Run("not_offered_and_not_begun", func(t *testing.T) {
		t.Parallel()
		f, u, pr := world(t)
		f.set(shut)
		if me, err := f.svc.Me(t.Context(), localClient, pr); err != nil || me.Methods.PasskeysAvailable {
			t.Errorf("Me = %+v, %v; want no passkeys offered", me.Methods, err)
		}
		if _, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, account.SecondFactorProof{}); !errors.Is(err, account.ErrPasskeysUnavailable) {
			t.Errorf("PasskeyRegisterBegin = %v, want ErrPasskeysUnavailable", err)
		}
		untouched(t, f, u, pr)
	})
	t.Run("a_refused_begin_spends_no_proof", func(t *testing.T) {
		t.Parallel()
		f, _, pr := world(t)
		secret := enrolTOTP(t, f, pr)
		proof := account.ProofCode(codeAt(secret, f.nextStep()))
		f.set(shut)
		if _, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, proof); !errors.Is(err, account.ErrPasskeysUnavailable) {
			t.Errorf("PasskeyRegisterBegin = %v, want ErrPasskeysUnavailable", err)
		}
		f.set(open)
		if _, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, proof); err != nil {
			t.Errorf("PasskeyRegisterBegin with the same code once the rule allows it = %v, want begun", err)
		}
	})
	// The mode keeps a linked user's local methods dormant, an owner's not.
	t.Run("not_offered_to_whom_the_mode_sends_elsewhere", func(t *testing.T) {
		t.Parallel()
		f, alice, _ := world(t)
		root := passwordUser(t, f.mem, f.hasher, "root@home", goodPassword)
		root.Owner = true
		linkIdentity(t, f.mem, alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice"})
		linkIdentity(t, f.mem, root, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "root"})
		storeMode(t, f.mem, account.SSOForLinked)
		for u, want := range map[*access.User]bool{alice: false, root: true} {
			pr := f.sessionPrincipal(t, storedUser(t, f.mem, u.ID), time.Now())
			me, err := f.svc.Me(t.Context(), localClient, pr)
			if err != nil || me.Methods.PasskeysAvailable != want {
				t.Errorf("%s is offered a passkey: %t, %v; want %t", u.Username, me.Methods.PasskeysAvailable, err, want)
			}
			if _, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, account.SecondFactorProof{}); (err == nil) != want {
				t.Errorf("PasskeyRegisterBegin of %s = %v, want begun: %t", u.Username, err, want)
			}
		}
	})
	t.Run("not_stored_when_the_rule_came_meanwhile", func(t *testing.T) {
		t.Parallel()
		f, u, pr := world(t)
		pc, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, account.SecondFactorProof{})
		if err != nil {
			t.Fatalf("PasskeyRegisterBegin = %v", err)
		}
		f.set(shut)
		if _, err := f.svc.PasskeyRegisterFinish(t.Context(), pr, pc.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(pc.Options))); !errors.Is(err, account.ErrPasskeysUnavailable) {
			t.Errorf("PasskeyRegisterFinish = %v, want ErrPasskeysUnavailable", err)
		}
		untouched(t, f, u, pr)
	})
}
