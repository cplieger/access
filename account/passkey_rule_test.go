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
		requireNoCode(t, f, u, access.Secret{}, false)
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
