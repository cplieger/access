package account_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// askedLater is r with a setup rule that asks a token once asked is set.
func askedLater(r account.Rules, asked *atomic.Bool) account.Rules {
	r.SetupTokenRequired = func(context.Context, account.Client) bool { return asked.Load() }
	return r
}

// docs/configuration.md, "Pending sign-ins": a setup's finish answers the
// setup rule as it stands at the finish, as Keycloak's welcome page checks
// its local-access rule again at the POST that creates the first admin. A
// setup begun with no token whose finish the rule now asks one of creates
// nothing and keeps its draft, which a later finish the rule asks no token
// of completes.
func TestDeferredSetupRechecksToken(t *testing.T) {
	t.Parallel()
	finishes := map[string]func(t *testing.T, f *sfFixture, ticket masked.Secret) error{
		"password_setup_totp_finish": func(t *testing.T, f *sfFixture, ticket masked.Secret) error {
			return pendingEnrolTOTPRaw(t, f, localClient, ticket)
		},
		"password_setup_passkey_finish": func(t *testing.T, f *sfFixture, ticket masked.Secret) error {
			_, err := pendingEnrolPasskeyRaw(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
			return err
		},
	}
	for name, finish := range finishes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := &atomic.Bool{}
			f := newSF(t, askedLater(ruleOn, asked), pwOptions{})
			ticket := setupDraft(t, f, localClient, setupIn("owner@home"), access.MethodTOTP, access.MethodPasskey)
			asked.Store(true)
			if err := finish(t, f, ticket); !errors.Is(err, account.ErrSetupTokenRequired) {
				t.Errorf("the draft's finish = %v, want ErrSetupTokenRequired", err)
			}
			requireNoUsers(t, f.mem)
			if !live(f, ticket) {
				t.Fatal("a finish refused for its token ended the draft's ticket")
			}
			asked.Store(false)
			if err := finish(t, f, ticket); err != nil {
				t.Errorf("the draft's finish once the rule asks no token = %v, want the owner", err)
			}
		})
	}
	// The mark of a reset stands in the store, and the write that creates the
	// owner reads it there, whatever the app's rule says.
	t.Run("reset_since_the_begin", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, askedLater(ruleOn, &atomic.Bool{}), pwOptions{})
		ticket := setupDraft(t, f, localClient, setupIn("owner@home"), access.MethodTOTP, access.MethodPasskey)
		if _, err := f.svc.AccountsReset(t.Context(), account.OutOfBand("cli"), 0); err != nil {
			t.Fatalf("AccountsReset: %v", err)
		}
		if err := pendingEnrolTOTPRaw(t, f, localClient, ticket); !errors.Is(err, account.ErrSetupTokenRequired) {
			t.Errorf("the draft's finish after a reset = %v, want ErrSetupTokenRequired", err)
		}
		requireNoUsers(t, f.mem)
	})
	// Guards: a finish whose begin verified a token spends it, a rule that
	// still asks none finishes token-free, and no other draft meets the
	// setup rule.
	t.Run("tokened_begin_finishes", func(t *testing.T) {
		t.Parallel()
		r := ruleOn
		r.SetupTokenRequired = nil
		f := newSF(t, r, pwOptions{})
		in := setupIn("owner@home")
		in.Token = setupToken(t, f.svc)
		ticket := setupDraft(t, f, localClient, in, access.MethodTOTP, access.MethodPasskey)
		if err := pendingEnrolTOTPRaw(t, f, localClient, ticket); err != nil {
			t.Fatalf("the draft's finish = %v, want the owner", err)
		}
		if tokenLive(t, f.mem, access.NewHash(access.HexSHA256(in.Token.Reveal()))) {
			t.Error("the finish left the setup token unspent")
		}
	})
	t.Run("registration_draft_meets_no_setup_rule", func(t *testing.T) {
		t.Parallel()
		r := regRules(account.RegistrationOpen, true)
		r.SetupTokenRequired = nil
		f := newRegSF(t, r, pwOptions{})
		out, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("newcomer@home"))
		p := pending(t, account.LoginResult{Pending: out.Pending}, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
		if err := pendingEnrolTOTPRaw(t, f, localClient, p.Ticket); err != nil {
			t.Errorf("a registration draft's finish under a rule asking every setup a token = %v, want the account", err)
		}
	})
	t.Run("rule_still_tokenless", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, askedLater(ruleOn, &atomic.Bool{}), pwOptions{})
		ticket := setupDraft(t, f, localClient, setupIn("owner@home"), access.MethodTOTP, access.MethodPasskey)
		if err := pendingEnrolTOTPRaw(t, f, localClient, ticket); err != nil {
			t.Errorf("the draft's finish = %v, want the owner", err)
		}
	})
}
