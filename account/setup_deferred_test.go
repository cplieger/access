package account_test

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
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
// nothing and ends, so setup starts again with the token.
func TestDeferredSetupRechecksToken(t *testing.T) {
	t.Parallel()
	t.Run("passkey_setup", func(t *testing.T) {
		t.Parallel()
		asked := &atomic.Bool{}
		f := newSF(t, askedLater(account.Rules{}, asked), pwOptions{})
		id, body := f.beginSetup(t, access.Secret{}, accesstest.NewPasskeyDevice(t))
		asked.Store(true)
		if _, err := f.svc.SetupPasskeyFinish(t.Context(), localClient, id, bytes.NewReader(body)); !errors.Is(err, account.ErrSetupTokenRequired) {
			t.Errorf("SetupPasskeyFinish = %v, want ErrSetupTokenRequired", err)
		}
		requireNoUsers(t, f.mem)
		if _, err := f.svc.SetupPasskeyFinish(t.Context(), localClient, id, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("the same ceremony's second finish = %v, want ErrCeremonyInvalid (the refusal ends it)", err)
		}
		dev := accesstest.NewPasskeyDevice(t)
		id, body = f.beginSetup(t, setupToken(t, f.svc), dev)
		if _, err := f.svc.SetupPasskeyFinish(t.Context(), localClient, id, bytes.NewReader(body)); err != nil {
			t.Errorf("a setup begun again with the token = %v, want the owner", err)
		}
	})
	finishes := map[string]func(t *testing.T, f *sfFixture, ticket access.Secret) error{
		"password_setup_totp_finish": func(t *testing.T, f *sfFixture, ticket access.Secret) error {
			return pendingEnrolTOTPRaw(t, f, localClient, ticket)
		},
		"password_setup_passkey_finish": func(t *testing.T, f *sfFixture, ticket access.Secret) error {
			_, err := pendingEnrolPasskeyRaw(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
			return err
		},
	}
	for name, finish := range finishes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := &atomic.Bool{}
			f := newSF(t, askedLater(ruleOn, asked), pwOptions{})
			ticket := setupDraft(t, f, localClient, setupIn("owner"), access.MethodTOTP, access.MethodPasskey)
			asked.Store(true)
			if err := finish(t, f, ticket); !errors.Is(err, account.ErrSetupTokenRequired) {
				t.Errorf("the draft's finish = %v, want ErrSetupTokenRequired", err)
			}
			requireNoUsers(t, f.mem)
			if live(f, ticket) {
				t.Error("a finish refused for its token kept the draft's ticket")
			}
			in := setupIn("owner")
			in.Token = setupToken(t, f.svc)
			again := setupDraft(t, f, localClient, in, access.MethodTOTP, access.MethodPasskey)
			if err := finish(t, f, again); err != nil {
				t.Errorf("a setup begun again with the token = %v, want the owner", err)
			}
		})
	}
	// Guards: a finish whose begin verified a token spends it, a rule that
	// still asks none finishes token-free, and no other draft meets the
	// setup rule.
	t.Run("tokened_begin_finishes", func(t *testing.T) {
		t.Parallel()
		r := ruleOn
		r.SetupTokenRequired = nil
		f := newSF(t, r, pwOptions{})
		in := setupIn("owner")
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
		out, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("newcomer"))
		p := pending(t, account.LoginResult{Pending: out.Pending}, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
		if err := pendingEnrolTOTPRaw(t, f, localClient, p.Ticket); err != nil {
			t.Errorf("a registration draft's finish under a rule asking every setup a token = %v, want the account", err)
		}
	})
	t.Run("rule_still_tokenless", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, askedLater(account.Rules{}, &atomic.Bool{}), pwOptions{})
		id, body := f.beginSetup(t, access.Secret{}, accesstest.NewPasskeyDevice(t))
		if _, err := f.svc.SetupPasskeyFinish(t.Context(), localClient, id, bytes.NewReader(body)); err != nil {
			t.Errorf("SetupPasskeyFinish = %v, want the owner", err)
		}
	})
}
