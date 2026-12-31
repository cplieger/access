package account_test

import (
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// away is a service whose TOTP key is missing for this run, over a store in which alice
// has an authenticator app that only that key opens, and a recovery code.
func away(t *testing.T, r account.Rules) (*sfFixture, *access.User, []byte) {
	t.Helper()
	f := newSF(t, r, pwOptions{edit: func(c *account.Config) { c.TOTP = account.TOTPConfig{Away: true, Issuer: testIssuer} }})
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, alice)
	storeKnownRecoveryCode(t, f, alice)
	return f, alice, secret
}

// TestAKeyThatIsAway: while the key of the authenticator apps is missing, the one somebody
// has is asked for and stays (the standard's rule 12.6), and nobody gets another, which
// would open no more after the next start.
func TestAKeyThatIsAway(t *testing.T) {
	t.Parallel()
	t.Run("the_second_factor_is_asked_for_and_a_code_counts_nothing", func(t *testing.T) {
		t.Parallel()
		f, alice, secret := away(t, account.Rules{})
		out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode).Ticket
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeAt(secret, f.now())); !errors.Is(err, account.ErrSecondFactorUnavailable) {
			t.Errorf("a right code = %v, want ErrSecondFactorUnavailable", err)
		}
		if rec, found := failureOf(t, f.mem, f.svc, "alice@home", access.MethodTOTP); found && rec.Count != 0 {
			t.Errorf("the code counted against alice: %+v", rec)
		}
		out, err = f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, knownRecoveryShown)
		next := recovered(t, out, err, access.MethodPasskey).Ticket
		if _, err := f.svc.PendingTOTPBegin(t.Context(), clientAt(1), next); !errors.Is(err, account.ErrTOTPDisabled) {
			t.Errorf("another app after the recovery code = %v, want ErrTOTPDisabled", err)
		}
		storedTOTP(t, f.mem, alice) // it is still there
	})
	t.Run("a_recovery_code_is_not_asked_for_where_no_passkey_can_follow", func(t *testing.T) {
		t.Parallel()
		f, _, _ := away(t, account.Rules{})
		c := clientAt(1)
		c.Host, c.Origin = "192.0.2.10", originOf("https://192.0.2.10:8443")
		out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
		pending(t, out, err, account.NextSecondFactor, access.MethodTOTP)
	})
	t.Run("nobody_sets_one_up", func(t *testing.T) {
		t.Parallel()
		f, _, _ := away(t, account.Rules{})
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		if _, err := f.svc.BeginTOTP(t.Context(), clientAt(1), f.sessionPrincipal(t, bob, f.now())); !errors.Is(err, account.ErrTOTPDisabled) {
			t.Errorf("BeginTOTP = %v, want ErrTOTPDisabled", err)
		}
		if st, err := f.svc.State(t.Context(), clientAt(1)); err != nil || st.TOTP {
			t.Errorf("State = TOTP %t, %v; want no authenticator app offered", st.TOTP, err)
		}
		ready, err := f.svc.MethodReadiness(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ready {
			if m.Method == access.MethodTOTP && m.Cause != account.CauseUnresolved {
				t.Errorf("readiness = %+v, want unresolved", m)
			}
		}
	})
	t.Run("with_a_second_factor_for_everybody_a_passkey_is_left", func(t *testing.T) {
		t.Parallel()
		f, _, _ := away(t, account.Rules{RequireSecondFactor: true})
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		c := clientAt(1)
		c.Device = knownCookie(t, f.mem, bob)
		out, err := f.step1(t.Context(), c, "bob@home", goodPassword)
		pending(t, out, err, account.NextEnrol, access.MethodPasskey)
	})
	t.Run("a_sealer_beside_it_is_a_mistake", func(t *testing.T) {
		t.Parallel()
		_, err := account.New(t.Context(), account.Config{TOTP: account.TOTPConfig{Away: true, Sealer: access.NewEphemeralSealer(), Issuer: testIssuer}})
		if err == nil {
			t.Error("New took a sealer beside Away")
		}
	})
}
