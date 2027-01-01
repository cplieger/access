package account_test

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/sealed"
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
		// The app tells of its missing key by itself, and no alert rings at each sign-in.
		if said := f.logs.Records("access.totp.unopenable"); len(said) != 1 || said[0].Level != slog.LevelWarn {
			t.Errorf("the log has %v, want one WARN", said)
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
	t.Run("an_owner_cannot_ask_it_of_everybody_with_one_that_no_code_passes", func(t *testing.T) {
		t.Parallel()
		f, alice, _ := away(t, account.Rules{})
		pr := f.sessionPrincipal(t, alice, f.now())
		if err := f.svc.CheckSecondFactorReady(t.Context(), f.mem, pr); !errors.Is(err, account.ErrEnableWithoutSecondFactor) {
			t.Errorf("CheckSecondFactorReady = %v, want ErrEnableWithoutSecondFactor", err)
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
	t.Run("a_password_whose_enrolment_cannot_follow_is_no_way_in", func(t *testing.T) {
		t.Parallel()
		f, _, _ := away(t, ruled(onRule, noPasskeys))
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		knownCookie(t, f.mem, bob) // so a password alone would lead to setting one up
		if avail, err := f.svc.UsableMethods(t.Context(), f.mem, bob.ID, *f.rules.Load()); err != nil || avail.HasPassword {
			t.Errorf("UsableMethods = %+v, %v; want no password that signs in", avail, err)
		}
	})
	// docs/totp.md: an issue that keeps a second factor nobody can pass clears nothing.
	t.Run("a_temporary_password_that_leads_nowhere_is_not_given", func(t *testing.T) {
		t.Parallel()
		f, alice, _ := away(t, ruled(noPasskeys))
		_, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{})
		if !errors.Is(err, account.ErrSecondFactorUnusable) {
			t.Errorf("SetTemporaryPassword = %v, want ErrSecondFactorUnusable", err)
		}
		if u := storedUser(t, f.mem, alice.ID); u.PasswordHash.IsZero() {
			t.Error("alice's password is gone")
		}
		if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{ResetSecondFactor: true}); err != nil {
			t.Errorf("SetTemporaryPassword with a reset = %v, want it given", err)
		}
	})
	t.Run("nor_does_one_from_before_count_as_a_way_in", func(t *testing.T) {
		t.Parallel()
		f, alice, _ := away(t, account.Rules{})
		issueTemp(t, f, account.OutOfBand("cli"), alice)
		f.set(ruled(noPasskeys))
		if avail, err := f.svc.UsableMethods(t.Context(), f.mem, alice.ID, *f.rules.Load()); err != nil || avail.HasPassword {
			t.Errorf("UsableMethods = %+v, %v; want no password that signs in", avail, err)
		}
	})
	t.Run("a_temporary_password_is_not_spent_where_no_passkey_works", func(t *testing.T) {
		t.Parallel()
		f, alice, _ := away(t, account.Rules{})
		temp := issueTemp(t, f, account.OutOfBand("cli"), alice)
		c := clientAt(1)
		c.Host, c.Origin = "192.0.2.10", originOf("https://192.0.2.10:8443")
		if _, err := f.step1(t.Context(), c, "alice@home", temp); !errors.Is(err, account.ErrNoUsableMethod) {
			t.Errorf("at the number = %v, want ErrNoUsableMethod", err)
		}
		out, err := f.step1(t.Context(), clientAt(2), "alice@home", temp)
		pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode)
	})
}

// A key that is there and opens somebody's record no more is another matter: nothing else
// tells of it.
func TestARecordThatTheKeyDoesNotOpen(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	secret := sealTOTP(t, f.mem, sealed.NewEphemeral(), alice)
	out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeAt(secret, f.now())); err == nil {
		t.Error("a code of a record that does not open signed in")
	}
	if said := f.logs.Records("access.totp.unopenable"); len(said) != 1 || said[0].Level != slog.LevelError {
		t.Errorf("the log has %v, want one ERROR", said)
	}
}
