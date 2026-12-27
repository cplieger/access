package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// putFailure stores one counted failure of u's method m, locked when locked.
func putFailure(t testing.TB, f *sfFixture, u *access.User, m access.Method, locked bool) {
	t.Helper()
	rec := account.FailureCount{Name: account.FailureName(f.svc, u.Username), Method: m, Count: 1}
	if locked {
		rec.Count, rec.Locked, rec.LockedAt = account.FailureCap, true, time.Now().Truncate(time.Millisecond)
	}
	if err := f.mem.PutAuthFailure(t.Context(), rec); err != nil {
		t.Fatalf("PutAuthFailure: %v", err)
	}
}

// failureHeld reports whether u's method m has a failure record.
func failureHeld(t testing.TB, f *sfFixture, u *access.User, m access.Method) bool {
	t.Helper()
	_, found, err := f.mem.AuthFailure(t.Context(), account.FailureRef{Name: account.FailureName(f.svc, u.Username), Method: m})
	if err != nil {
		t.Fatalf("AuthFailure: %v", err)
	}
	return found
}

// secondFactorGone reports whether u holds neither a TOTP record nor a
// recovery code.
func secondFactorGone(t testing.TB, s account.Store, u *access.User) bool {
	t.Helper()
	_, totpHeld := totpRecord(t, s, u.ID)
	_, codeHeld, err := accesstest.Direct(s).RecoveryCodeByUserID(t.Context(), u.ID)
	if err != nil {
		t.Fatalf("RecoveryCodeByUserID: %v", err)
	}
	return !totpHeld && !codeHeld
}

// TestResetSecondFactor checks the admin reset: the TOTP record and
// the recovery code go with their locks, the sessions and the pending
// sign-ins, and the password and passkeys stay.
func TestResetSecondFactor(t *testing.T) {
	t.Parallel()
	t.Run("deletes_the_second_factor", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, nil)
		mustOwner(t, f.mem, "root")
		l := loadUser(t, f, "alice")
		putFailure(t, f, l.user, access.MethodTOTP, true)
		putFailure(t, f, l.user, access.MethodRecoveryCode, true)
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), l.user.ID); err != nil {
			t.Fatalf("ResetSecondFactor = %v, want nil", err)
		}
		if !secondFactorGone(t, f.mem, l.user) {
			t.Error("the TOTP record or the recovery code survived the reset")
		}
		// Both locks are cleared, the TOTP's and the recovery code's.
		if failureHeld(t, f, l.user, access.MethodTOTP) || failureHeld(t, f, l.user, access.MethodRecoveryCode) {
			t.Error("a TOTP or recovery-code lock survived the reset")
		}
		// The user keeps the password and their passkeys.
		if u := storedUser(t, f.mem, l.user.ID); u.PasswordHash.IsZero() {
			t.Error("the reset cleared the password")
		}
		if _, locked := record(t, f.mem, f.svc, "alice", false); !locked {
			t.Error("the reset cleared the password's lock, which 4.10 does not name")
		}
		if pks, _ := f.mem.PasskeysByUserID(t.Context(), l.user.ID, rpID); len(pks) != 1 {
			t.Errorf("passkeys = %d, want the one the user held", len(pks))
		}
		if keys, _ := f.mem.ListAPIKeysByUserID(t.Context(), l.user.ID); len(keys) != 1 {
			t.Errorf("keys = %d, want the one the user held", len(keys))
		}
		if n := len(sessionsOf(t, f.mem, l.user.ID)); n != 0 {
			t.Errorf("sessions = %d, want none", n)
		}
		evs := f.events.all()
		want := []account.EventKind{account.EventSecondFactorReset, account.EventUserSessionsRevoked}
		if !slices.Equal(kinds(evs), want) {
			t.Fatalf("events = %v, want %v", kinds(evs), want)
		}
		if evs[0].UserID != l.user.ID || evs[0].Actor.OutOfBand != "cli" || !slices.Equal(evs[1].SessionIDs, []string{l.session.ID}) {
			t.Errorf("events = %+v, want the reset of alice by cli, then her session %s ended", evs, l.session.ID)
		}
	})
	t.Run("password_signs_in_after", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, nil)
		mustOwner(t, f.mem, "root")
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeTOTP(t, f.mem, u)
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
			t.Fatalf("ResetSecondFactor = %v", err)
		}
		out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
		if err != nil || out.Pending != nil || out.SignedIn.User == nil {
			t.Errorf("password sign-in after the reset = %+v, %v; want a session with no second step", out.Pending, err)
		}
	})
	// Under the rule the next password sign-in reaches NextEnrol, from
	// a known device.
	t.Run("rule_reaches_enrol", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, nil)
		mustOwner(t, f.mem, "root")
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeTOTP(t, f.mem, u)
		storeRecoveryCode(t, f.mem, u)
		f.set(account.Rules{HTTPSOrigin: testHTTPSOrigin, Scopes: keyRules().Scopes})
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
			t.Fatalf("ResetSecondFactor = %v", err)
		}
		c := clientAt(1)
		c.Device = f.knownDevice("alice")
		out, err := f.step1(t.Context(), c, "alice", goodPassword)
		if err != nil || out.Pending == nil || out.Pending.Next != account.NextEnrol || !slices.Contains(out.Pending.Methods, access.MethodTOTP) {
			t.Fatalf("step 1 after the reset = %+v, %v; want NextEnrol offering totp", out.Pending, err)
		}
	})
	// A target holding neither record answers
	// ErrNotFound and nothing is written.
	t.Run("nothing_held", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, nil)
		mustOwner(t, f.mem, "root")
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		sess := putSession(t, f.mem, liveSession(t, u))
		putFailure(t, f, u, access.MethodTOTP, false)
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("a reset of a user holding no second factor = %v, want ErrNotFound", err)
		}
		if got := sessionsOf(t, f.mem, u.ID); len(got) != 1 || got[0].ID != sess.ID {
			t.Errorf("sessions = %+v, want alice's one session kept", got)
		}
		if !failureHeld(t, f, u, access.MethodTOTP) {
			t.Error("a reset that found nothing cleared a failure record")
		}
		if evs := f.events.all(); len(evs) != 0 {
			t.Errorf("events = %v, want none", kinds(evs))
		}
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), 1<<40); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("a reset of a missing user = %v, want ErrNotFound", err)
		}
	})
	// A Policy refusal comes before the existence answer, so a refusal
	// never tells a held factor from none.
	t.Run("refusal_before_existence", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, refuseAll{})
		held := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeTOTP(t, f.mem, held)
		none := passwordUser(t, f.mem, f.hasher, "carol", goodPassword)
		for name, id := range map[string]int64{"held": held.ID, "none": none.ID, "missing": 1 << 40} {
			if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), id); reason(err) != "refuse_all" {
				t.Errorf("a refused reset of %s = %v, want refuse_all", name, err)
			}
		}
		if _, found := totpRecord(t, f.mem, held.ID); !found {
			t.Error("a refused reset deleted the TOTP record")
		}
	})
}

// TestResetSecondFactorWho checks the admin channel's reset of an owner
// and a regular user alike: Admidio GHSA-rh3w-4ccx-prf9 (an inverted reset
// authorization let a non-admin strip an admin's TOTP) and snipe-it
// GHSA-mr8g-2mj4-pcq2 (never self-targeted) cannot arise, since no
// principal reaches the reset (TestRecoveryVerbsOutOfBandOnly).
func TestResetSecondFactorWho(t *testing.T) {
	t.Parallel()
	enrolled := func(t *testing.T, f *sfFixture, name string, role access.Role) *access.User {
		t.Helper()
		u := mustUser(t, f.mem, name, role)
		storeTOTP(t, f.mem, u)
		storeRecoveryCode(t, f.mem, u)
		return u
	}
	t.Run("owner_and_user", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, nil)
		root := mustOwner(t, f.mem, "root")
		storeTOTP(t, f.mem, root)
		alice := enrolled(t, f, "alice", access.RoleUser)
		for _, u := range []*access.User{root, alice} {
			if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
				t.Errorf("an out-of-band reset of %s = %v, want nil", u.Username, err)
			}
			if !secondFactorGone(t, f.mem, u) {
				t.Errorf("the reset left %s's records", u.Username)
			}
		}
		if evs := eventsOf(f.events, account.EventSecondFactorReset); len(evs) != 2 || evs[0].Actor.OutOfBand != "cli" || evs[1].Actor.OutOfBand != "cli" {
			t.Errorf("second_factor_reset = %+v, want two by the cli channel", evs)
		}
	})
	t.Run("single_owner", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, account.SingleOwnerPolicy{})
		owner := mustOwner(t, f.mem, "owner")
		storeTOTP(t, f.mem, owner)
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), owner.ID); err != nil {
			t.Errorf("an out-of-band reset of the owner = %v, want nil", err)
		}
		if !secondFactorGone(t, f.mem, owner) {
			t.Error("the out-of-band reset left the owner's TOTP record")
		}
	})
}

// TestResetSecondFactorDormant: a record
// kept dormant, by TOTP unwired or off or by the SSO mode, is still
// something to reset, and is deleted.
func TestResetSecondFactorDormant(t *testing.T) {
	t.Parallel()
	t.Run("totp_unwired", func(t *testing.T) {
		t.Parallel()
		f := newPK(t, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		sealTOTP(t, f.mem, access.NewEphemeralSealer(), u)
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
			t.Fatalf("ResetSecondFactor with TOTP unwired = %v, want nil", err)
		}
		if _, found := totpRecord(t, f.mem, u.ID); found {
			t.Error("the unwired record is still stored")
		}
	})
	t.Run("totp_disabled", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{DisableTOTP: true, SecondFactorOptional: true}, nil)
		mustOwner(t, f.mem, "root")
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeTOTP(t, f.mem, u)
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
			t.Fatalf("ResetSecondFactor under DisableTOTP = %v, want nil", err)
		}
		if _, found := totpRecord(t, f.mem, u.ID); found {
			t.Error("the record DisableTOTP keeps dormant is still stored")
		}
	})
	t.Run("sso_only", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, nil)
		mustOwner(t, f.mem, "root")
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeTOTP(t, f.mem, u)
		storeRecoveryCode(t, f.mem, u)
		setMode(t, f.mem, account.SSOOnly)
		if _, err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
			t.Fatalf("ResetSecondFactor under SSOOnly = %v, want nil", err)
		}
		if !secondFactorGone(t, f.mem, u) {
			t.Error("the records the mode keeps dormant are still stored")
		}
		if storedUser(t, f.mem, u.ID).PasswordHash.IsZero() {
			t.Error("the reset cleared the dormant password")
		}
	})
}
