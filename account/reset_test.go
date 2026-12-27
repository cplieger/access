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
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		l := loadUser(t, f, "alice@home")
		putFailure(t, f, l.user, access.MethodTOTP, true)
		putFailure(t, f, l.user, access.MethodRecoveryCode, true)
		if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), l.user.ID); err != nil {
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
		if _, locked := record(t, f.mem, f.svc, "alice@home", false); !locked {
			t.Error("the reset cleared the password's lock, which 4.10 does not name")
		}
		if pks, _ := f.mem.PasskeysByUserID(t.Context(), l.user.ID); len(pks) != 1 {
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
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		storeTOTP(t, f.mem, u)
		if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
			t.Fatalf("ResetSecondFactor = %v", err)
		}
		out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
		if err != nil || out.Pending != nil || out.SignedIn.User == nil {
			t.Errorf("password sign-in after the reset = %+v, %v; want a session with no second step", out.Pending, err)
		}
	})
	// A target holding neither record answers
	// ErrNotFound and nothing is written.
	t.Run("nothing_held", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		sess := putSession(t, f.mem, liveSession(t, u))
		putFailure(t, f, u, access.MethodTOTP, false)
		if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); !errors.Is(err, account.ErrNotFound) {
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
		if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), 1<<40); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("a reset of a missing user = %v, want ErrNotFound", err)
		}
	})
	// A Policy refusal comes before the existence answer, so a refusal
	// never tells a held factor from none.
	t.Run("refusal_before_existence", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, refuseAll{})
		held := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		storeTOTP(t, f.mem, held)
		none := passwordUser(t, f.mem, f.hasher, "carol@home", goodPassword)
		for name, id := range map[string]int64{"held": held.ID, "none": none.ID, "missing": 1 << 40} {
			if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), id); reason(err) != "refuse_all" {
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
		f := issueFixture(t, account.Rules{}, nil)
		root := mustOwner(t, f.mem, "root@home")
		storeTOTP(t, f.mem, root)
		alice := enrolled(t, f, "alice@home", access.RoleUser)
		for _, u := range []*access.User{root, alice} {
			if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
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
		f := issueFixture(t, account.Rules{}, account.SingleOwnerPolicy{})
		owner := mustOwner(t, f.mem, "owner@home")
		storeTOTP(t, f.mem, owner)
		if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), owner.ID); err != nil {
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
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		sealTOTP(t, f.mem, access.NewEphemeralSealer(), u)
		if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
			t.Fatalf("ResetSecondFactor with TOTP unwired = %v, want nil", err)
		}
		if _, found := totpRecord(t, f.mem, u.ID); found {
			t.Error("the unwired record is still stored")
		}
	})
	t.Run("totp_disabled", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{DisableTOTP: true}, nil)
		mustOwner(t, f.mem, "root@home")
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		storeTOTP(t, f.mem, u)
		if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
			t.Fatalf("ResetSecondFactor under DisableTOTP = %v, want nil", err)
		}
		if _, found := totpRecord(t, f.mem, u.ID); found {
			t.Error("the record DisableTOTP keeps dormant is still stored")
		}
	})
	t.Run("sso_only", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		storeTOTP(t, f.mem, u)
		storeRecoveryCode(t, f.mem, u)
		setMode(t, f.mem, account.SSOOnly)
		if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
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

// TestResetSecondFactorLeavesNoEnrolment: under Rules.RequireSecondFactor a
// user left with a password alone binds a first factor at the next sign-in,
// from a browser signed in on since. The reset itself makes every browser a
// new one, so it refuses and changes nothing.
// A user a usable passkey is left to, or without the rule or a password, is
// reset. A dormant password refuses too: a later SSO mode wakes it.
func TestResetSecondFactorLeavesNoEnrolment(t *testing.T) {
	t.Parallel()
	required := func(r *account.Rules) { r.RequireSecondFactor = true }
	for _, tc := range []struct {
		name    string
		rules   func(*account.Rules)
		arrange func(t *testing.T, w *opWorld)
		want    error
	}{
		{name: "password_alone", rules: required, want: account.ErrResetLeavesEnrolment},
		{name: "passkey_left", rules: required, arrange: func(t *testing.T, w *opWorld) { w.storedPasskey(t, w.alice) }},
		{name: "passkey_of_another_address", rules: required, want: account.ErrResetLeavesEnrolment, arrange: func(t *testing.T, w *opWorld) {
			cred := &access.PasskeyCredential{UserID: w.alice.ID, CredentialID: []byte("old"), PublicKey: []byte("public-key"), RPID: "old.example", CreatedAt: time.Now()}
			if err := w.mem.CreatePasskey(t.Context(), cred); err != nil {
				t.Fatalf("CreatePasskey: %v", err)
			}
		}},
		{name: "rule_off"},
		{name: "no_password", rules: required, arrange: func(t *testing.T, w *opWorld) {
			w.alice.PasswordHash = access.Hash{}
			linkIdentity(t, w.mem, w.alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice@home"})
		}},
		{name: "dormant_password", rules: required, want: account.ErrResetLeavesEnrolment, arrange: func(t *testing.T, w *opWorld) {
			linkIdentity(t, w.mem, w.alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice@home"})
			if err := w.mem.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{rules: tc.rules})
			if _, err := w.mem.DeleteUserPasskeys(t.Context(), w.alice.ID); err != nil {
				t.Fatalf("DeleteUserPasskeys: %v", err)
			}
			sealTOTP(t, w.mem, w.sealer, w.alice)
			if err := w.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: w.alice.ID, Hash: someHash}); err != nil {
				t.Fatalf("SetRecoveryCode: %v", err)
			}
			putSession(t, w.mem, liveSession(t, w.alice))
			if tc.arrange != nil {
				tc.arrange(t, w)
			}
			names := []string{w.alice.Username}
			before := snapshot(t, w, names)
			if err := w.svc.ResetSecondFactor(t.Context(), account.OutOfBand("socket"), w.alice.ID); !errors.Is(err, tc.want) {
				t.Fatalf("ResetSecondFactor = %v, want %v", err, tc.want)
			}
			_, held := totpRecord(t, w.mem, w.alice.ID)
			if held != (tc.want != nil) {
				t.Errorf("alice holds an authenticator app after the reset: %t, want %t", held, tc.want != nil)
			}
			if _, found, err := w.mem.RecoveryCodeByUserID(t.Context(), w.alice.ID); err != nil || found != (tc.want != nil) {
				t.Errorf("alice holds a recovery code after the reset: %t, %v; want %t", found, err, tc.want != nil)
			}
			if tc.want == nil {
				return
			}
			for _, d := range stateDiff(before, snapshot(t, w, names)) {
				t.Errorf("the refused reset changed the store: %s", d)
			}
		})
	}
}

// TestResetForgetsTheLostPhone: a reset ends what the lost phone's browser
// may do towards a new second factor, whatever settings come later. A reset
// made while the rule is off, or that leaves a passkey that later stops
// counting, leaves a password alone once the rule or the passkeys change:
// the phone's browser may not bind the next factor, and a browser the user
// signed in on after the reset may.
func TestResetForgetsTheLostPhone(t *testing.T) {
	t.Parallel()
	off := account.Rules{HTTPSOrigin: testHTTPSOrigin}
	on := off
	on.RequireSecondFactor = true
	noPasskey := on
	noPasskey.MethodUsable = refusePasskeys
	for name, tc := range map[string]struct {
		reset, later account.Rules
		passkey      bool
	}{
		"rule_turned_on_later":  {reset: off, later: on},
		"passkey_refused_later": {reset: on, later: noPasskey, passkey: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, off, pwOptions{})
			mustOwner(t, f.mem, "root@home")
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			phone, laptop := clientAt(1), clientAt(2)
			phone.Device = f.deviceCookie(t, phone, "alice@home", goodPassword)
			storeTOTP(t, f.mem, alice)
			if tc.passkey {
				addPasskey(t, f.mem, alice, rpID)
			}
			f.set(tc.reset)
			if err := f.svc.ResetSecondFactor(t.Context(), socket, alice.ID); err != nil {
				t.Fatalf("ResetSecondFactor = %v", err)
			}
			f.set(off)
			laptop.Device = f.deviceCookie(t, laptop, "alice@home", goodPassword)
			f.set(tc.later)
			if _, err := f.step1(t.Context(), phone, "alice@home", goodPassword); !errors.Is(err, account.ErrEnrolNeedsKnownDevice) {
				t.Errorf("the lost phone's browser after the reset = %v, want ErrEnrolNeedsKnownDevice", err)
			}
			out, err := f.step1(t.Context(), laptop, "alice@home", goodPassword)
			if err != nil || out.Pending == nil || out.Pending.Next != account.NextEnrol {
				t.Errorf("the browser signed in on since = %+v, %v; want NextEnrol", out.Pending, err)
			}
		})
	}
}

// TestPasswordChangeKeepsTheBrowserKnown: a password set or changed from a
// known browser answers its device cookie anew, so that browser may still bind a first
// second factor once the rule comes on, and the user's others may not until
// they sign in again.
func TestPasswordChangeKeepsTheBrowserKnown(t *testing.T) {
	t.Parallel()
	off := account.Rules{HTTPSOrigin: testHTTPSOrigin}
	on := off
	on.RequireSecondFactor = true
	for _, first := range []bool{true, false} {
		t.Run(map[bool]string{true: "first_password", false: "changed_password"}[first], func(t *testing.T) {
			t.Parallel()
			f := newSF(t, off, pwOptions{})
			mustOwner(t, f.mem, "root@home")
			held, hasher := goodPassword, f.hasher
			if first {
				held, hasher = "", nil
			}
			alice := passwordUser(t, f.mem, hasher, "alice@home", held)
			before := clientAt(3)
			before.Device = f.knownDevice("alice@home")
			c := clientAt(1)
			c.Device = f.knownDevice("alice@home")
			pr := f.sessionPrincipal(t, alice, time.Now())
			set, err := f.svc.SetPassword(t.Context(), c, pr, secretOrZero(held), access.NewSecret(newPassword))
			if err != nil {
				t.Fatalf("SetPassword = %v", err)
			}
			c.Device = set.Issued.DeviceCookie
			f.set(on)
			out, err := f.step1(t.Context(), c, "alice@home", newPassword)
			if err != nil || out.Pending == nil || out.Pending.Next != account.NextEnrol {
				t.Errorf("the browser that set the password = %+v, %v; want NextEnrol", out.Pending, err)
			}
			if _, err := f.step1(t.Context(), before, "alice@home", newPassword); !errors.Is(err, account.ErrEnrolNeedsKnownDevice) {
				t.Errorf("a browser known before the change = %v, want ErrEnrolNeedsKnownDevice", err)
			}
		})
	}
}

// TestRemovalForgetsOtherBrowsers: whoever removes a factor and ends the
// other sessions with it makes the browsers behind them new ones for a first
// second factor, as a reset does. A removal alone leaves them known.
func TestRemovalForgetsOtherBrowsers(t *testing.T) {
	t.Parallel()
	off := account.Rules{HTTPSOrigin: testHTTPSOrigin}
	on := off
	on.RequireSecondFactor = true
	for _, ends := range []bool{true, false} {
		t.Run(map[bool]string{true: "ending_others", false: "alone"}[ends], func(t *testing.T) {
			t.Parallel()
			sealer := access.NewEphemeralSealer()
			f := newSFSealed(t, sealer, off, pwOptions{})
			mustOwner(t, f.mem, "root@home")
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			phone := clientAt(1)
			phone.Device = f.knownDevice("alice@home")
			secret := sealTOTP(t, f.mem, sealer, alice)
			rm := account.Removal{Proof: account.ProofCode(codeNow(secret)), EndOtherSessions: ends}
			if err := f.svc.RemoveTOTP(t.Context(), clientAt(2), f.sessionPrincipal(t, alice, time.Now()), rm); err != nil {
				t.Fatalf("RemoveTOTP = %v", err)
			}
			f.set(on)
			_, err := f.step1(t.Context(), phone, "alice@home", goodPassword)
			if errors.Is(err, account.ErrEnrolNeedsKnownDevice) != ends || !ends && err != nil {
				t.Errorf("the phone's browser after the removal = %v, want it refused: %t", err, ends)
			}
		})
	}
}

// TestRecoveryCodeAcrossAChangeOfRole: a recovery code opens the enrolment on
// any browser, so a change of role between the password and the code ends
// nothing.
func TestRecoveryCodeAcrossAChangeOfRole(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
	root := mustOwner(t, f.mem, "root@home")
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	const code = "7K3M9QW2XZ8R4T6V"
	if err := f.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: alice.ID, Hash: seedHash(t, f.hasher, code)}); err != nil {
		t.Fatalf("SetRecoveryCode: %v", err)
	}
	out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodRecoveryCode).Ticket
	if _, err := f.svc.UpdateUser(t.Context(), f.sessionPrincipal(t, root, time.Now()), alice.ID, account.UserChange{Role: new(access.RoleAdmin)}); err != nil {
		t.Fatalf("UpdateUser(role) = %v", err)
	}
	rec, err := f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, code)
	if err != nil || rec.Pending == nil {
		t.Fatalf("SignInWithRecoveryCode = %+v, %v; want the enrolment", rec.Pending, err)
	}
	if _, err := f.svc.PendingTOTPBegin(t.Context(), clientAt(1), rec.Pending.Ticket); err != nil {
		t.Errorf("the enrolment a recovery code opened = %v, want it to go on", err)
	}
}
