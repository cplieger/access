package account_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// keepOpts is an ordinary issue, which keeps the second factor.
var keepOpts account.TemporaryPasswordOptions

// eachRule runs fn with the second-factor rule off and on.
func eachRule(t *testing.T, fn func(t *testing.T, r account.Rules)) {
	t.Helper()
	for _, on := range []bool{false, true} {
		t.Run(map[bool]string{false: "rule_off", true: "rule_on"}[on], func(t *testing.T) {
			t.Parallel()
			fn(t, secondFactorRule(on))
		})
	}
}

// keepFixture is alice with a password and a sealed TOTP record, and an
// owner beside her; it answers her and the record's secret.
func keepFixture(t *testing.T, r account.Rules) (*sfFixture, *access.User, []byte) {
	t.Helper()
	f := newSF(t, r, pwOptions{})
	mustOwner(t, f.mem, "root@home")
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	return f, alice, sealTOTP(t, f.mem, f.sealer, alice)
}

// unlock issues alice a temporary password and answers it.
func unlock(t *testing.T, f *sfFixture, alice *access.User) string {
	t.Helper()
	issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, keepOpts)
	if err != nil {
		t.Fatalf("SetTemporaryPassword = %v", err)
	}
	return issued.Password.Reveal()
}

// TestTemporaryPasswordEndsPasswordLock checks the unlock of a
// password a stranger locked (the standard's rules 1.17, 6.4 and 6.5; NIST
// SP 800-63B-4 sec. 3.2.2, a locked authenticator comes back only bound
// again): the out-of-band issue deletes only the password and its locks,
// the temporary password's sign-in from a new browser asks the kept
// authenticator app, the chosen password is bound with no session, and a
// normal sign-in then takes the password and the code.
func TestTemporaryPasswordEndsPasswordLock(t *testing.T) {
	t.Parallel()
	eachRule(t, func(t *testing.T, r account.Rules) {
		f, alice, secret := keepFixture(t, r)
		storeKnownRecoveryCode(t, f, alice)
		lockPassword(t, f.mem, f.svc, alice, false)
		lockPassword(t, f.mem, f.svc, alice, true)
		if _, err := f.login(t.Context(), clientAt(1), "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("the locked password = %v, want ErrInvalidCredentials", err)
		}
		mark := len(f.events.all())
		temp := unlock(t, f, alice)
		if got := kinds(f.events.all()[mark:]); !slices.Equal(got, []account.EventKind{account.EventTemporaryPasswordSet}) {
			t.Errorf("the issue journalled %v, want only temporary_password_set", got)
		}
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("the issue kept the locked password")
		}
		for _, trusted := range []bool{false, true} {
			if rec, found := record(t, f.mem, f.svc, "alice@home", trusted); found {
				t.Errorf("the password record (trusted %t) = %+v, want the issue to delete it", trusted, rec)
			}
		}
		if _, found := totpRecord(t, f.mem, alice.ID); !found {
			t.Error("the issue deleted the authenticator app")
		}
		if _, found, err := f.mem.RecoveryCodeByUserID(t.Context(), alice.ID); err != nil || !found {
			t.Errorf("the recovery code after the issue = %t, %v; want kept", found, err)
		}

		out, err := f.step1(t.Context(), clientAt(2), "alice@home", temp)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode).Ticket
		out, err = f.svc.SignInWithCode(t.Context(), clientAt(2), ticket, codeAt(secret, f.now()))
		set := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
		out, err = f.svc.SetCredentialPassword(t.Context(), clientAt(2), set, access.NewSecret(chosenPassword))
		if err != nil || out.CredentialSet == nil || out.Pending != nil || !out.SignedIn.Token.IsZero() {
			t.Fatalf("SetCredentialPassword = %+v, %v; want the credential set with no session", out, err)
		}
		if ss := sessionsOf(t, f.mem, alice.ID); len(ss) != 0 {
			t.Errorf("alice holds %d sessions after the replacement, want none", len(ss))
		}
		if _, found := totpRecord(t, f.mem, alice.ID); !found {
			t.Error("the replacement deleted the authenticator app")
		}

		out, err = f.step1(t.Context(), clientAt(3), "alice@home", chosenPassword)
		ticket = pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode).Ticket
		out, err = f.svc.SignInWithCode(t.Context(), clientAt(3), ticket, codeAt(secret, f.nextStep()))
		requireSignedIn(t, out, err, alice.ID)
	})
}

// TestTemporaryPasswordAsksTheKeptFactor checks that the temporary
// password never stands in for the kept second factor (the standard's rule
// 6.5: a remembered browser supplies no factor; ASVS 6.4.3): its sign-in
// answers the second-factor step on a known device too, a wrong code opens
// nothing, and the second-factor ticket sets no credential.
func TestTemporaryPasswordAsksTheKeptFactor(t *testing.T) {
	t.Parallel()
	eachRule(t, func(t *testing.T, r account.Rules) {
		f, alice, secret := keepFixture(t, r)
		c := clientAt(1)
		c.Device = f.knownDevice("alice@home")
		temp := unlock(t, f, alice)
		out, err := f.step1(t.Context(), c, "alice@home", temp)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
		if _, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("SetCredentialPassword on the second-factor ticket = %v, want access.ErrTokenInvalid", err)
		}
		wrong := codeAt(secret, f.now().Add(-time.Hour))
		if _, err := f.svc.SignInWithCode(t.Context(), c, ticket, wrong); !errors.Is(err, account.ErrCodeInvalid) {
			t.Errorf("a wrong code = %v, want ErrCodeInvalid", err)
		}
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("a wrong code left a password")
		}
		out, err = f.svc.SignInWithCode(t.Context(), c, ticket, codeAt(secret, f.now()))
		pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
	})
}

// TestTemporaryPasswordTakesTheRecoveryCode checks the recovery code at the
// temporary password's second-factor step: it opens the set-credential
// step, and the chosen password is written only with the authenticator app
// the recovery enrols, spending the code (NIST SP 800-63B-4, saved recovery
// codes are single use).
func TestTemporaryPasswordTakesTheRecoveryCode(t *testing.T) {
	t.Parallel()
	eachRule(t, func(t *testing.T, r account.Rules) {
		f, alice, lost := keepFixture(t, r)
		storeKnownRecoveryCode(t, f, alice)
		temp := unlock(t, f, alice)
		c := clientAt(1)
		out, err := f.step1(t.Context(), c, "alice@home", temp)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode).Ticket
		out, err = f.svc.SignInWithRecoveryCode(t.Context(), c, ticket, knownRecoveryShown)
		set := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
		if !set.Recovered {
			t.Error("the set-credential step after the recovery code is not marked recovered")
		}
		out, err = f.svc.SetCredentialPassword(t.Context(), c, set.Ticket, access.NewSecret(chosenPassword))
		enrol := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("the password was written before the enrolment")
		}
		e, err := f.svc.PendingTOTPBegin(t.Context(), c, enrol)
		if err != nil {
			t.Fatalf("PendingTOTPBegin = %v", err)
		}
		fresh := secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text})
		res, err := f.svc.PendingTOTPFinish(t.Context(), c, enrol, codeNow(fresh))
		if err != nil || res.CredentialSet == nil || !res.SignedIn.Token.IsZero() {
			t.Fatalf("PendingTOTPFinish = %+v, %v; want the credential set with no session", res, err)
		}
		out, err = f.step1(t.Context(), clientAt(2), "alice@home", chosenPassword)
		ticket = pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode).Ticket
		if _, err := f.svc.SignInWithRecoveryCode(t.Context(), clientAt(2), ticket, knownRecoveryShown); codeReason(err) != account.ReasonCodeInvalid {
			t.Errorf("the spent recovery code = %v, want code_invalid", err)
		}
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(2), ticket, codeAt(lost, f.nextStep())); !errors.Is(err, account.ErrCodeInvalid) {
			t.Errorf("the lost authenticator app's code = %v, want ErrCodeInvalid", err)
		}
		out, err = f.svc.SignInWithCode(t.Context(), clientAt(2), ticket, codeAt(fresh, f.now()))
		requireSignedIn(t, out, err, alice.ID)
	})
}

// TestTemporaryPasswordTakesTheRecoveryCodeThenAPasskey checks the recovery code's
// set-credential step finished with a passkey, which meets the second-factor
// rule alone (WebAuthn Level 3 sec. 6.2.3): the registration spends the code
// and deletes the lost authenticator app, as a recovery's enrolment does,
// with no session.
func TestTemporaryPasswordTakesTheRecoveryCodeThenAPasskey(t *testing.T) {
	t.Parallel()
	eachRule(t, func(t *testing.T, r account.Rules) {
		f, alice, _ := keepFixture(t, r)
		storeKnownRecoveryCode(t, f, alice)
		temp := unlock(t, f, alice)
		c := clientAt(1)
		out, err := f.step1(t.Context(), c, "alice@home", temp)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode).Ticket
		out, err = f.svc.SignInWithRecoveryCode(t.Context(), c, ticket, knownRecoveryShown)
		set := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
		dev := accesstest.NewPasskeyDevice(t)
		if _, err := setPasskey(t, f, c, set, dev); err != nil {
			t.Fatalf("SetCredentialPasskeyFinish = %v", err)
		}
		if evs := eventsOf(f.events, account.EventRecoveryCodeUsed); len(evs) != 1 || evs[0].UserID != alice.ID {
			t.Errorf("recovery_code_used = %+v, want one for alice", evs)
		}
		if _, found := totpRecord(t, f.mem, alice.ID); found {
			t.Error("the recovery kept the lost authenticator app")
		}
		if ss := sessionsOf(t, f.mem, alice.ID); len(ss) != 0 {
			t.Errorf("alice holds %d sessions after the replacement, want none", len(ss))
		}
		if in, err := f.signIn(t.Context(), t, clientAt(2), dev); err != nil || in.User == nil || in.User.ID != alice.ID {
			t.Errorf("a passkey sign-in = %+v, %v; want alice's session", in.User, err)
		}
	})
}

// TestTemporaryPasswordKeepsTOTPLock checks that the unlock lifts only the
// password's lock: a locked authenticator app stays locked, since only its
// own rebinding ends that lock (NIST SP 800-63B-4 sec. 3.2.2). A browser the
// lock holds for cannot finish, so it does not spend the temporary password.
func TestTemporaryPasswordKeepsTOTPLock(t *testing.T) {
	t.Parallel()
	eachRule(t, func(t *testing.T, r account.Rules) {
		f, alice, _ := keepFixture(t, r)
		storeFailure(t, f.mem, f.svc, account.FailureCount{Method: access.MethodTOTP, Count: account.FailureCap, Locked: true, LockedAt: time.Now().Truncate(time.Millisecond)}, "alice@home")
		temp := unlock(t, f, alice)
		if rec, found := totpFailures(t, f.mem, f.svc, "alice@home", false); !found || !rec.Locked {
			t.Fatalf("the TOTP record after the issue = %+v, %t; want it locked", rec, found)
		}
		out, err := f.step1(t.Context(), clientAt(1), "alice@home", temp)
		if out.Pending != nil || !errors.Is(err, account.ErrNoUsableMethod) {
			t.Errorf("step 1 where the app is locked = %+v, %v; want ErrNoUsableMethod", out, err)
		}
		if rec, found, err := f.mem.TemporaryPasswordByUserID(t.Context(), alice.ID); err != nil || !found || rec.Hash.IsZero() {
			t.Errorf("the temporary password after it: held %t, %v; want it kept", found, err)
		}
		known := clientAt(1)
		known.Device = f.knownDevice("alice@home")
		out, err = f.step1(t.Context(), known, "alice@home", temp)
		if err != nil || out.Pending == nil || out.Pending.Next != account.NextSecondFactor {
			t.Errorf("step 1 in a known browser, which the lock spares = %+v, %v; want the second factor", out, err)
		}
	})
}

// TestTemporaryPasswordAsksAKeptPasskey checks that the unlock keeps the
// passkeys and asks the kept factor as a password sign-in asks it (the
// standard's rules 1.4 and 6.5; WebAuthn Level 3 sec. 7.2): under the rule
// a passkey alone is that factor, so the temporary password never reaches
// the set-credential step before it passes; with the rule off a passkey is
// no second factor, as at a password sign-in. An issue that resets the second
// factor removes the passkeys too and opens the set-credential step.
func TestTemporaryPasswordAsksAKeptPasskey(t *testing.T) {
	t.Parallel()
	pk, totp, code := access.MethodPasskey, access.MethodTOTP, access.MethodRecoveryCode
	for _, tc := range []struct {
		name       string
		opts       account.TemporaryPasswordOptions
		want       []access.Method // nil: the set-credential step at once
		rule, totp bool
		keepCode   bool
	}{
		{name: "rule_off/totp_and_passkey", opts: keepOpts, totp: true, want: []access.Method{totp, pk}},
		{name: "rule_off/passkey_only", opts: keepOpts},
		{name: "rule_on/totp_and_passkey", opts: keepOpts, rule: true, totp: true, keepCode: true, want: []access.Method{totp, pk, code}},
		{name: "rule_on/passkey_and_code", opts: keepOpts, rule: true, keepCode: true, want: []access.Method{pk, code}},
		{name: "rule_on/passkey_only", opts: keepOpts, rule: true, want: []access.Method{pk}},
		{name: "rule_on/reset", opts: account.TemporaryPasswordOptions{ResetSecondFactor: true}, rule: true, totp: true, keepCode: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(tc.rule), pwOptions{})
			mustOwner(t, f.mem, "root@home")
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			dev := accesstest.NewPasskeyDevice(t)
			f.enrol(t, alice, dev)
			if tc.totp {
				sealTOTP(t, f.mem, f.sealer, alice)
			}
			if !tc.keepCode {
				if err := f.mem.Update(t.Context(), func(tx account.Tx) error { return tx.DeleteRecoveryCode(t.Context(), alice.ID) }); err != nil {
					t.Fatalf("DeleteRecoveryCode = %v", err)
				}
			}
			issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, tc.opts)
			if err != nil {
				t.Fatalf("SetTemporaryPassword = %v", err)
			}
			want := 1
			if tc.opts.ResetSecondFactor {
				want = 0
			}
			if pks, err := f.mem.PasskeysByUserID(t.Context(), alice.ID); err != nil || len(pks) != want {
				t.Fatalf("alice's passkeys after the issue = %d, %v; want %d", len(pks), err, want)
			}
			c := clientAt(1)
			out, err := f.step1(t.Context(), c, "alice@home", issued.Password.Reveal())
			if tc.want == nil {
				pending(t, out, err, account.NextSetCredential, access.MethodPassword, pk)
				return
			}
			ticket := pending(t, out, err, account.NextSecondFactor, tc.want...).Ticket
			if _, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("SetCredentialPassword before the passkey = %v, want access.ErrTokenInvalid", err)
			}
			pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), c, ticket)
			if err != nil {
				t.Fatalf("SecondFactorPasskeyBegin = %v", err)
			}
			out, err = f.svc.SecondFactorPasskeyFinish(t.Context(), c, pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
			set := pending(t, out, err, account.NextSetCredential, access.MethodPassword, pk).Ticket
			out, err = f.svc.SetCredentialPassword(t.Context(), c, set, access.NewSecret(chosenPassword))
			if err != nil || out.CredentialSet == nil {
				t.Fatalf("SetCredentialPassword = %+v, %v; want the credential set", out, err)
			}
			// A password beside a passkey needs a saved code where the rule
			// asks for a second factor, and beside an app under either rule.
			due := !tc.keepCode && (tc.rule || tc.totp)
			_, held, err := f.mem.RecoveryCodeByUserID(t.Context(), alice.ID)
			if err != nil || held != (due || tc.keepCode) || out.CredentialSet.RecoveryCode.IsZero() == due {
				t.Errorf("recovery code held %t, shown %t, %v; want one issued: %t", held, !out.CredentialSet.RecoveryCode.IsZero(), err, due)
			}
		})
	}
}

// TestTemporaryPasswordIsNotSpentForNothing: with password sign-in off a
// person has to set a passkey, which works at no address without the relying
// party's name. There step 1 refuses and keeps the secret for the right one.
func TestTemporaryPasswordIsNotSpentForNothing(t *testing.T) {
	t.Parallel()
	r := secondFactorRule(true)
	r.DisablePasswordLogin = true
	f, alice, _ := keepFixture(t, secondFactorRule(true))
	f.set(r)
	temp := unlock(t, f, alice)
	c := clientAt(1)
	c.Host, c.Origin = "192.0.2.10", access.Origin{}
	if _, err := f.svc.PasswordLogin(t.Context(), c, account.Credentials{Username: "alice@home", Password: access.NewSecret(temp)}); !errors.Is(err, account.ErrNoUsableMethod) {
		t.Fatalf("the temporary password at an IP address = %v, want ErrNoUsableMethod", err)
	}
	if _, found := tempRecord(t, f.mem, alice.ID); !found {
		t.Error("the refused step spent the temporary password")
	}
	out, err := f.step1(t.Context(), clientAt(1), "alice@home", temp)
	pending(t, out, err, account.NextSecondFactor, access.MethodTOTP)
}

// TestTemporaryPasswordIsOutOfBandOnly checks the standard's rule 6.4: the
// unlock issues a credential, so an admin session and a manage_users key
// are refused out_of_band_only before anything is written.
func TestTemporaryPasswordIsOutOfBandOnly(t *testing.T) {
	t.Parallel()
	f, alice, _ := keepFixture(t, secondFactorRule(true))
	root := mustUser(t, f.mem, "admin", adminRights)
	for who, p := range map[string]access.Principal{
		"admin_session": f.sessionPrincipal(t, root, time.Now()),
		"users_key":     f.keyPrincipal(t, root, access.RightUsers),
	} {
		_, err := f.svc.SetTemporaryPassword(t.Context(), account.As(p), alice.ID, keepOpts)
		if !errors.Is(err, account.ErrPolicyRefused) || reason(err) != account.ReasonOutOfBandOnly {
			t.Errorf("the unlock by an %s = %v, want out_of_band_only", who, err)
		}
	}
	if _, found := tempRecord(t, f.mem, alice.ID); found || storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
		t.Error("a refused unlock wrote")
	}
}

// TestTemporaryPasswordRefusesAStuckFactor checks that no temporary password
// is issued that leads nowhere: an authenticator app locked from every browser
// with no recovery code would be asked for and never pass. With the reset it is
// issued and opens the set-credential step.
func TestTemporaryPasswordRefusesAStuckFactor(t *testing.T) {
	t.Parallel()
	eachRule(t, func(t *testing.T, r account.Rules) {
		f, alice, _ := keepFixture(t, r)
		for _, trusted := range []bool{false, true} {
			storeFailure(t, f.mem, f.svc, account.FailureCount{Method: access.MethodTOTP, Trusted: trusted, Count: account.FailureCap, Locked: true, LockedAt: time.Now().Truncate(time.Millisecond)}, "alice@home")
		}
		if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, keepOpts); !errors.Is(err, account.ErrSecondFactorUnusable) {
			t.Fatalf("SetTemporaryPassword over a locked app = %v, want ErrSecondFactorUnusable", err)
		}
		if _, found := tempRecord(t, f.mem, alice.ID); found || storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
			t.Error("the refused issue wrote")
		}
		issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{ResetSecondFactor: true})
		if err != nil {
			t.Fatalf("SetTemporaryPassword with the reset = %v", err)
		}
		out, err := f.step1(t.Context(), clientAt(1), "alice@home", issued.Password.Reveal())
		pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
	})
}

// TestTemporaryPasswordTicketEndsWhenAFactorIsAsked checks a ticket minted
// while the rule was off for a user whose one passkey was no second factor
// then: once the rule is on, neither a password nor a passkey is set with it,
// since the kept passkey was never proved (the standard's rule 6.5).
func TestTemporaryPasswordTicketEndsWhenAFactorIsAsked(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"password", "passkey"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(false), pwOptions{})
			mustOwner(t, f.mem, "root@home")
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			f.enrol(t, alice, accesstest.NewPasskeyDevice(t))
			temp := unlock(t, f, alice)
			out, err := f.step1(t.Context(), clientAt(1), "alice@home", temp)
			set := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			f.set(secondFactorRule(true))
			if how == "password" {
				_, err = f.svc.SetCredentialPassword(t.Context(), clientAt(1), set, access.NewSecret(chosenPassword))
			} else {
				_, err = setPasskey(t, f, clientAt(1), set, accesstest.NewPasskeyDevice(t))
			}
			if !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("setting a %s with the older ticket = %v, want access.ErrTokenInvalid", how, err)
			}
			if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
				t.Error("the older ticket set a password")
			}
			if pks, err := f.mem.PasskeysByUserID(t.Context(), alice.ID); err != nil || len(pks) != 1 {
				t.Errorf("passkeys = %d, %v; want the kept one alone", len(pks), err)
			}
		})
	}
}
