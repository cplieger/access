package account_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
)

// chosenPassword is a password checkPassword accepts for alice.
const chosenPassword = "a-password-of-alices-own-9"

// setCredentialTicket issues alice a temporary password and answers her
// step 1's NextSetCredential ticket from c, listing methods.
func setCredentialTicket(t *testing.T, f *sfFixture, c account.Client, methods ...access.Method) (*access.User, string, access.Secret) {
	t.Helper()
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
	out, err := f.step1(t.Context(), c, "alice", secret)
	return alice, secret, pending(t, out, err, account.NextSetCredential, methods...).Ticket
}

// requireSignedIn requires out to be a completed sign-in of userID.
func requireSignedIn(t *testing.T, out account.LoginResult, err error, userID int64) account.SignedIn {
	t.Helper()
	switch {
	case err != nil:
		t.Fatalf("the step = %v, want a session", err)
	case out.Pending != nil || out.SignedIn.User == nil:
		t.Fatalf("the step = %+v, want a session", out)
	case out.SignedIn.User.ID != userID || out.SignedIn.Token.IsZero():
		t.Fatalf("the step signed in %+v, want user %d with a token", out.SignedIn.User, userID)
	}
	return out.SignedIn
}

// requireCredentialSet requires out to be userID's written replacement,
// with no session and no recovery code.
func requireCredentialSet(t *testing.T, f *sfFixture, out account.LoginResult, err error, userID int64) {
	t.Helper()
	switch {
	case err != nil:
		t.Fatalf("the step = %v, want the credential set", err)
	case out.Pending != nil || out.CredentialSet == nil:
		t.Fatalf("the step = %+v, want the credential set", out)
	}
	requireReplaced(t, f, *out.CredentialSet, out.SignedIn, userID)
	if !out.CredentialSet.RecoveryCode.IsZero() {
		t.Error("a replacement binding no second factor was issued a recovery code")
	}
}

// requireReplaced requires set to name userID, signed (the answer's other
// arm) to be empty, and the store to hold no session of userID: the
// replacement signs nobody in (the standard's rule 6.5).
func requireReplaced(t *testing.T, f *sfFixture, set account.CredentialSet, signed account.SignedIn, userID int64) {
	t.Helper()
	if set.User == nil || set.User.ID != userID {
		t.Errorf("the replacement names %+v, want user %d", set.User, userID)
	}
	if signed.User != nil || !signed.Token.IsZero() || !signed.DeviceCookie.IsZero() {
		t.Errorf("the replacement answered a session %+v", signed)
	}
	if ss := sessionsOf(t, f.mem, userID); len(ss) != 0 {
		t.Errorf("user %d holds %d sessions after the replacement, want none", userID, len(ss))
	}
	if evs := eventsOf(f.events, account.EventSignedIn); len(evs) != 0 {
		t.Errorf("signed_in = %+v, want none", evs)
	}
}

// TestTemporaryReplacementIssuesNoSession checks the standard's rule 6.5:
// a temporary password allows one credential replacement and then a normal
// sign-in, so every step that writes the replacement stores no session and
// sets no cookie, and the new credential then signs in the usual way, with
// the second factor the replacement bound (ASVS 5.0 V6.4.3; OWASP Forgot
// Password Cheat Sheet: "Don't automatically log the user in").
func TestTemporaryReplacementIssuesNoSession(t *testing.T) {
	t.Parallel()
	rule := account.Rules{HTTPSOrigin: testHTTPSOrigin}
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		requireCredentialSet(t, f, out, err, alice.ID)
		if storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
			t.Error("the replacement wrote no password")
		}
		requireBy(t, f, account.EventPasswordSet, alice.ID, "")
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the spent ticket again = %v, want access.ErrTokenInvalid", err)
		}
		in, err := f.login(t.Context(), clientAt(2), "alice", chosenPassword)
		if err != nil || in.User == nil || in.User.ID != alice.ID || in.Token.IsZero() {
			t.Errorf("a normal sign-in with the new password = %+v, %v; want alice's session", in.User, err)
		}
	})
	for _, tc := range []struct {
		name string
		r    account.Rules
	}{{"passkey_rule_off", account.Rules{SecondFactorOptional: true}}, {"passkey_rule_on", rule}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.r, pwOptions{})
			alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
			dev := accesstest.NewPasskeyDevice(t)
			set, err := setPasskey(t, f, localClient, ticket, dev)
			if err != nil {
				t.Fatalf("SetCredentialPasskeyFinish = %v", err)
			}
			requireReplaced(t, f, set, account.SignedIn{}, alice.ID)
			requireBy(t, f, account.EventPasskeyAdded, alice.ID, "")
			pc, err := f.svc.PasskeyLoginBegin(t.Context(), clientAt(2), f.origin)
			if err != nil {
				t.Fatalf("PasskeyLoginBegin = %v", err)
			}
			in, err := f.svc.PasskeyLoginFinish(t.Context(), clientAt(2), pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
			if err != nil || in.User == nil || in.User.ID != alice.ID {
				t.Errorf("a normal sign-in with the new passkey = %+v, %v; want alice's session", in.User, err)
			}
		})
	}
	// Under the rule the enrolment finish writes the staged password, the
	// factor and a recovery code, still with no session; the next sign-in
	// asks the bound factor.
	for _, tc := range []struct {
		name   string
		finish func(t *testing.T, f *sfFixture, ticket access.Secret) (account.EnrolmentResult, error)
		next   []access.Method
	}{
		{"totp_enrolment", func(t *testing.T, f *sfFixture, ticket access.Secret) (account.EnrolmentResult, error) {
			e, err := f.svc.PendingTOTPBegin(t.Context(), localClient, ticket)
			if err != nil {
				t.Fatalf("PendingTOTPBegin = %v", err)
			}
			return f.svc.PendingTOTPFinish(t.Context(), localClient, ticket, codeNow(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text})))
		}, []access.Method{access.MethodTOTP, access.MethodRecoveryCode}},
		{"passkey_enrolment", func(t *testing.T, f *sfFixture, ticket access.Secret) (account.EnrolmentResult, error) {
			return pendingEnrolPasskeyRaw(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
		}, []access.Method{access.MethodPasskey, access.MethodRecoveryCode}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, rule, pwOptions{})
			alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
			out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
			staged := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
			done, err := tc.finish(t, f, staged.Ticket)
			switch {
			case err != nil:
				t.Fatalf("the enrolment finish = %v, want the credential set", err)
			case done.Waiting != nil || done.CredentialSet == nil:
				t.Fatalf("the enrolment finish = %+v, want the credential set", done)
			}
			requireReplaced(t, f, *done.CredentialSet, done.SignedIn, alice.ID)
			if done.CredentialSet.RecoveryCode.IsZero() {
				t.Error("the finish binding a password and a second factor showed no recovery code")
			}
			if storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
				t.Error("the finish wrote no password")
			}
			next, err := f.step1(t.Context(), clientAt(2), "alice", chosenPassword)
			pending(t, next, err, account.NextSecondFactor, tc.next...)
		})
	}
	// A recovery code's enrolment is a second factor's recovery, not a
	// temporary password's replacement: it still signs in.
	t.Run("recovery_code_enrolment_signs_in", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, ticket, _ := recoveryTicket(t, f, localClient)
		out, err := f.svc.SignInWithRecoveryCode(t.Context(), localClient, ticket, knownRecoveryShown)
		p := recovered(t, out, err, access.MethodTOTP, access.MethodPasskey)
		in, _, err := pendingEnrolTOTP(t, f, localClient, p.Ticket)
		if err != nil || in.User == nil || in.User.ID != alice.ID || in.Token.IsZero() {
			t.Fatalf("the recovery's enrolment = %+v, %v; want alice's session", in.User, err)
		}
	})
}

// requireBy requires one event of kind for userID, by userID's own session
// sessionID.
func requireBy(t *testing.T, f *sfFixture, kind account.EventKind, userID int64, sessionID string) {
	t.Helper()
	evs := eventsOf(f.events, kind)
	if len(evs) != 1 || evs[0].UserID != userID || evs[0].Actor.UserID != userID || evs[0].Actor.SessionID != sessionID {
		t.Errorf("%s = %+v, want one for user %d by its session %s (each journal names the ticket's user as the actor)", kind, evs, userID, sessionID)
	}
}

// requirePasswordError requires err to be a *access.PasswordError of reason.
func requirePasswordError(t *testing.T, err error, reason access.PasswordRejection) {
	t.Helper()
	pe, ok := errors.AsType[*access.PasswordError](err)
	if !ok || pe.Reason != reason {
		t.Fatalf("SetCredentialPassword = %v, want PasswordError %s", err, reason)
	}
}

// TestSetCredentialPassword sets the credential by password:
// NIST SP 800-63B-4 §3.1.1.2's checks, the temporary password refused as the
// new one and spent with the replacement, the rule on staging the password
// for the enrolment finish.
func TestSetCredentialPassword(t *testing.T) {
	t.Parallel()
	t.Run("temporary_password_spent", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, secret, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		requireCredentialSet(t, f, out, err, alice.ID)
		if _, err := f.step1(t.Context(), clientAt(2), "alice", secret); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("the temporary password after set-password = %v, want ErrInvalidCredentials", err)
		}
	})
	// NIST SP 800-63B-4 §3.1.1.2: the chosen password meets checkPassword
	// with the account's username; a refusal keeps the ticket.
	t.Run("checked_and_kept", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret("fourteen-chars"))
		requirePasswordError(t, err, access.PasswordTooShort)
		_, err = f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret("alice-alice-alice-1"))
		requirePasswordError(t, err, access.PasswordContainsUsername)
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("a refused password was written")
		}
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		requireCredentialSet(t, f, out, err, alice.ID)
	})
	// NIST SP 800-63B-4 §3.1.1.2: a value known to the issuer is a
	// compromised value, so the temporary password itself, dashed or not,
	// answers is_temporary_password, writes nothing and keeps the ticket.
	t.Run("is_temporary_password", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, secret, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		for _, typed := range []string{secret, strings.ReplaceAll(secret, "-", ""), strings.ToLower(strings.ReplaceAll(secret, "-", " "))} {
			_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(typed))
			requirePasswordError(t, err, access.PasswordIsTemporary)
		}
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("the temporary password was written as the password")
		}
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		requireCredentialSet(t, f, out, err, alice.ID)
	})
	// Only the one form the hash can match is verified against it, so
	// no other password costs a second Argon2 run; and checkPassword refuses
	// nothing for its form (NIST SP 800-63B-4 §3.1.1.1: no composition rule).
	t.Run("verified_only_in_its_form", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		before := len(f.counted.verified())
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret("short")); err == nil {
			t.Fatal("a short password was accepted")
		}
		if got := len(f.counted.verified()); got != before {
			t.Errorf("a password not in the temporary form ran %d verifies, want none", got-before)
		}
		other, _ := account.NewTemporaryPassword()
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, other)
		requireCredentialSet(t, f, out, err, alice.ID)
		if got := len(f.counted.verified()); got != before+1 {
			t.Errorf("an issued-shape password ran %d verifies, want one against the ticket's hash", got-before)
		}
	})
	t.Run("passphrase_accepted", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret("tree bird fish wolf"))
		requireCredentialSet(t, f, out, err, alice.ID)
	})
	// A ticket whose Methods lack password
	// answers ErrPasswordLoginDisabled, writes nothing and keeps the ticket.
	t.Run("password_login_off", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{DisablePasswordLogin: true, SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPasskey)
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, account.ErrPasswordLoginDisabled) {
			t.Fatalf("SetCredentialPassword = %v, want ErrPasswordLoginDisabled", err)
		}
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("a refused set-password wrote a password")
		}
		if _, ok := account.TicketOf(f.svc, ticket); !ok {
			t.Error("the refusal dropped the ticket")
		}
	})
	// A password-minted ticket is not a NextSetCredential one.
	t.Run("other_ticket", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		sealTOTP(t, f.mem, f.sealer, u)
		out, err := f.step1(t.Context(), localClient, "bob", goodPassword)
		p := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP)
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, p.Ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("SetCredentialPassword on a NextSecondFactor ticket = %v, want access.ErrTokenInvalid", err)
		}
	})
	// Re-check of a temporary-password ticket (cal.com
	// GHSA-9r3w-4j8q-pw98: a reset token outliving a changed credential):
	// PasswordHash still zero and no live temporary password.
	t.Run("recheck_password_written", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		u := storedUser(t, f.mem, alice.ID)
		u.PasswordHash = passwordUser(t, f.mem, f.hasher, "carol", goodPassword).PasswordHash
		if err := f.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("SetCredentialPassword after a password was written = %v, want access.ErrTokenInvalid", err)
		}
		if _, ok := account.TicketOf(f.svc, ticket); ok {
			t.Error("the ended ticket is still live")
		}
	})
	t.Run("recheck_record_live", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		now := time.Now()
		if err := f.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: alice.ID, Hash: alice.PasswordHash, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatalf("SetTemporaryPassword: %v", err)
		}
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("SetCredentialPassword with a live record = %v, want access.ErrTokenInvalid", err)
		}
	})
	// Issued under other hasher parameters of the same memory, entered
	// after they changed, then SetCredentialPassword: PasswordHash verifies
	// the chosen password and the temporary password fails afterwards.
	t.Run("old_hasher_parameters", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, nil, "alice", "")
		old, err := access.NewHasher(access.HasherConfig{Params: access.Argon2Params{Memory: fastParams.Memory, Iterations: fastParams.Iterations + 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}})
		if err != nil {
			t.Fatalf("NewHasher: %v", err)
		}
		shown, canonical := account.NewTemporaryPassword()
		hash, err := old.Hash(t.Context(), canonical)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		now := time.Now()
		if err := f.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: alice.ID, Hash: hash, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatalf("SetTemporaryPassword: %v", err)
		}
		out, err := f.step1(t.Context(), localClient, "alice", shown.Reveal())
		p := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
		out, err = f.svc.SetCredentialPassword(t.Context(), localClient, p.Ticket, access.NewSecret(chosenPassword))
		requireCredentialSet(t, f, out, err, alice.ID)
		if _, err := f.login(t.Context(), clientAt(2), "alice", chosenPassword); err != nil {
			t.Errorf("the chosen password afterwards = %v, want a session", err)
		}
		if _, err := f.step1(t.Context(), clientAt(3), "alice", shown.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("the temporary password afterwards = %v, want ErrInvalidCredentials", err)
		}
	})
}

// TestSetCredentialPasswordUnderTheRule checks the staged password:
// under the second-factor rule, SetCredentialPassword writes nothing and
// replaces the ticket with a NextEnrol one holding the password's hash,
// which the enrolment finish writes beside the factor and a recovery code.
func TestSetCredentialPasswordUnderTheRule(t *testing.T) {
	t.Parallel()
	rule := account.Rules{HTTPSOrigin: testHTTPSOrigin}
	stage := func(t *testing.T, f *sfFixture) (*access.User, access.Secret) {
		t.Helper()
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		next := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
		// A ticket is replaced whenever its state changes.
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the replaced ticket = %v, want access.ErrTokenInvalid", err)
		}
		if got, ok := account.TicketOf(f.svc, next.Ticket); !ok || !got.Temporary {
			t.Errorf("the replacement = %+v, %t; want it to keep its temporary-password origin", got, ok)
		}
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("set-password under the rule wrote the password")
		}
		if n := len(eventsOf(f.events, account.EventPasswordSet)); n != 0 {
			t.Errorf("set-password under the rule journalled %d password_set, want none", n)
		}
		return alice, next.Ticket
	}
	// Each binding the finish writes is journalled by the user, with no
	// session, since the finish issues none.
	t.Run("totp_finish_writes_it", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		alice, ticket := stage(t, f)
		if err := pendingEnrolTOTPRaw(t, f, localClient, ticket); err != nil {
			t.Fatalf("PendingTOTPFinish = %v", err)
		}
		for _, kind := range []account.EventKind{account.EventPasswordSet, account.EventTOTPAdded, account.EventRecoveryCodeIssued} {
			requireBy(t, f, kind, alice.ID, "")
		}
	})
	t.Run("passkey_finish_writes_it", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		alice, ticket := stage(t, f)
		if _, err := pendingEnrolPasskeyRaw(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t)); err != nil {
			t.Fatalf("PendingPasskeyFinish = %v", err)
		}
		for _, kind := range []account.EventKind{account.EventPasswordSet, account.EventPasskeyAdded, account.EventRecoveryCodeIssued} {
			requireBy(t, f, kind, alice.ID, "")
		}
	})
	// Abandoned after set-password under the rule, the new password
	// does not sign in.
	t.Run("abandoned", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		stage(t, f)
		if _, err := f.step1(t.Context(), clientAt(2), "alice", chosenPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("the staged password before the finish = %v, want ErrInvalidCredentials", err)
		}
	})
	// The temporary-password re-check runs at every later step, the
	// enrolment finish included (cal.com GHSA-9r3w-4j8q-pw98).
	t.Run("recheck_at_the_finish", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		alice, ticket := stage(t, f)
		e, err := f.svc.PendingTOTPBegin(t.Context(), localClient, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPBegin = %v", err)
		}
		now := time.Now()
		if err := f.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: alice.ID, Hash: alice.PasswordHash, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatalf("SetTemporaryPassword: %v", err)
		}
		code := codeNow(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text}))
		if _, err := f.svc.PendingTOTPFinish(t.Context(), localClient, ticket, code); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the finish with a live record = %v, want access.ErrTokenInvalid", err)
		}
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("a refused finish wrote the staged password")
		}
	})
	// Ticket-method function at set-password's replacement: a hook
	// refusing passkeys leaves totp.
	t.Run("hook_refusing_passkeys", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{HTTPSOrigin: testHTTPSOrigin, MethodUsable: refusePasskeys}, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		pending(t, out, err, account.NextEnrol, access.MethodTOTP)
	})
	// An empty NextEnrol set at the replacement is no_usable_method and
	// drops the ticket.
	t.Run("no_way_to_enrol", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		f.set(account.Rules{HTTPSOrigin: testHTTPSOrigin, DisableTOTP: true, MethodUsable: refusePasskeys})
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, account.ErrNoUsableMethod) {
			t.Errorf("SetCredentialPassword = %v, want ErrNoUsableMethod", err)
		}
		if _, ok := account.TicketOf(f.svc, ticket); ok {
			t.Error("no_usable_method kept the ticket")
		}
	})
}

// setPasskey registers dev on ticket's NextSetCredential from c and answers
// the finish.
func setPasskey(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret, dev *accesstest.PasskeyDevice) (account.CredentialSet, error) {
	t.Helper()
	pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), c, ticket, f.origin)
	if err != nil {
		t.Fatalf("SetCredentialPasskeyBegin = %v", err)
	}
	return f.svc.SetCredentialPasskeyFinish(t.Context(), c, pc.ID, bytes.NewReader(dev.Register(pc.Options)))
}

// TestSetCredentialPasskey sets the credential by passkey: a registered
// passkey meets the rule, so the finish writes it under either setting,
// journalling passkey_added by the user.
func TestSetCredentialPasskey(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		r    account.Rules
	}{{"rule_off", account.Rules{SecondFactorOptional: true}}, {"rule_on", account.Rules{HTTPSOrigin: testHTTPSOrigin}}, {"password_login_off", account.Rules{DisablePasswordLogin: true, SecondFactorOptional: true}}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.r, pwOptions{})
			methods := []access.Method{access.MethodPassword, access.MethodPasskey}
			if tc.r.DisablePasswordLogin {
				methods = methods[1:]
			}
			alice, _, ticket := setCredentialTicket(t, f, localClient, methods...)
			set, err := setPasskey(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
			if err != nil {
				t.Fatalf("SetCredentialPasskeyFinish = %v", err)
			}
			if set.User == nil || set.User.ID != alice.ID {
				t.Fatalf("the finish = %+v, want alice's replacement", set)
			}
			requireBy(t, f, account.EventPasskeyAdded, alice.ID, "")
			if !set.RecoveryCode.IsZero() {
				t.Error("a passkey with no password was issued a recovery code (NIST SP 800-63B-4 §4.2.2)")
			}
			if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
				t.Error("the passkey arm wrote a password")
			}
			if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("the spent ticket = %v, want access.ErrTokenInvalid", err)
			}
		})
	}
	// The passkey pair is refused over plain.
	t.Run("plain_refused", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		if _, err := f.svc.SetCredentialPasskeyBegin(t.Context(), plain(localClient), ticket, f.origin); !errors.Is(err, access.ErrHTTPSRequired) {
			t.Errorf("SetCredentialPasskeyBegin over plain = %v, want access.ErrHTTPSRequired", err)
		}
	})
	// A ticket that does not list passkey begins nothing.
	t.Run("not_listed", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{MethodUsable: refusePasskeys, SecondFactorOptional: true}, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword)
		if _, err := f.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket, f.origin); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("SetCredentialPasskeyBegin = %v, want access.ErrTokenInvalid", err)
		}
	})
	t.Run("no_relying_party", func(t *testing.T) {
		t.Parallel()
		var rp atomicRP
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{edit: func(c *account.Config) { c.Passkeys = webauthn.Method(rp.get) }})
		rp.set(f.rp)
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket, f.origin)
		if err != nil {
			t.Fatalf("SetCredentialPasskeyBegin = %v", err)
		}
		rp.set(nil)
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		if _, err := f.svc.SetCredentialPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); !errors.Is(err, account.ErrPasskeysUnavailable) {
			t.Errorf("SetCredentialPasskeyFinish with no relying party = %v, want ErrPasskeysUnavailable", err)
		}
	})
	// Re-check at the finish (cal.com GHSA-9r3w-4j8q-pw98).
	t.Run("recheck_at_the_finish", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket, f.origin)
		if err != nil {
			t.Fatalf("SetCredentialPasskeyBegin = %v", err)
		}
		now := time.Now()
		if err := f.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: alice.ID, Hash: alice.PasswordHash, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatalf("SetTemporaryPassword: %v", err)
		}
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		if _, err := f.svc.SetCredentialPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the finish with a live record = %v, want access.ErrTokenInvalid", err)
		}
		if n := len(eventsOf(f.events, account.EventPasskeyAdded)); n != 0 {
			t.Error("a refused finish added a passkey")
		}
	})
	// A ceremony of another purpose does not finish a set-credential one.
	t.Run("ceremony_purpose", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket, f.origin)
		if err != nil {
			t.Fatalf("SetCredentialPasskeyBegin = %v", err)
		}
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		if _, err := f.svc.PendingPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("PendingPasskeyFinish on a set-credential ceremony = %v, want ErrCeremonyInvalid", err)
		}
	})
}

// atomicRP is the relying party Config.Passkeys resolves to, which a test
// turns off mid-ceremony.
type atomicRP struct {
	p atomic.Pointer[webauthn.RelyingParty]
}

func (a *atomicRP) get() *webauthn.RelyingParty   { return a.p.Load() }
func (a *atomicRP) set(rp *webauthn.RelyingParty) { a.p.Store(rp) }

// TestSetCredentialPasswordTicketEnded checks that the staged replacement
// under the rule takes its ticket's place only while that ticket is live: a
// credential change that ended it meanwhile is not undone.
func TestSetCredentialPasswordTicketEnded(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newSF(t, account.Rules{HTTPSOrigin: testHTTPSOrigin}, pwOptions{store: fs})
	alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
	var ended atomic.Bool
	fs.onUpdate(func(context.Context, int) {
		if ended.CompareAndSwap(false, true) {
			account.PendingOf(f.svc).DropUser(alice.ID)
		}
	})
	if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("set-password whose ticket ended meanwhile = %v, want access.ErrTokenInvalid", err)
	}
	if n := account.PendingOf(f.svc).Len(); n != 0 {
		t.Errorf("entries = %d, want none: an ended ticket was brought back", n)
	}
}

// TestReplacementNormalisedBeforeChecks: RFC 8265 §4.2 (OpaqueString, NFC)
// and NIST SP 800-63B-4 §3.1.1.2. The hasher stores a password NFC-normalised,
// so a replacement spelling the temporary password with U+212A KELVIN SIGN
// for K hashes to the issued value; it is refused as the temporary password,
// grouped and ungrouped, and the issued spelling never signs in afterwards,
// a restart included.
func TestReplacementNormalisedBeforeChecks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		typed func(secret string) string
	}{
		{"grouped", func(s string) string { return s }},
		{"ungrouped", func(s string) string { return strings.ReplaceAll(s, "-", "") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
			mustOwner(t, f.mem, "root")
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			var secret string
			for range 64 {
				if secret = issueTemp(t, f, account.OutOfBand("cli"), alice); strings.Contains(secret, "K") {
					break
				}
			}
			if !strings.Contains(secret, "K") {
				t.Fatal("64 issues drew no secret holding a K")
			}
			out, err := f.step1(t.Context(), localClient, "alice", secret)
			ticket := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			kelvin := strings.ReplaceAll(tc.typed(secret), "K", "\u212A")
			_, err = f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(kelvin))
			if pe, ok := errors.AsType[*access.PasswordError](err); !ok || pe.Reason != access.PasswordIsTemporary {
				t.Errorf("the temporary password with U+212A for K = %v, want PasswordError %s", err, access.PasswordIsTemporary)
			} else {
				out, err = f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
				requireCredentialSet(t, f, out, err, alice.ID)
			}
			spellings := []string{secret, strings.ReplaceAll(secret, "-", "")}
			for i, typed := range spellings {
				if _, err := f.step1(t.Context(), clientAt(i+1), "alice", typed); !errors.Is(err, account.ErrInvalidCredentials) {
					t.Errorf("the issued spelling %d afterwards = %v, want ErrInvalidCredentials", i, err)
				}
			}
			svc, err := restart(t, f.fixture)
			if err != nil {
				t.Fatalf("restart = %v", err)
			}
			for i, typed := range spellings {
				c := clientAt(i + 10)
				if _, err := svc.PasswordLogin(t.Context(), c, account.Credentials{Username: "alice", Password: access.NewSecret(typed)}); !errors.Is(err, account.ErrInvalidCredentials) {
					t.Errorf("the issued spelling %d after a restart = %v, want ErrInvalidCredentials", i, err)
				}
			}
		})
	}
}
