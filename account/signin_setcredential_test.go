package account_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
)

// chosenPassword is a password checkPassword accepts for alice.
const chosenPassword = "a-password-of-alices-own-9"

// setCredentialTicket issues alice an everything admin code and answers
// the NextSetCredential ticket its redemption from c mints, listing
// methods.
func setCredentialTicket(t *testing.T, f *sfFixture, c account.Client, methods ...access.Method) (*access.User, access.Secret, access.Secret) {
	t.Helper()
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	code := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostEverything}).Code
	out := redeemCode(t, f, c, code)
	return alice, code, pending(t, account.LoginResult{Pending: out.Pending}, nil, account.NextSetCredential, methods...).Ticket
}

func plain(c account.Client) account.Client {
	c.Secure = false
	return c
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

// requireSetSignedIn requires out to be the set-credential step's sign-in
// of userID: a session and its token, with no recovery code, since the
// password it set binds no second factor.
func requireSetSignedIn(t *testing.T, out account.LoginResult, err error, userID int64) account.SignedIn {
	t.Helper()
	in := requireSignedIn(t, out, err, userID)
	if !in.RecoveryCode.IsZero() {
		t.Error("a replacement binding no second factor was issued a recovery code")
	}
	return in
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

// onlySession is the ID of userID's one stored session.
func onlySession(t *testing.T, f *sfFixture, userID int64) string {
	t.Helper()
	ss := sessionsOf(t, f.mem, userID)
	if len(ss) != 1 {
		t.Fatalf("user %d holds %d sessions, want one", userID, len(ss))
	}
	return ss[0].ID
}

// writePassword stores carol's password hash as u's, as a credential change
// meanwhile would, and answers it.
func writePassword(t *testing.T, f *sfFixture, u *access.User) access.Hash {
	t.Helper()
	stored := storedUser(t, f.mem, u.ID)
	stored.PasswordHash = passwordUser(t, f.mem, f.hasher, "carol", goodPassword).PasswordHash
	if err := f.mem.UpdateUser(t.Context(), stored); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	return stored.PasswordHash
}

// requirePasswordError requires err to be a *access.PasswordError of reason.
func requirePasswordError(t *testing.T, err error, reason access.PasswordRejection) {
	t.Helper()
	pe, ok := errors.AsType[*access.PasswordError](err)
	if !ok || pe.Reason != reason {
		t.Fatalf("error %v, want PasswordError %s", err, reason)
	}
}

// TestSetCredentialPassword sets the credential by password:
// NIST SP 800-63B-4 §3.1.1.2's checks, the admin code spent with the
// replacement, the rule on staging the password for the enrolment finish.
func TestSetCredentialPassword(t *testing.T) {
	t.Parallel()
	t.Run("admin_code_spent", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		alice, code, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		requireSetSignedIn(t, out, err, alice.ID)
		_, err = f.svc.RedeemAdminCode(t.Context(), clientAt(2), code)
		requireMiss(t, err, "the code after set-password")
		if _, err := f.step1(t.Context(), clientAt(3), "alice", code.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("the code as a password after set-password = %v, want ErrInvalidCredentials", err)
		}
	})
	// NIST SP 800-63B-4 §3.1.1.2: the chosen password meets checkPassword
	// with the account's username; a refusal keeps the ticket.
	t.Run("checked_and_kept", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret("fourteen-chars"))
		requirePasswordError(t, err, access.PasswordTooShort)
		_, err = f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret("alice-alice-alice-1"))
		requirePasswordError(t, err, access.PasswordContainsUsername)
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("a refused password was written")
		}
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		requireSetSignedIn(t, out, err, alice.ID)
	})
	t.Run("passphrase_accepted", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret("tree bird fish wolf"))
		requireSetSignedIn(t, out, err, alice.ID)
	})
	// A ticket whose Methods lack password
	// answers ErrPasswordLoginDisabled, writes nothing and keeps the ticket.
	t.Run("password_login_off", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{DisablePasswordLogin: true}, pwOptions{})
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
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		sealTOTP(t, f.mem, f.sealer, u)
		out, err := f.step1(t.Context(), localClient, "bob", goodPassword)
		p := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP)
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, p.Ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("SetCredentialPassword on a NextSecondFactor ticket = %v, want access.ErrTokenInvalid", err)
		}
	})
	// Re-check of an admin code's ticket (cal.com GHSA-9r3w-4j8q-pw98: a
	// reset token outliving a changed credential): PasswordHash still the
	// one the redemption left.
	t.Run("recheck_password_written", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		writePassword(t, f, alice)
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("SetCredentialPassword after a password was written = %v, want access.ErrTokenInvalid", err)
		}
		if _, ok := account.TicketOf(f.svc, ticket); ok {
			t.Error("the ended ticket is still live")
		}
	})
}

// TestSetCredentialPasswordUnderTheRule checks the staged password:
// under RequireSecondFactor, SetCredentialPassword writes nothing and
// replaces the ticket with a NextEnrol one holding the password's hash,
// which the enrolment finish writes beside the factor and a recovery code.
func TestSetCredentialPasswordUnderTheRule(t *testing.T) {
	t.Parallel()
	rule := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
	stage := func(t *testing.T, f *sfFixture) (*access.User, access.Secret) {
		t.Helper()
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		next := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
		// A ticket is replaced whenever its state changes.
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the replaced ticket = %v, want access.ErrTokenInvalid", err)
		}
		if got, ok := account.TicketOf(f.svc, next.Ticket); !ok || !got.Recovers {
			t.Errorf("the replacement = %+v, %t; want it to keep its admin code origin", got, ok)
		}
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.IsZero() {
			t.Error("set-password under the rule wrote the password")
		}
		if n := len(eventsOf(f.events, account.EventPasswordSet)); n != 0 {
			t.Errorf("set-password under the rule journalled %d password_set, want none", n)
		}
		return alice, next.Ticket
	}
	// Each binding the finish writes is journalled by the session the finish
	// signs in with.
	t.Run("totp_finish_writes_it", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		alice, ticket := stage(t, f)
		if err := pendingEnrolTOTPRaw(t, f, localClient, ticket); err != nil {
			t.Fatalf("PendingTOTPFinish = %v", err)
		}
		sess := onlySession(t, f, alice.ID)
		for _, kind := range []account.EventKind{account.EventPasswordSet, account.EventTOTPAdded, account.EventRecoveryCodeIssued} {
			requireBy(t, f, kind, alice.ID, sess)
		}
	})
	t.Run("passkey_finish_writes_it", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		alice, ticket := stage(t, f)
		if _, err := pendingEnrolPasskeyRaw(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t)); err != nil {
			t.Fatalf("PendingPasskeyFinish = %v", err)
		}
		sess := onlySession(t, f, alice.ID)
		for _, kind := range []account.EventKind{account.EventPasswordSet, account.EventPasskeyAdded, account.EventRecoveryCodeIssued} {
			requireBy(t, f, kind, alice.ID, sess)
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
	// The re-check runs at every later step, the enrolment finish included
	// (cal.com GHSA-9r3w-4j8q-pw98).
	t.Run("recheck_at_the_finish", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		alice, ticket := stage(t, f)
		e, err := f.svc.PendingTOTPBegin(t.Context(), localClient, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPBegin = %v", err)
		}
		written := writePassword(t, f, alice)
		code := codeNow(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text}))
		if _, err := f.svc.PendingTOTPFinish(t.Context(), localClient, ticket, access.NewSecret(code)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the finish after a password was written = %v, want access.ErrTokenInvalid", err)
		}
		if u := storedUser(t, f.mem, alice.ID); !u.PasswordHash.Equal(written) {
			t.Error("a refused finish wrote the staged password")
		}
	})
	// Ticket-method function at set-password's replacement: a hook
	// refusing passkeys leaves totp.
	t.Run("hook_refusing_passkeys", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, MethodUsable: refusePasskeys}, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		pending(t, out, err, account.NextEnrol, access.MethodTOTP)
	})
	// An empty NextEnrol set at the replacement is no_usable_method and
	// keeps the ticket, the admin code's only grant left, so a retry once a
	// method is back stages the password.
	t.Run("no_way_to_enrol", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, rule, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		f.set(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, DisableTOTP: true, MethodUsable: refusePasskeys})
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, account.ErrNoUsableMethod) {
			t.Fatalf("SetCredentialPassword = %v, want ErrNoUsableMethod", err)
		}
		if _, ok := account.TicketOf(f.svc, ticket); !ok {
			t.Fatal("no_usable_method ended the ticket")
		}
		f.set(rule)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
	})
}

// setPasskey registers dev on ticket's NextSetCredential from c and answers
// the finish.
func setPasskey(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret, dev *accesstest.PasskeyDevice) (account.SignedIn, error) {
	t.Helper()
	pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), c, ticket)
	if err != nil {
		t.Fatalf("SetCredentialPasskeyBegin = %v", err)
	}
	return f.svc.SetCredentialPasskeyFinish(t.Context(), c, pc.ID, bytes.NewReader(dev.Register(pc.Options)))
}

// TestSetCredentialPasskey sets the credential by passkey: a registered
// passkey meets the rule, so the finish writes it and signs in under either
// setting, journalling passkey_added by the session it signs in with.
func TestSetCredentialPasskey(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		r    account.Rules
	}{{"rule_off", account.Rules{}}, {"rule_on", account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}}, {"password_login_off", account.Rules{DisablePasswordLogin: true}}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.r, pwOptions{})
			methods := []access.Method{access.MethodPassword, access.MethodPasskey}
			if tc.r.DisablePasswordLogin {
				methods = methods[1:]
			}
			alice, _, ticket := setCredentialTicket(t, f, localClient, methods...)
			in, err := setPasskey(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
			if err != nil {
				t.Fatalf("SetCredentialPasskeyFinish = %v", err)
			}
			if in.User == nil || in.User.ID != alice.ID || in.Token.IsZero() {
				t.Fatalf("the finish = %+v, want alice signed in", in)
			}
			requireBy(t, f, account.EventPasskeyAdded, alice.ID, in.Session.ID)
			if !in.RecoveryCode.IsZero() {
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
		f := newSF(t, account.Rules{}, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		if _, err := f.svc.SetCredentialPasskeyBegin(t.Context(), plain(localClient), ticket); !errors.Is(err, access.ErrHTTPSRequired) {
			t.Errorf("SetCredentialPasskeyBegin over plain = %v, want access.ErrHTTPSRequired", err)
		}
	})
	// A ticket that does not list passkey begins nothing.
	t.Run("not_listed", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{MethodUsable: refusePasskeys}, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword)
		if _, err := f.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("SetCredentialPasskeyBegin = %v, want access.ErrTokenInvalid", err)
		}
	})
	t.Run("no_relying_party", func(t *testing.T) {
		t.Parallel()
		var rp atomicRP
		f := newSF(t, account.Rules{}, pwOptions{edit: func(c *account.Config) { c.Passkeys = webauthn.Method(rp.get) }})
		rp.set(f.rp)
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket)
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
		f := newSF(t, account.Rules{}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket)
		if err != nil {
			t.Fatalf("SetCredentialPasskeyBegin = %v", err)
		}
		writePassword(t, f, alice)
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		if _, err := f.svc.SetCredentialPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the finish after a password was written = %v, want access.ErrTokenInvalid", err)
		}
		if n := len(eventsOf(f.events, account.EventPasskeyAdded)); n != 0 {
			t.Error("a refused finish added a passkey")
		}
	})
	// A ceremony of another purpose does not finish a set-credential one.
	t.Run("ceremony_purpose", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket)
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
	f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{store: fs})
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
// and NIST SP 800-63B-4 §3.1.1.2. The hasher stores a password
// NFC-normalised, so a replacement spelling the admin code with U+212A
// KELVIN SIGN for K would hash to the code's own text; it is refused as the
// admin code, grouped and ungrouped, and the ticket then sets a password.
func TestReplacementNormalisedBeforeChecks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		typed func(code string) string
	}{
		{"grouped", func(s string) string { return s }},
		{"ungrouped", func(s string) string { return strings.ReplaceAll(s, "-", "") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{}, nil)
			mustOwner(t, f.mem, "root")
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			var code access.Secret
			for range 64 {
				if code = issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostEverything}).Code; strings.Contains(code.Reveal(), "K") {
					break
				}
			}
			if !strings.Contains(code.Reveal(), "K") {
				t.Fatal("64 issues drew no code holding a K")
			}
			out := redeemCode(t, f, localClient, code)
			ticket := pending(t, account.LoginResult{Pending: out.Pending}, nil, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			kelvin := strings.ReplaceAll(tc.typed(code.Reveal()), "K", "\u212A")
			_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(kelvin))
			requirePasswordError(t, err, access.PasswordIsAdminCode)
			set, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
			requireSetSignedIn(t, set, err, alice.ID)
		})
	}
}
