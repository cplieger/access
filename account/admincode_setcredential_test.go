package account_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// codeStep issues alice an everything admin code and redeems it from c,
// answering the set-credential step it opens, which lists methods, and the
// shown code.
func codeStep(t *testing.T, f *sfFixture, c account.Client, methods ...access.Method) (*access.User, access.Secret, access.Secret) {
	t.Helper()
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostEverything})
	out := redeemCode(t, f, c, issued.Code)
	if p := out.Pending; p == nil || p.Next != account.NextSetCredential || !slices.Equal(p.Methods, methods) {
		t.Fatalf("the redemption = %+v, want a set-credential step with %v", out.Pending, methods)
	}
	return alice, out.Pending.Ticket, issued.Code
}

// enrolFinish completes a NextEnrol ticket from c by TOTP or by passkey.
type enrolFinish func(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret) (account.EnrolmentResult, error)

var enrolFinishes = []struct {
	finish enrolFinish
	name   string
}{
	{func(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret) (account.EnrolmentResult, error) {
		e, err := f.svc.PendingTOTPBegin(t.Context(), c, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPBegin = %v", err)
		}
		return f.svc.PendingTOTPFinish(t.Context(), c, ticket, access.NewSecret(codeNow(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text}))))
	}, "totp_enrolment"},
	{func(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret) (account.EnrolmentResult, error) {
		return pendingEnrolPasskeyRaw(t, f, c, ticket, accesstest.NewPasskeyDevice(t))
	}, "passkey_enrolment"},
}

// TestSetCredentialStepEndsSignedIn pins the step's end: the code already
// proved the person, so the step signs in as an invite's finish does. A
// password set with the second-factor rule off signs in by password, a
// passkey set under either setting signs in with a session counted as both
// factors, and under the rule the enrolment finish signs in with the new
// recovery code, by TOTP or by passkey.
func TestSetCredentialStepEndsSignedIn(t *testing.T) {
	t.Parallel()
	rule := account.Rules{RequireSecondFactor: true}
	c := clientAt(1)
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		alice, ticket, _ := codeStep(t, f, c, access.MethodPassword, access.MethodPasskey)
		out, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword))
		in := requireSetSignedIn(t, out, err, alice.ID)
		if in.Session.AuthMethod != access.MethodPassword || in.Session.MultiFactor {
			t.Errorf("the session = %s multi-factor %v, want a password session", in.Session.AuthMethod, in.Session.MultiFactor)
		}
		requireBy(t, f, account.EventPasswordSet, alice.ID, in.Session.ID)
	})
	for _, tc := range []struct {
		name string
		r    account.Rules
	}{{"passkey_rule_off", account.Rules{}}, {"passkey_rule_on", rule}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, tc.r, nil)
			alice, ticket, _ := codeStep(t, f, c, access.MethodPassword, access.MethodPasskey)
			in, err := setPasskey(t, f, c, ticket, accesstest.NewPasskeyDevice(t))
			switch {
			case err != nil:
				t.Fatalf("SetCredentialPasskeyFinish = %v", err)
			case in.User == nil || in.User.ID != alice.ID || in.Token.IsZero() || in.DeviceCookie.IsZero():
				t.Fatalf("SetCredentialPasskeyFinish = %+v, want alice signed in", in)
			case in.Session.AuthMethod != access.MethodPasskey || !in.Session.MultiFactor:
				t.Errorf("the session = %s multi-factor %v, want a passkey session counted as both factors", in.Session.AuthMethod, in.Session.MultiFactor)
			}
			if ss := sessionsOf(t, f.mem, alice.ID); len(ss) != 1 {
				t.Errorf("alice holds %d sessions, want the step's one", len(ss))
			}
		})
	}
	for _, tc := range enrolFinishes {
		t.Run("rule_on_"+tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, rule, nil)
			alice, ticket, _ := codeStep(t, f, c, access.MethodPassword, access.MethodPasskey)
			out, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword))
			staged := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
			done, err := tc.finish(t, f, c, staged.Ticket)
			switch {
			case err != nil:
				t.Fatalf("the enrolment finish = %v, want a sign-in", err)
			case done.Waiting != nil || done.SignedIn.User == nil || done.SignedIn.User.ID != alice.ID || done.SignedIn.Token.IsZero():
				t.Fatalf("the enrolment finish = %+v, want alice signed in", done)
			case done.SignedIn.RecoveryCode.IsZero() || !done.SignedIn.Session.MultiFactor:
				t.Errorf("the finish = recovery code shown %v, multi-factor %v; want both", !done.SignedIn.RecoveryCode.IsZero(), done.SignedIn.Session.MultiFactor)
			}
			if storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
				t.Error("the finish wrote no password")
			}
		})
	}
}

// TestSetCredentialStepSpendsTheCode pins storage rule 10 at a code's
// set-credential finish, a staged password's enrolment finishes included:
// one whose Update published and then erred answers the store's error and
// stores the user's RecoveryGeneration raised, so the ticket it keeps
// finishes no second time and binds nothing more.
func TestSetCredentialStepSpendsTheCode(t *testing.T) {
	t.Parallel()
	c := clientAt(1)
	on := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
	for _, tc := range []struct {
		finish   func(t *testing.T, f *sfFixture, ticket access.Secret) error
		name     string
		rules    account.Rules
		passkeys int
		staged   bool
	}{
		{name: "password", finish: func(t *testing.T, f *sfFixture, ticket access.Secret) error {
			_, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword))
			return err
		}},
		{name: "passkey", passkeys: 1, finish: func(t *testing.T, f *sfFixture, ticket access.Secret) error {
			pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), c, ticket)
			if err != nil {
				return err
			}
			_, err = f.svc.SetCredentialPasskeyFinish(t.Context(), c, pc.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(pc.Options)))
			return err
		}},
		{name: "staged_totp", rules: on, staged: true, finish: func(t *testing.T, f *sfFixture, ticket access.Secret) error {
			e, err := f.svc.PendingTOTPBegin(t.Context(), c, ticket)
			if err != nil {
				return err
			}
			_, err = f.svc.PendingTOTPFinish(t.Context(), c, ticket, access.NewSecret(codeNow(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text}))))
			return err
		}},
		{name: "staged_passkey", rules: on, staged: true, passkeys: 1, finish: func(t *testing.T, f *sfFixture, ticket access.Secret) error {
			pc, err := f.svc.PendingPasskeyBegin(t.Context(), c, ticket)
			if err != nil {
				return err
			}
			_, err = f.svc.PendingPasskeyFinish(t.Context(), c, pc.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(pc.Options)))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newSF(t, tc.rules, pwOptions{options: keyOptions(options{store: fs}, nil)})
			alice, ticket, _ := codeStep(t, f, c, access.MethodPassword, access.MethodPasskey)
			if tc.staged {
				out, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword))
				ticket = pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
			}
			minted := storedUser(t, f.mem, alice.ID).RecoveryGeneration
			fs.failAfterApplyOf("CreateSession")
			if err := tc.finish(t, f, ticket); !errors.Is(err, errFault) {
				t.Fatalf("the finish whose Update published and then erred = %v, want its store error", err)
			}
			if got := storedUser(t, f.mem, alice.ID).RecoveryGeneration; got <= minted {
				t.Errorf("RecoveryGeneration after the published finish = %d, want above %d", got, minted)
			}
			if err := tc.finish(t, f, ticket); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("the kept ticket's second finish = %v, want access.ErrTokenInvalid", err)
			}
			if n, k := len(sessionsOf(t, f.mem, alice.ID)), len(passkeysOf(t, f.mem, alice.ID)); n != 1 || k != tc.passkeys {
				t.Errorf("alice holds %d sessions and %d passkeys, want the published finish's 1 and %d", n, k, tc.passkeys)
			}
		})
	}
}

// hashHook calls at before each derivation of the Hashing it wraps.
type hashHook struct {
	account.Hashing
	at func(ctx context.Context)
}

func (h hashHook) Hash(ctx context.Context, password string) (access.Hash, error) {
	h.at(ctx)
	return h.Hashing.Hash(ctx, password)
}

// TestSetCredentialPasswordMeetsTheRuleTurnedOn: the standard's rule 1.4. A
// password set that began with the second-factor rule off, and whose write
// runs once the rule is on, mints no single-factor session: it answers
// ErrSecondFactorRequired, writes no password and keeps its ticket, which
// signs in once the rule is off again.
func TestSetCredentialPasswordMeetsTheRuleTurnedOn(t *testing.T) {
	t.Parallel()
	var (
		f     *sfFixture
		armed atomic.Bool
		other access.Secret
	)
	o := pwOptions{options: keyOptions(options{}, nil)}
	o.hooks.WrapHasher = func(inner account.Hashing) account.Hashing {
		return hashHook{Hashing: inner, at: func(ctx context.Context) {
			if !armed.CompareAndSwap(true, false) {
				return
			}
			f.set(secondFactorOn(account.Rules{}))
			if _, err := f.authenticate(ctx, other); err != nil {
				t.Errorf("the verification that applies the rule = %v, want it", err)
			}
		}}
	}
	f = newSF(t, account.Rules{}, o)
	c := clientAt(1)
	storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP) // the rule waits for an owner's break-glass path
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	red := redeemCode(t, f, c, issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostEverything}).Code)
	if red.Pending == nil {
		t.Fatalf("the redemption = %+v, want the set-credential step", red)
	}
	ticket := red.Pending.Ticket
	_, other = twoFactorSession(t, f.fixture, mustUser(t, f.mem, "ann", access.RoleUser))
	armed.Store(true)
	if _, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, account.ErrSecondFactorRequired) {
		t.Fatalf("the password set the rule met while it ran = %v, want ErrSecondFactorRequired", err)
	}
	if !storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() || len(sessionsOf(t, f.mem, alice.ID)) != 0 {
		t.Fatal("the refused set wrote a password or a session")
	}
	f.set(account.Rules{})
	out, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword))
	requireSetSignedIn(t, out, err, alice.ID)
}

// TestEverythingCodeEndsSignedIn follows one everything code under the
// second-factor rule from its issue to a session: the redemption opens the
// set-credential step, the chosen password waits for its factor, the TOTP
// enrolment signs in, and a later sign-in from another browser asks that
// factor.
func TestEverythingCodeEndsSignedIn(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{RequireSecondFactor: true}, nil)
	c := clientAt(1)
	alice, ticket, _ := codeStep(t, f, c, access.MethodPassword, access.MethodPasskey)
	out, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword))
	staged := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
	done, err := enrolFinishes[0].finish(t, f, c, staged.Ticket)
	if err != nil || done.SignedIn.User == nil || done.SignedIn.User.ID != alice.ID {
		t.Fatalf("the enrolment finish = %+v, %v; want alice signed in", done, err)
	}
	next, err := f.step1(t.Context(), clientAt(2), "alice", chosenPassword)
	pending(t, next, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode)
}

// TestAdminCodeSecondFactorForcesEnrol pins the granted browser: after a
// second_factor code that keeps the password, under the second-factor rule,
// the password sign-in on the browser the code granted goes on to
// enrolment, and the same sign-in on another browser, which the code made a
// new device, is refused enrolment.
func TestAdminCodeSecondFactorForcesEnrol(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{RequireSecondFactor: true}, nil)
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	storeTOTP(t, f.mem, alice)
	issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostSecondFactor})
	granted := clientAt(1)
	out := redeemCode(t, f, granted, issued.Code)
	if out.Username != "alice" || out.DeviceCookie.IsZero() {
		t.Fatalf("the redemption = %+v, want alice's name and a granted cookie", out)
	}
	granted.Device = out.DeviceCookie
	step, err := f.step1(t.Context(), granted, "alice", goodPassword)
	pending(t, step, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
	if _, err := f.step1(t.Context(), clientAt(2), "alice", goodPassword); !errors.Is(err, account.ErrEnrolNeedsKnownDevice) {
		t.Errorf("the sign-in on a browser the code did not grant = %v, want ErrEnrolNeedsKnownDevice", err)
	}
}

// TestSetCredentialRefusesTheAdminCode pins is_admin_code: the code that
// opened the step, typed as the new password in any spelling Parse reads,
// is refused with no hash and the ticket kept; another well-formed code is
// a password like any other.
func TestSetCredentialRefusesTheAdminCode(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	c := clientAt(1)
	alice, ticket, code := codeStep(t, f, c, access.MethodPassword, access.MethodPasskey)
	for _, typed := range []string{code.Reveal(), strings.ToLower(strings.ReplaceAll(code.Reveal(), "-", ""))} {
		_, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(typed))
		requirePasswordError(t, err, access.PasswordIsAdminCode)
	}
	if !storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
		t.Fatal("a refused admin code was written as the password")
	}
	out, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(strangerCode()))
	requireSetSignedIn(t, out, err, alice.ID)
}

// TestStagedPasswordRecheckedAtFinish pins the finish's two rechecks. Each
// enrolment finish of a password staged under the second-factor rule, with
// DisablePasswordLogin on or MethodUsable refusing on the finish's own tx,
// answers access.ErrTokenInvalid, commits nothing, charges one failed step
// attempt and drops the ticket for good; unchanged rules, or the rule turned
// off, sign in and write the password. SetCredentialPassword with MethodUsable
// refusing answers ErrPasswordLoginDisabled, writes and stages nothing and
// keeps the ticket, so the listed passkey still completes the step.
func TestStagedPasswordRecheckedAtFinish(t *testing.T) {
	t.Parallel()
	c := clientAt(1)
	// refusable is a fault-store fixture with twoPerHour's account window;
	// after refuseNext its MethodUsable refuses the password only on the next
	// Update's tx, so a check on the root store or another Update passes it.
	refusable := func(t *testing.T, r account.Rules) (f *sfFixture, refuseNext func()) {
		t.Helper()
		var deciding atomic.Int64
		fs := newFaultStore()
		r.Scopes = keyRules().Scopes
		r.MethodUsable = func(_ context.Context, tx account.Tx, _ *access.User, m access.Method) bool {
			ft, ok := tx.(*faultTx)
			return tx != nil && (m != access.MethodPassword || !ok || int64(ft.update) != deciding.Load())
		}
		f = newSF(t, r, pwOptions{options: keyOptions(options{store: fs}, nil), limiter: twoPerHour})
		return f, func() { fs.onUpdate(func(_ context.Context, n int) { deciding.CompareAndSwap(0, int64(n)) }) }
	}
	for _, fin := range enrolFinishes {
		for _, tc := range []struct {
			name                      string
			disable, refusal, ruleOff bool
		}{{name: "unchanged"}, {name: "second_factor_off", ruleOff: true}, {name: "disable_password_login", disable: true}, {name: "method_usable", refusal: true}} {
			t.Run(fin.name+"_"+tc.name, func(t *testing.T) {
				t.Parallel()
				f, refuseNext := refusable(t, account.Rules{RequireSecondFactor: true})
				alice, ticket, _ := codeStep(t, f, c, access.MethodPassword, access.MethodPasskey)
				out, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword))
				staged := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
				after := *f.rules.Load()
				after.DisablePasswordLogin, after.RequireSecondFactor = tc.disable, !tc.ruleOff
				f.set(after)
				before, journal := heldOf(t, f, alice.ID), logOf(t, f.mem)
				if tc.refusal {
					refuseNext()
				}
				done, err := fin.finish(t, f, c, staged.Ticket)
				if !tc.disable && !tc.refusal {
					if err != nil || done.SignedIn.User == nil {
						t.Fatalf("the finish = %+v, %v; want a sign-in", done, err)
					}
					if _, err := f.step1(t.Context(), clientAt(2), "alice", chosenPassword); err != nil {
						t.Errorf("a sign-in with the staged password after the finish = %v, want it to verify", err)
					}
					return
				}
				if !errors.Is(err, access.ErrTokenInvalid) {
					t.Fatalf("the finish = %v, want access.ErrTokenInvalid", err)
				}
				held := heldOf(t, f, alice.ID)
				held.Failures, before.Failures = nil, nil
				if !sameRows(held, before) {
					t.Errorf("the refused finish left %+v, want %+v", held, before)
				}
				if got := logOf(t, f.mem); !reflect.DeepEqual(got, journal) {
					t.Errorf("the journal after the refused finish holds %d entries, want the %d before it unchanged", len(got), len(journal))
				}
				wantWindowFailure(t, f, "alice", true)
				after.DisablePasswordLogin = false
				f.set(after)
				if _, err := f.svc.PendingTOTPBegin(t.Context(), c, staged.Ticket); !errors.Is(err, access.ErrTokenInvalid) {
					t.Errorf("the dropped ticket after the rule is lifted = %v, want access.ErrTokenInvalid", err)
				}
			})
		}
	}
	for _, tc := range []struct {
		name string
		rule bool
	}{{"rule_off", false}, {"rule_on", true}} {
		t.Run("set_password_refused_"+tc.name, func(t *testing.T) {
			t.Parallel()
			f, refuseNext := refusable(t, account.Rules{RequireSecondFactor: tc.rule})
			alice, ticket, _ := codeStep(t, f, c, access.MethodPassword, access.MethodPasskey)
			refuseNext()
			if _, err := f.svc.SetCredentialPassword(t.Context(), c, ticket, access.NewSecret(chosenPassword)); !errors.Is(err, account.ErrPasswordLoginDisabled) {
				t.Fatalf("SetCredentialPassword with MethodUsable refusing = %v, want ErrPasswordLoginDisabled", err)
			}
			if !storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
				t.Error("the refused step wrote the password")
			}
			in, err := setPasskey(t, f, c, ticket, accesstest.NewPasskeyDevice(t))
			if err != nil || in.User == nil || in.User.ID != alice.ID {
				t.Errorf("the listed passkey after the refusal = %+v, %v; want alice signed in", in.User, err)
			}
		})
	}
}

// TestSetCredentialPasskeyUnderDisabledPasswordLogin pins a code ticket as
// no password's: with password sign-in off, an everything code's step
// offers the passkey alone, and setting it signs in.
func TestSetCredentialPasskeyUnderDisabledPasswordLogin(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostEverything})
	f.set(account.Rules{Scopes: keyRules().Scopes, DisablePasswordLogin: true})
	c := clientAt(1)
	out := redeemCode(t, f, c, issued.Code)
	if p := out.Pending; p == nil || !slices.Equal(p.Methods, []access.Method{access.MethodPasskey}) {
		t.Fatalf("the redemption = %+v, want a passkey-only set-credential step", out.Pending)
	}
	in, err := setPasskey(t, f, c, out.Pending.Ticket, accesstest.NewPasskeyDevice(t))
	if err != nil || in.User == nil || in.User.ID != alice.ID {
		t.Errorf("the passkey step = %+v, %v; want alice signed in", in.User, err)
	}
}
