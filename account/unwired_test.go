package account_test

import (
	"cmp"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// unwiredWorld is a Service with passkeys wired and TOTP unwired, under
// RequireSecondFactor, and alice holding a password, a usable passkey, a
// recovery code and a TOTP record sealed under a sealer the Service never
// holds, so opening the record cannot succeed.
type unwiredWorld struct {
	*pkFixture
	alice  *access.User
	pr     access.Principal
	secret []byte
	stored access.TOTP
}

func newUnwiredWorld(t *testing.T) *unwiredWorld {
	t.Helper()
	f := newPK(t, pwOptions{rules: func() account.Rules { return account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin} }})
	mustOwner(t, f.mem, "root@home")
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	f.enrol(t, alice, accesstest.NewPasskeyDevice(t))
	storeRecoveryCode(t, f.mem, alice)
	secret := sealTOTP(t, f.mem, access.NewEphemeralSealer(), alice)
	stored, _ := totpRecord(t, f.mem, alice.ID)
	return &unwiredWorld{pkFixture: f, alice: alice, pr: f.sessionPrincipal(t, alice, time.Now()), secret: secret, stored: stored}
}

// untouched requires alice's TOTP record as stored and no TOTP failure counted.
func (w *unwiredWorld) untouched(t *testing.T) {
	t.Helper()
	if rec, found := totpRecord(t, w.mem, w.alice.ID); !found || rec != w.stored {
		t.Errorf("TOTP record = %+v, %t; want it as stored, %+v", rec, found, w.stored)
	}
	if n, found := totpFailures(t, w.mem, w.svc, "alice@home"); found {
		t.Errorf("a TOTP failure was counted: %+v", n)
	}
}

// TestTOTPUnwired checks the census for Config.TOTP unset: every operation that enrols
// or reseals answers ErrTOTPDisabled, every one that verifies a code
// ErrSecondFactorUnavailable, all write nothing, and a stored record still counts.
func TestTOTPUnwired(t *testing.T) {
	t.Parallel()
	ticket := access.NewSecret("any-ticket")
	for _, tc := range []struct {
		name string
		call func(t *testing.T, w *unwiredWorld) error
		want error // nil: ErrTOTPDisabled
	}{
		{"StepUpCode", func(t *testing.T, w *unwiredWorld) error {
			_, err := w.svc.StepUpCode(t.Context(), localClient, w.pr, codeNow(w.secret))
			return err
		}, account.ErrSecondFactorUnavailable},
		{"BeginTOTP", func(t *testing.T, w *unwiredWorld) error {
			before := account.PendingOf(w.svc).Len()
			_, err := w.svc.BeginTOTP(t.Context(), account.Client{}, w.pr)
			if n := account.PendingOf(w.svc).Len(); n != before {
				t.Errorf("pending entries %d to %d: a refused begin drew a secret", before, n)
			}
			return err
		}, nil},
		{"FinishTOTP", func(t *testing.T, w *unwiredWorld) error {
			_, err := w.svc.FinishTOTP(t.Context(), localClient, w.pr, account.TOTPFinish{Ticket: ticket, Code: "123456", CurrentCode: codeNow(w.secret)})
			return err
		}, nil},
		{"PendingTOTPBegin", func(t *testing.T, w *unwiredWorld) error {
			_, err := w.svc.PendingTOTPBegin(t.Context(), localClient, ticket)
			return err
		}, nil},
		{"PendingTOTPFinish", func(t *testing.T, w *unwiredWorld) error {
			_, err := w.svc.PendingTOTPFinish(t.Context(), localClient, ticket, "123456")
			return err
		}, nil},
		{"ResealTOTP", func(t *testing.T, w *unwiredWorld) error {
			_, _, err := w.svc.ResealTOTP(t.Context())
			return err
		}, nil},
		{"RegenerateRecoveryCode_code_proof", func(t *testing.T, w *unwiredWorld) error {
			_, err := w.svc.RegenerateRecoveryCode(t.Context(), localClient, w.pr, account.ProofCode(codeNow(w.secret)))
			return err
		}, account.ErrSecondFactorUnavailable},
		{"PasskeyRegisterBegin_code_proof", func(t *testing.T, w *unwiredWorld) error {
			_, err := w.svc.PasskeyRegisterBegin(t.Context(), localClient, w.pr, account.ProofCode(codeNow(w.secret)))
			return err
		}, account.ErrSecondFactorUnavailable},
		{"RemovePasskey_code_proof", func(t *testing.T, w *unwiredWorld) error {
			extra := addPasskey(t, w.mem, w.alice, rpID) // a second one, so the removal passes its guards
			return w.svc.RemovePasskey(t.Context(), localClient, w.pr, extra.ID, account.Removal{Proof: account.ProofCode(codeNow(w.secret))})
		}, account.ErrSecondFactorUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newUnwiredWorld(t)
			if err, want := tc.call(t, w), cmp.Or(tc.want, account.ErrTOTPDisabled); !errors.Is(err, want) {
				t.Errorf("%s with TOTP unwired = %v, want %v", tc.name, err, want)
			}
			w.untouched(t)
		})
	}
	t.Run("RemoveTOTP_asks_for_a_proof", func(t *testing.T) {
		t.Parallel()
		w := newUnwiredWorld(t)
		if err := w.svc.RemoveTOTP(t.Context(), localClient, w.pr, account.Removal{}); !errors.Is(err, account.ErrSecondFactorProofRequired) {
			t.Fatalf("RemoveTOTP with TOTP unwired = %v, want ErrSecondFactorProofRequired", err)
		}
		w.untouched(t)
	})
	t.Run("ResetSecondFactor", func(t *testing.T) {
		t.Parallel()
		w := newUnwiredWorld(t)
		if err := w.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), w.alice.ID); err != nil {
			t.Fatalf("ResetSecondFactor with TOTP unwired = %v, want nil", err)
		}
		if !secondFactorGone(t, w.mem, w.alice) {
			t.Error("the reset left alice's TOTP record or recovery code")
		}
	})
	t.Run("readers", func(t *testing.T) {
		t.Parallel()
		w := newUnwiredWorld(t)
		st, err := w.svc.State(t.Context(), localClient)
		if err != nil || st.TOTP {
			t.Errorf("State = %+v, %v; want TOTP false", st, err)
		}
		me, err := w.svc.Me(t.Context(), localClient, w.pr)
		if got := me.Methods.TOTP; err != nil || !got.Enrolled || got.Usable || !got.Removable {
			t.Errorf("Me TOTP = %+v, %v; want enrolled, not usable, removable", got, err)
		}
		w.untouched(t)
	})
}

// TestAForgottenKeyLetsNobodyIn: an app that names no key for the authenticator apps, by
// mistake or because its key file is missing, asks for the one somebody has. Without that
// their password alone would let anybody in. Who has none signs in as ever.
func TestAForgottenKeyLetsNobodyIn(t *testing.T) {
	t.Parallel()
	f := newPK(t, pwOptions{})
	bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
	passwordUser(t, f.mem, f.hasher, "carol@home", goodPassword)
	secret := sealTOTP(t, f.mem, access.NewEphemeralSealer(), bob)
	out, err := f.step1(t.Context(), clientAt(1), "bob@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeNow(secret)); !errors.Is(err, account.ErrSecondFactorUnavailable) {
		t.Errorf("bob's code = %v, want ErrSecondFactorUnavailable", err)
	}
	if _, err := f.stepUp(t.Context(), clientAt(1), f.sessionPrincipal(t, bob, time.Now()), goodPassword); !errors.Is(err, account.ErrSecondFactorHeld) {
		t.Errorf("bob's step-up by the password alone = %v, want account.ErrSecondFactorHeld", err)
	}
	in, err := f.login(t.Context(), clientAt(2), "carol@home", goodPassword)
	if err != nil {
		t.Fatalf("carol, who has no second factor = %v, want signed in", err)
	}
	pr, err := f.authenticate(t.Context(), in.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.StepUpCode(t.Context(), clientAt(2), pr, "123456"); !errors.Is(err, account.ErrTOTPDisabled) {
		t.Errorf("a code of hers = %v, want ErrTOTPDisabled in an app that offers none", err)
	}
}

// TestRequireSecondFactorNeedsAWiredFactor checks the refusal of
// RequireSecondFactor with neither TOTP nor passkeys wired at every
// operation after a reload, as New refuses it, and CheckRules' refusal of
// the rule for the break-glass path, which no passkey gives, whether
// passkeys are wired or not: a save is told the fix that gives the path.
func TestRequireSecondFactorNeedsAWiredFactor(t *testing.T) {
	t.Parallel()
	refused := func(t *testing.T, what string, err error) {
		t.Helper()
		var re *account.RulesError
		if !errors.Is(err, account.ErrRulesInvalid) || !errors.As(err, &re) || re.Field != "RequireSecondFactor" || !strings.Contains(re.Reason, "no second factor is wired") {
			t.Errorf("%s = %v, want a *RulesError for RequireSecondFactor naming the unwired second factor", what, err)
		}
	}
	noPath := func(t *testing.T, what string, err error) {
		t.Helper()
		if re, ok := errors.AsType[*account.RulesError](err); !ok || re.Field != "RequireSecondFactor" || re.Reason != noPathReason {
			t.Errorf("%s = %v, want a *RulesError for RequireSecondFactor with Reason %q", what, err, noPathReason)
		}
	}
	ruleOn := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
	t.Run("nothing_wired", func(t *testing.T) {
		t.Parallel()
		var r atomic.Pointer[account.Rules]
		r.Store(&account.Rules{})
		f := newPW(t, pwOptions{rules: func() account.Rules { return *r.Load() }})
		passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		noPath(t, "CheckRules with nothing wired", f.svc.CheckRules(t.Context(), f.mem, f.next(ruleOn)))
		r.Store(&ruleOn)
		_, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
		refused(t, "PasswordLogin after a reload", err)
	})
	t.Run("passkeys_wired", func(t *testing.T) {
		t.Parallel()
		f := newPK(t, pwOptions{})
		noPath(t, "CheckRules with passkeys wired and TOTP unwired", f.svc.CheckRules(t.Context(), f.mem, f.next(ruleOn)))
	})
}
