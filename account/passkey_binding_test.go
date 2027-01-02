package account_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// TestOwnedCeremonyBoundToSession checks WebAuthn Level 3 §13.4.3: the
// relying party keeps a challenge for the operation that requested it, so a
// ceremony a session begins for its own user finishes on that session only.
// Adding a passkey, a passkey step-up and a step-up's ceremony sent as a
// proof, each begun on session A and finished on the same user's session B,
// are access.ErrCeremonyInvalid and change nothing, while A finishes its
// own. Once A is revoked its ceremony finishes on neither.
func TestOwnedCeremonyBoundToSession(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	// unchanged requires token's session to verify still: every finish
	// that succeeds on a session rotates its token.
	unchanged := func(t *testing.T, token masked.Secret) {
		t.Helper()
		if _, err := f.authenticate(t.Context(), token); err != nil {
			t.Errorf("session B after the refused finish = %v, want it unrotated", err)
		}
	}
	t.Run("add_passkey", func(t *testing.T) {
		t.Parallel()
		u := passwordUser(t, f.mem, f.hasher, "carol@home", goodPassword)
		a, _ := f.signedInVia(t, u, access.MethodPassword)
		b, bToken := f.signedInVia(t, u, access.MethodPassword)
		pc, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, a, account.SecondFactorProof{})
		if err != nil {
			t.Fatalf("PasskeyRegisterBegin on A = %v", err)
		}
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		if _, err := f.svc.PasskeyRegisterFinish(t.Context(), b, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("finish on B = %v, want ErrCeremonyInvalid", err)
		}
		if n := len(passkeysOf(t, f.mem, u.ID)); n != 0 {
			t.Errorf("passkeys stored = %d, want 0", n)
		}
		unchanged(t, bToken)
		if _, err := f.register(t, a, accesstest.NewPasskeyDevice(t)); err != nil {
			t.Errorf("begun and finished on A = %v, want the passkey stored", err)
		}
	})
	t.Run("step_up", func(t *testing.T) {
		t.Parallel()
		u := passwordUser(t, f.mem, f.hasher, "dave@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		a, _ := f.signedInVia(t, u, access.MethodPassword)
		b, bToken := f.signedInVia(t, u, access.MethodPassword)
		pc, err := f.svc.StepUpPasskeyBegin(t.Context(), localClient, a)
		if err != nil {
			t.Fatalf("StepUpPasskeyBegin on A = %v", err)
		}
		if _, err := f.svc.StepUpPasskeyFinish(t.Context(), localClient, b, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("finish on B = %v, want ErrCeremonyInvalid", err)
		}
		unchanged(t, bToken)
		if is, err := f.stepUpPasskey(t, localClient, a, dev); err != nil || is.Session.ID != a.SessionID || is.Session.AuthMethod != access.MethodPasskey {
			t.Errorf("begun and finished on A = session %q method %q, %v; want A stepped up by passkey", is.Session.ID, is.Session.AuthMethod, err)
		}
	})
	t.Run("step_up_as_proof", func(t *testing.T) {
		t.Parallel()
		u := passwordUser(t, f.mem, f.hasher, "erin@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		sealTOTP(t, f.mem, f.sealer, u)
		a, _ := f.signedInVia(t, u, access.MethodPassword)
		b, bToken := f.signedInVia(t, u, access.MethodPassword)
		proofOn := func(t *testing.T, p access.Principal) account.SecondFactorProof {
			t.Helper()
			pc, err := f.svc.StepUpPasskeyBegin(t.Context(), localClient, p)
			if err != nil {
				t.Fatalf("StepUpPasskeyBegin = %v", err)
			}
			return account.ProofPasskey(pc.ID, dev.Assert(pc.Options))
		}
		if err := f.svc.RemoveTOTP(t.Context(), clientAt(1), b, account.Removal{Proof: proofOn(t, a)}); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("RemoveTOTP on B with A's ceremony = %v, want ErrCeremonyInvalid", err)
		}
		if _, held, err := f.mem.TOTPByUserID(t.Context(), u.ID); err != nil || !held {
			t.Errorf("TOTP held after the refused removal = %t, %v; want held", held, err)
		}
		unchanged(t, bToken)
		if err := f.svc.RemoveTOTP(t.Context(), clientAt(1), a, account.Removal{Proof: proofOn(t, a)}); err != nil {
			t.Errorf("RemoveTOTP on A with A's ceremony = %v, want removed", err)
		}
	})
	for _, finisher := range []struct {
		want error
		pick func(a, b access.Principal) access.Principal
		name string
		user string
	}{
		{name: "revoked_a_finished_on_b", user: "grace@home", want: access.ErrCeremonyInvalid, pick: func(_, b access.Principal) access.Principal { return b }},
		{name: "revoked_a_finished_on_a", user: "heidi@home", want: account.ErrSessionGone, pick: func(a, _ access.Principal) access.Principal { return a }},
	} {
		t.Run(finisher.name, func(t *testing.T) {
			t.Parallel()
			u := passwordUser(t, f.mem, f.hasher, finisher.user, goodPassword)
			a, _ := f.signedInVia(t, u, access.MethodPassword)
			b, bToken := f.signedInVia(t, u, access.MethodPassword)
			pc, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, a, account.SecondFactorProof{})
			if err != nil {
				t.Fatalf("PasskeyRegisterBegin on A = %v", err)
			}
			if err := f.svc.RevokeSession(t.Context(), b, a.SessionID); err != nil {
				t.Fatalf("RevokeSession(A) from B = %v", err)
			}
			body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
			if _, err := f.svc.PasskeyRegisterFinish(t.Context(), finisher.pick(a, b), pc.ID, bytes.NewReader(body)); !errors.Is(err, finisher.want) {
				t.Errorf("finish of a revoked session's ceremony = %v, want %v", err, finisher.want)
			}
			if n := len(passkeysOf(t, f.mem, u.ID)); n != 0 {
				t.Errorf("passkeys stored = %d, want 0", n)
			}
			unchanged(t, bToken)
		})
	}
}

// TestGuardTOTPEnrolmentBoundToSession pins that a TOTP enrolment a session
// began finishes on that session only: on another session of the same user
// its ticket is access.ErrTokenInvalid and stores nothing.
func TestGuardTOTPEnrolmentBoundToSession(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	a, _ := f.signedInVia(t, u, access.MethodPassword)
	b, _ := f.signedInVia(t, u, access.MethodPassword)
	e, err := f.svc.BeginTOTP(t.Context(), account.Client{}, a)
	if err != nil {
		t.Fatalf("BeginTOTP on A = %v", err)
	}
	in := account.TOTPFinish{Ticket: e.Ticket, Code: codeNow(secretOf(t, e))}
	if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), b, in); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("FinishTOTP on B = %v, want ErrTokenInvalid", err)
	}
	if _, held, err := f.mem.TOTPByUserID(t.Context(), u.ID); err != nil || held {
		t.Errorf("TOTP held after the refused finish = %t, %v; want none", held, err)
	}
	if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), a, in); err != nil {
		t.Errorf("FinishTOTP on A = %v, want enrolled", err)
	}
}
