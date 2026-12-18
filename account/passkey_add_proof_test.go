package account_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestPasskeyAddFinishRechecksTheProof checks that a passkey add commits
// only while the second factor its begin proved still proves the user: the
// proof's passkey removed, or refused by the rules, or the proof's TOTP
// record replaced, or removed while a passkey is a second factor, between
// the begin and the finish, refuses the finish while the user still holds a
// second factor, and stores nothing.
func TestPasskeyAddFinishRechecksTheProof(t *testing.T) {
	// NIST SP 800-63B-4 §4.1.2.1: binding an additional authenticator needs
	// authentication at the highest level the account holds, here by an
	// authenticator the account still holds when the binding commits.
	// WebAuthn Level 3 §7.2: the credential record the assertion verified
	// against.
	t.Parallel()
	passkeyProof := func(_ *testing.T, _ *sfFixture, fu *factorUser) account.SecondFactorProof { return fu.proof() }
	codeProof := func(_ *testing.T, f *sfFixture, fu *factorUser) account.SecondFactorProof {
		return account.ProofCode(codeAt(fu.totp, f.nextStep()))
	}
	cases := []struct {
		name  string
		proof func(t *testing.T, f *sfFixture, fu *factorUser) account.SecondFactorProof
		after func(t *testing.T, f *sfFixture, fu *factorUser)
		want  error // nil: the passkey is stored
	}{
		{name: "passkey_proof_stands", proof: passkeyProof, after: func(*testing.T, *sfFixture, *factorUser) {}},
		{name: "passkey_proof_removed", proof: passkeyProof, want: account.ErrSecondFactorProofRequired, after: func(t *testing.T, f *sfFixture, fu *factorUser) {
			if err := f.mem.Update(t.Context(), func(tx account.Tx) error { return removing(fu.pk)(t.Context(), tx) }); err != nil {
				t.Fatalf("removing the proof's passkey: %v", err)
			}
		}},
		{name: "passkey_proof_refused_by_the_rules", proof: passkeyProof, want: account.ErrPasskeysUnavailable, after: func(_ *testing.T, f *sfFixture, _ *factorUser) {
			f.rules.Store(&account.Rules{MethodUsable: func(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
				return m != access.MethodPasskey
			}})
		}},
		{name: "code_proof_stands", proof: codeProof, after: func(*testing.T, *sfFixture, *factorUser) {}},
		{name: "code_proof_totp_replaced", proof: codeProof, want: account.ErrSecondFactorProofRequired, after: func(t *testing.T, f *sfFixture, fu *factorUser) {
			rec, _ := totpRecord(t, f.mem, fu.u.ID)
			rec.CreatedAt = rec.CreatedAt.Add(time.Second)
			if err := f.mem.SetTOTP(t.Context(), rec); err != nil {
				t.Fatalf("SetTOTP: %v", err)
			}
		}},
		{name: "code_proof_totp_removed_passkey_held", proof: codeProof, want: account.ErrSecondFactorProofRequired, after: func(t *testing.T, f *sfFixture, fu *factorUser) {
			// Under RequireSecondFactor the passkey left is a second factor.
			f.rules.Store(&account.Rules{RequireSecondFactor: true})
			if err := f.mem.DeleteTOTP(t.Context(), fu.u.ID); err != nil {
				t.Fatalf("DeleteTOTP: %v", err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, fu := factorFixture(t, nil)
			pc, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), fu.pr, tc.proof(t, f, fu))
			if err != nil {
				t.Fatalf("PasskeyRegisterBegin with the held factor's proof: %v", err)
			}
			tc.after(t, f, fu)
			before := len(passkeysOf(t, f.mem, fu.u.ID))
			dev := accesstest.NewPasskeyDevice(t)
			_, err = f.svc.PasskeyRegisterFinish(t.Context(), fu.pr, pc.ID, bytes.NewReader(dev.Register(pc.Options)))
			stored := len(passkeysOf(t, f.mem, fu.u.ID)) - before
			switch {
			case tc.want == nil && (err != nil || stored != 1):
				t.Errorf("finish = %v with %d passkeys stored, want the add stored", err, stored)
			case tc.want != nil && (!errors.Is(err, tc.want) || stored != 0):
				t.Errorf("finish = %v with %d passkeys stored, want %v and none stored", err, stored, tc.want)
			}
		})
	}
	t.Run("no_factor_left", func(t *testing.T) {
		// A user whose every factor is gone needs no proof: whoever holds the
		// live session is the user, and Removal.EndOtherSessions is the
		// control that ends a stolen session.
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		pr, _ := f.signedInVia(t, u, access.MethodPassword)
		secret := enrolTOTP(t, f, pr)
		pc, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), pr, account.ProofCode(codeAt(secret, f.nextStep())))
		if err != nil {
			t.Fatalf("PasskeyRegisterBegin with a code: %v", err)
		}
		if err := f.mem.DeleteTOTP(t.Context(), u.ID); err != nil {
			t.Fatalf("DeleteTOTP: %v", err)
		}
		dev := accesstest.NewPasskeyDevice(t)
		if _, err := f.svc.PasskeyRegisterFinish(t.Context(), pr, pc.ID, bytes.NewReader(dev.Register(pc.Options))); err != nil {
			t.Errorf("an add whose user holds no factor any more = %v, want it stored", err)
		}
	})
}
