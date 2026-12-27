package account_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestPasswordTicketRechecksRule: an authenticator the verifier stops
// accepting stops authenticating at once (NIST SP 800-63B-4 §4.5, prompt
// invalidation), so a password's pending sign-in ends once
// Rules.DisablePasswordLogin turns on, whatever second factor finishes it,
// while a temporary password's ticket, the recovery that rule leaves open,
// still finishes.
func TestPasswordTicketRechecksRule(t *testing.T) {
	t.Parallel()
	off := func(f *sfFixture) {
		r := *f.rules.Load()
		r.DisablePasswordLogin = true
		f.set(r)
	}
	t.Run("totp", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		off(f)
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeNow(secret)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("a code for a password's ticket after password sign-in was turned off = %v, want ErrTokenInvalid", err)
		}
		if live(f, ticket) {
			t.Error("the refused ticket stayed live")
		}
	})
	t.Run("passkey", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket, f.origin)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin = %v", err)
		}
		off(f)
		if _, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(dev.Assert(pc.Options))); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("a passkey for a password's ticket after password sign-in was turned off = %v, want ErrTokenInvalid", err)
		}
		if live(f, ticket) {
			t.Error("the refused ticket stayed live")
		}
	})
	t.Run("temporary_password_recovery", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		off(f)
		in, err := setPasskey(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
		if err != nil || in.User == nil || in.User.ID != alice.ID {
			t.Fatalf("a passkey for a temporary password's ticket after password sign-in was turned off = %+v, %v; want alice signed in", in.User, err)
		}
	})
}
