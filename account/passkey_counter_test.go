package account_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// warnStored sets the clone warning on pk's stored record, its count and
// flags kept.
func warnStored(t *testing.T, s account.Store, pk access.PasskeyCredential) {
	t.Helper()
	upd := access.PasskeyLoginUpdate{At: time.Now(), SignCount: pk.SignCount, RawFlags: pk.RawFlags, CloneWarning: true}
	if err := accesstest.Direct(s).UpdatePasskeyAfterLogin(t.Context(), pk.UserID, pk.CredentialID, upd); err != nil {
		t.Fatalf("UpdatePasskeyAfterLogin: %v", err)
	}
}

// TestCounterWarningMerges checks that a sign-in's clone warning is decided
// against the sign count stored when its custody update commits, and
// answers the passkey's stored warning with it, while the sign-in still
// succeeds.
func TestCounterWarningMerges(t *testing.T) {
	// WebAuthn Level 3 §7.2 step 22: a nonzero count not greater than the
	// stored one signals a possible clone, a risk signal the Relying Party
	// weighs. WebAuthn Level 3 §6.1.1 names concurrent processing as another
	// cause.
	t.Parallel()
	t.Run("both_read_the_same_count", func(t *testing.T) {
		t.Parallel()
		r := newCustodyRun(t, "first@home", "second@home")
		first, second := r.start(t, "first@home", 51), r.start(t, "second@home", 51)
		r.awaitReads(t, 2)
		if f := r.finish(t, "first@home", first); f.err != nil || f.in.CloneWarning {
			t.Errorf("the first finish = %v, clone warning %t; want a clean sign-in", f.err, f.in.CloneWarning)
		}
		if f := r.finish(t, "second@home", second); f.err != nil || !f.in.CloneWarning {
			t.Errorf("the second finish of count 51 over a stored 51 = %v, clone warning %t; want a sign-in with the warning", f.err, f.in.CloneWarning)
		}
		if got := r.stored(t); got.SignCount != 51 || !got.CloneWarning {
			t.Errorf("stored sign count %d, clone warning %t; want 51 and the warning set", got.SignCount, got.CloneWarning)
		}
	})
	t.Run("stored_warning_answered", func(t *testing.T) {
		t.Parallel()
		r := newCustodyRun(t)
		warnStored(t, r.mem, r.stored(t))
		in, err := r.signIn(t.Context(), t, localClient, r.dev)
		if err != nil || !in.CloneWarning {
			t.Errorf("a rising count over a stored warning = %v, clone warning %t; want a sign-in answering the warning", err, in.CloneWarning)
		}
		if got := r.stored(t); got.SignCount != 51 || !got.CloneWarning {
			t.Errorf("stored sign count %d, clone warning %t; want 51 and the warning kept", got.SignCount, got.CloneWarning)
		}
	})
	t.Run("second_step_answers_the_warning", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		warnStored(t, f.mem, f.enrol(t, u, dev))
		step, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
		ticket := pending(t, step, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin: %v", err)
		}
		out, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
		if err != nil || !out.SignedIn.CloneWarning {
			t.Errorf("a passkey second step over a stored warning = %v, clone warning %t; want a sign-in answering the warning", err, out.SignedIn.CloneWarning)
		}
	})
}
