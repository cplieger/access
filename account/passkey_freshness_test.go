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

// challengeWindow is the window these tests run under, shorter than a passkey
// ceremony's five minutes, so a challenge can outlive it and still be live.
const challengeWindow = time.Minute

// pinned stops f's clock at a whole second and answers it.
func pinned(f *sfFixture) time.Time {
	at := f.now().Truncate(time.Second)
	f.at.Store(&at)
	return at
}

// later moves f's clock to at plus d.
func later(f *sfFixture, at time.Time, d time.Duration) {
	next := at.Add(d)
	f.at.Store(&next)
}

// requireAuthTime fails unless sess, and its stored copy, read issued as
// their sign-in time.
func requireAuthTime(t *testing.T, f *sfFixture, sess access.Session, issued time.Time) {
	t.Helper()
	if !sess.AuthTime.Equal(issued) {
		t.Errorf("the answered session's AuthTime = %v, want the challenge's issuance %v", sess.AuthTime, issued)
	}
	stored := sessionsOf(t, f.mem, sess.UserID)
	i := slices.IndexFunc(stored, func(s access.Session) bool { return s.ID == sess.ID })
	switch {
	case i < 0:
		t.Errorf("no stored session of user %d has the answered session's ID", sess.UserID)
	case !stored[i].AuthTime.Equal(issued):
		t.Errorf("the stored session's AuthTime = %v, want the challenge's issuance %v", stored[i].AuthTime, issued)
	}
}

// TestPasskeyChallengeTime checks that a passkey ceremony's user
// verification counts from its challenge's issuance: a step-up or a
// second-factor proof whose challenge was issued outside Rules.RecentAuth
// is refused, and every session a passkey ceremony signs in or steps up
// carries the issuance as its AuthTime.
func TestPasskeyChallengeTime(t *testing.T) {
	// WebAuthn Level 3 §13.4.3: the challenge is issued at the begin, so
	// the user verified in answer to it no earlier than that.
	// NIST SP 800-63B-4 §2.2.3: reauthentication repeats the authentication
	// within the period the verifier sets.
	t.Parallel()
	for _, tc := range []struct {
		name string
		age  time.Duration
		ok   bool
	}{
		{name: "within_the_window", age: 30 * time.Second, ok: true},
		{name: "at_the_window", age: challengeWindow, ok: true},
		{name: "just_outside_the_window", age: challengeWindow + time.Second},
		{name: "four_minutes_old", age: 4 * time.Minute},
		{name: "clock_stepped_back", age: -time.Minute},
	} {
		t.Run("step_up_"+tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			dev := accesstest.NewPasskeyDevice(t)
			pk := f.enrol(t, u, dev)
			f.set(account.Rules{RecentAuth: challengeWindow})
			pr, _ := f.signedInVia(t, u, access.MethodPassword)
			issued := pinned(f)
			pc, err := f.svc.StepUpPasskeyBegin(t.Context(), localClient, pr)
			if err != nil {
				t.Fatalf("StepUpPasskeyBegin: %v", err)
			}
			body := dev.Assert(pc.Options)
			later(f, issued, tc.age)
			out, err := f.svc.StepUpPasskeyFinish(t.Context(), clientAt(1), pr, pc.ID, bytes.NewReader(body))
			if tc.ok {
				if err != nil {
					t.Fatalf("a step-up whose challenge is %s old = %v, want the session stepped up", tc.age, err)
				}
				requireAuthTime(t, f, out.Session, issued)
				return
			}
			if !errors.Is(err, access.ErrCeremonyInvalid) {
				t.Errorf("a step-up whose challenge is %s old under a %s RecentAuth = %v, want access.ErrCeremonyInvalid", tc.age, challengeWindow, err)
			}
			for _, sess := range sessionsOf(t, f.mem, u.ID) {
				if sess.ID == pr.SessionID && sess.AuthMethod != access.MethodPassword {
					t.Errorf("the refused step-up rotated the session to %s", sess.AuthMethod)
				}
			}
			for _, stored := range passkeysOf(t, f.mem, u.ID) {
				if stored.ID == pk.ID && stored.SignCount != pk.SignCount {
					t.Errorf("the refused step-up stored sign count %d, want %d unchanged", stored.SignCount, pk.SignCount)
				}
			}
		})
	}
	t.Run("proof_four_minutes_old", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		fu := newFactorUser(t, f)
		f.set(account.Rules{RecentAuth: challengeWindow})
		later(f, f.now(), 4*time.Minute)
		fresh, err := f.svc.StepUpCode(t.Context(), clientAt(1), fu.pr, access.NewSecret(codeAt(fu.totp, f.now())))
		if err != nil {
			t.Fatalf("StepUpCode: %v", err)
		}
		pr := f.principal(t, fresh.Token)
		before := fu.signCount(t, f.mem)
		if _, err := f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), pr, fu.proof()); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("a passkey proof whose challenge is four minutes old = %v, want access.ErrCeremonyInvalid", err)
		}
		if rc, found, err := f.mem.RecoveryCodeByUserID(t.Context(), fu.u.ID); err != nil || !found || !rc.Hash.Equal(fu.recovery) {
			t.Errorf("the recovery code after the refused proof = %t, %v; want it kept", found, err)
		}
		if got := fu.signCount(t, f.mem); got != before {
			t.Errorf("the refused proof stored sign count %d, want %d unchanged", got, before)
		}
	})
	t.Run("sign_in", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{RecentAuth: challengeWindow}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		issued := pinned(f)
		pc, err := f.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin: %v", err)
		}
		body := dev.Assert(pc.Options)
		later(f, issued, 4*time.Minute)
		out, err := f.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("a sign-in whose challenge is four minutes old = %v, want a session, not recent", err)
		}
		requireAuthTime(t, f, out.Session, issued)
	})
	t.Run("registration", func(t *testing.T) {
		t.Parallel()
		f := newRegSF(t, regRules(account.RegistrationOpen, false), pwOptions{})
		issued := pinned(f)
		pc, err := f.svc.RegisterPasskeyBegin(t.Context(), localClient, account.RegistrationPasskey{Username: "newcomer"})
		if err != nil {
			t.Fatalf("RegisterPasskeyBegin: %v", err)
		}
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		later(f, issued, 2*time.Minute)
		out, err := f.svc.RegisterPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("RegisterPasskeyFinish: %v", err)
		}
		requireAuthTime(t, f, signedInOf(t, out).Session, issued)
	})
	t.Run("second_step", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		issued := pinned(f)
		step, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
		ticket := pending(t, step, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin: %v", err)
		}
		body := dev.Assert(pc.Options)
		later(f, issued, 2*time.Minute)
		out, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("SecondFactorPasskeyFinish: %v", err)
		}
		requireAuthTime(t, f, out.SignedIn.Session, issued)
	})
	t.Run("set_credential", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		_, ticket, _ := codeStep(t, f, clientAt(1), access.MethodPassword, access.MethodPasskey)
		issued := pinned(f)
		pc, err := f.svc.SetCredentialPasskeyBegin(t.Context(), clientAt(1), ticket)
		if err != nil {
			t.Fatalf("SetCredentialPasskeyBegin: %v", err)
		}
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		later(f, issued, 2*time.Minute)
		in, err := f.svc.SetCredentialPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("SetCredentialPasskeyFinish: %v", err)
		}
		requireAuthTime(t, f, in.Session, issued)
	})
	t.Run("recovered_enrolment", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, _ := recoveryTicket(t, f, clientAt(1))
		step, err := f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, access.NewSecret(knownRecoveryShown))
		next := recovered(t, step, err, access.MethodTOTP, access.MethodPasskey).Ticket
		issued := pinned(f)
		pc, err := f.svc.PendingPasskeyBegin(t.Context(), clientAt(1), next)
		if err != nil {
			t.Fatalf("PendingPasskeyBegin: %v", err)
		}
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		later(f, issued, 2*time.Minute)
		out, err := f.svc.PendingPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("PendingPasskeyFinish: %v", err)
		}
		requireAuthTime(t, f, signedInOf(t, out).Session, issued)
	})
}
