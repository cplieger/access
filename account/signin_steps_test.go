package account_test

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"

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
		f := newSF(t, account.Rules{}, pwOptions{})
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
		f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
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
		f := newSF(t, account.Rules{}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		off(f)
		in, err := setPasskey(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
		if err != nil || in.User == nil || in.User.ID != alice.ID {
			t.Fatalf("a passkey for a temporary password's ticket after password sign-in was turned off = %+v, %v; want alice signed in", in.User, err)
		}
	})
}

// TestDuplicateStepWaitsForTheFirst: a code accepted once is refused the
// second time (RFC 6238 section 5.2). A duplicate step of the same ticket,
// sent while the first one is signing in, waits for it and then finds the
// ticket ended: it answers access.ErrTokenInvalid and journals no failed
// second factor, since none was sent. Another ticket's step does not wait.
func TestDuplicateStepWaitsForTheFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var (
			fired      atomic.Bool
			duplicated = make(chan error, 1)
			meanwhile  func()
		)
		f := newSF(t, account.Rules{}, pwOptions{edit: func(c *account.Config) {
			record := c.OnEvent
			c.OnEvent = func(ev account.Event) {
				record(ev)
				if ev.Kind == account.EventSignedIn && fired.CompareAndSwap(false, true) {
					meanwhile()
				}
			}
		}})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		bobSecret := sealTOTP(t, f.mem, f.sealer, bob)
		out, err := f.step1(t.Context(), clientAt(2), "bob", goodPassword)
		bobTicket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
		code := codeNow(secret)
		meanwhile = func() {
			go func() {
				_, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, code)
				duplicated <- err
			}()
			synctest.Wait()
			select {
			case err := <-duplicated:
				t.Errorf("the duplicate step answered %v before the first one settled, want it waiting", err)
				duplicated <- err
			default:
			}
			if out, err := f.svc.SignInWithCode(t.Context(), clientAt(2), bobTicket, codeNow(bobSecret)); err != nil || out.SignedIn.User == nil {
				t.Errorf("bob's step while alice's ticket is held = %+v, %v; want a sign-in", out, err)
			}
		}
		if out, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, code); err != nil || out.SignedIn.User == nil {
			t.Fatalf("the first step = %+v, %v; want a sign-in", out, err)
		}
		if err := <-duplicated; !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the duplicate step = %v, want access.ErrTokenInvalid: the first one ended the ticket", err)
		}
		if failed := eventsOf(f.events, account.EventSecondFactorFailed); len(failed) != 0 {
			t.Errorf("the steps journalled %d failed second factors, want none", len(failed))
		}
	})
}

// TestCeremonyFinishTakesUnderTheLock: a pending sign-in's passkey finish
// takes its ceremony only once it holds the ticket's step lock
// (docs/configuration.md, Pending sign-ins). A finish whose ceremony a new
// begin replaced while it waited is refused unread, since the relying party
// checks a response against the challenge it stored last (WebAuthn Level 3
// section 13.4.3), and the new ceremony signs in. A finish whose wait ends
// leaves its ceremony for a retry.
func TestCeremonyFinishTakesUnderTheLock(t *testing.T) {
	t.Parallel()
	// begun is alice's pending sign-in and its passkey ceremony, on a
	// Service that runs *onWait once, the next time a step waits on a
	// ticket's lock.
	begun := func(t *testing.T, onWait *atomic.Pointer[func(context.Context)]) (*sfFixture, access.Secret, *accesstest.PasskeyDevice, account.PendingCeremony) {
		t.Helper()
		f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{hooks: account.Hooks{StepLockWait: func(ctx context.Context) {
			if run := onWait.Swap(nil); run != nil {
				(*run)(ctx)
			}
		}}})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin = %v", err)
		}
		return f, ticket, dev, pc
	}
	t.Run("replaced_while_its_finish_waits", func(t *testing.T) {
		t.Parallel()
		var onWait atomic.Pointer[func(context.Context)]
		f, ticket, dev, old := begun(t, &onWait)
		var renewed account.PendingCeremony
		rebegin := func(context.Context) {
			var err error
			if renewed, err = f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket); err != nil {
				t.Errorf("the new begin = %v", err)
			}
		}
		onWait.Store(&rebegin)
		if _, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), old.ID, unreadBody{t}); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("the finish of a ceremony a new begin replaced while it waited = %v, want ErrCeremonyInvalid", err)
		}
		if out, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), renewed.ID, bytes.NewReader(dev.Assert(renewed.Options))); err != nil || out.SignedIn.User == nil {
			t.Errorf("the new ceremony's finish = %+v, %v; want a sign-in", out, err)
		}
	})
	t.Run("a_wait_that_ends_keeps_the_ceremony", func(t *testing.T) {
		t.Parallel()
		var onWait atomic.Pointer[func(context.Context)]
		f, _, dev, pc := begun(t, &onWait)
		ctx, cancel := context.WithCancel(t.Context())
		end := func(context.Context) { cancel() }
		onWait.Store(&end)
		if _, err := f.svc.SecondFactorPasskeyFinish(ctx, clientAt(1), pc.ID, unreadBody{t}); !errors.Is(err, context.Canceled) {
			t.Errorf("a finish whose wait for the ticket was cancelled = %v, want context.Canceled", err)
		}
		if out, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(dev.Assert(pc.Options))); err != nil || out.SignedIn.User == nil {
			t.Errorf("the retry of that ceremony = %+v, %v; want a sign-in", out, err)
		}
	})
}

// TestEveryStepReachesItsTicketLock: every operation that reads a pending
// sign-in's ticket reaches the wait on that ticket's step lock, and no
// other operation does.
func TestEveryStepReachesItsTicketLock(t *testing.T) {
	t.Parallel()
	for _, op := range operations() {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			var armed atomic.Bool
			var waits atomic.Int32
			w := newOpWorld(t, worldOptions{empty: op.empty, hooks: account.Hooks{StepLockWait: func(context.Context) {
				if armed.Load() {
					waits.Add(1)
				}
			}}})
			call := op.prep(t, w, w.actorFor(t, op.class))
			armed.Store(true)
			if err := call.run(t.Context()); err != nil {
				t.Fatalf("%s = %v", op.name, err)
			}
			if got := waits.Load() > 0; got != op.step {
				t.Errorf("%s waited on a ticket's step lock: %t, want %t", op.name, got, op.step)
			}
		})
	}
}
