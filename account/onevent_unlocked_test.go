package account_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// reentry is an OnEvent that records every event and, the first time an
// event of kind arrives once armed, runs run in the delivering goroutine.
type reentry struct {
	run   func()
	kind  account.EventKind
	armed atomic.Bool
}

func (h *reentry) edit(c *account.Config) {
	record := c.OnEvent
	c.OnEvent = func(ev account.Event) {
		record(ev)
		if ev.Kind == h.kind && h.armed.CompareAndSwap(true, false) {
			h.run()
		}
	}
}

// bounded is a context a hook's call back into the Service waits under,
// so a lock the delivering operation still held ends the wait.
func bounded() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), time.Minute)
}

// TestOnEventRunsWithNoLockHeld pins Config.OnEvent's contract: an
// operation delivers its events once it holds no Service lock, so a hook
// may call back into the Service. Each leg's hook calls an operation that
// needs a lock the event's operation took: a ticket's step lock, the
// session policy's apply nested in a step, the owner's pending place, and
// FirstOwner.Owner's commit.
func TestOnEventRunsWithNoLockHeld(t *testing.T) {
	t.Parallel()
	t.Run("ticket_step", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			h := &reentry{kind: account.EventSignedIn}
			f := newSF(t, account.Rules{}, pwOptions{edit: h.edit})
			_, ticket, secret := codeTicket(t, f, clientAt(1))
			code := access.NewSecret(codeNow(secret))
			var inner error
			h.run = func() {
				ctx, cancel := bounded()
				defer cancel()
				_, inner = f.svc.SignInWithCode(ctx, clientAt(1), ticket, code)
			}
			h.armed.Store(true)
			if out, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, code); err != nil || out.SignedIn.User == nil {
				t.Fatalf("SignInWithCode = %+v, %v; want a sign-in", out, err)
			}
			if !errors.Is(inner, access.ErrTokenInvalid) {
				t.Errorf("the hook's step of the same ticket = %v, want access.ErrTokenInvalid: the step had ended the ticket and released its lock", inner)
			}
		})
	})
	t.Run("policy_apply_inside_a_step", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			h := &reentry{kind: account.EventSessionsExpired}
			src := newTimeoutSource(24*time.Hour, 48*time.Hour)
			f := newSF(t, account.Rules{}, pwOptions{timeouts: src.get, edit: func(c *account.Config) {
				c.CleanupInterval = 24 * time.Hour
				h.edit(c)
			}})
			agedSession(t, f.fixture, mustUser(t, f.mem, "carol", access.RoleUser), 3*time.Hour, 2*time.Hour)
			_, ticket, secret := codeTicket(t, f, clientAt(1))
			src.set(time.Hour, 48*time.Hour)
			code := access.NewSecret(codeNow(secret))
			var inner error
			h.run = func() {
				ctx, cancel := bounded()
				defer cancel()
				_, inner = f.svc.SignInWithCode(ctx, clientAt(1), ticket, code)
			}
			h.armed.Store(true)
			if out, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, code); err != nil || out.SignedIn.User == nil {
				t.Fatalf("SignInWithCode = %+v, %v; want a sign-in", out, err)
			}
			if h.armed.Load() {
				t.Fatal("the step's policy apply expired no session, want carol's")
			}
			if !errors.Is(inner, access.ErrTokenInvalid) {
				t.Errorf("the expiry hook's step of the same ticket = %v, want access.ErrTokenInvalid: the step had ended the ticket and released its lock", inner)
			}
		})
	})
	t.Run("pending_slot", func(t *testing.T) {
		t.Parallel()
		var hk armed
		h := &reentry{kind: account.EventMethodReenabled}
		o := pwOptions{}
		o.hooks.CodeCounted = hk.hook
		o.edit = h.edit
		f := newSF(t, account.Rules{}, o)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		pr := f.sessionPrincipal(t, u, time.Now())
		storeFailure(t, f.mem, f.svc, account.FailureCount{Method: access.MethodTOTP, Count: account.FailureCap - 1}, "alice")
		sweepOnce(t, &hk, f.svc)
		var inner error
		h.run = func() {
			ctx, cancel := bounded()
			defer cancel()
			_, inner = f.svc.PasskeyRegisterBegin(ctx, clientAt(1), pr, account.SecondFactorProof{})
		}
		h.armed.Store(true)
		if _, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), pr, account.ProofCode(access.NewSecret(codeNow(secret)))); err != nil {
			t.Fatalf("PasskeyRegisterBegin with the right proof code = %v", err)
		}
		if h.armed.Load() {
			t.Fatal("the proof re-enabled no method, want TOTP")
		}
		if !errors.Is(inner, account.ErrSecondFactorProofRequired) {
			t.Errorf("the hook's begin for the same user with no proof = %v, want ErrSecondFactorProofRequired: the begin had filled and released its pending place", inner)
		}
	})
	t.Run("first_owner", func(t *testing.T) {
		t.Parallel()
		h := &reentry{kind: account.EventUserCreated}
		o := &exitOwner{codes: lifecycleCodes}
		f := newSF(t, noSetupToken(), pwOptions{edit: func(c *account.Config) {
			c.FirstOwner = o
			h.edit(c)
		}})
		o.store = f.mem
		var exited bool
		h.run = func() { exited = o.exited.Load() }
		h.armed.Store(true)
		if out, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner")); err != nil || out.SignedIn.User == nil {
			t.Fatalf("SetupWithPassword = %+v, %v; want a session", out, err)
		}
		if h.armed.Load() {
			t.Fatal("setup delivered no EventUserCreated")
		}
		if !exited {
			t.Error("EventUserCreated was delivered while FirstOwner.Owner still ran, want after it returned")
		}
	})
}

// exitOwner is a fakeOwner that records when its Owner has returned.
type exitOwner struct {
	fakeOwner
	exited atomic.Bool
}

func (o *exitOwner) Owner(ctx context.Context, choice []byte, commit func(context.Context) (string, error)) error {
	defer o.exited.Store(true)
	return o.fakeOwner.Owner(ctx, choice, commit)
}

// panickingOwner keeps commit and panics without running it.
type panickingOwner struct{ lateOwner }

func (o *panickingOwner) Owner(_ context.Context, _ []byte, commit func(context.Context) (string, error)) error {
	o.commit = commit
	panic("owner hook failed")
}

// TestFirstOwnerCommitAfterPanic: a commit run after Owner panicked writes
// nothing, as after any other exit of Owner, since setup has already
// answered.
func TestFirstOwnerCommitAfterPanic(t *testing.T) {
	t.Parallel()
	o := &panickingOwner{}
	f := newSF(t, noSetupToken(), pwOptions{edit: func(c *account.Config) { c.FirstOwner = o }})
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Error("SetupWithPassword with a panicking Owner returned, want the panic")
			}
		}()
		_, _ = f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
	}()
	if person, err := o.commit(t.Context()); err == nil {
		t.Errorf("commit after Owner panicked = %q, nil, want a refusal", person)
	}
	requireNoUsers(t, f.mem)
}
