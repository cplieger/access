package account_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// heldUpdate is a success Update holdUpdate holds: entered closes once it
// is held, release lets it run.
type heldUpdate struct {
	entered <-chan struct{}
	release func()
}

// Go net/http Server.Shutdown: close the listeners, then wait for the
// active work. Shutdown refuses new operations, waits for the password
// sign-ins in flight, then writes every cancellation owed; an account whose
// write keeps failing stops no other.
func TestShutdownDrainsDebt(t *testing.T) {
	t.Parallel()
	const other = 999 // a user whose live ticket fills the list
	// setup is a plain-HTTP Service whose pending sign-ins are full, so a
	// correct plain entry burns its temporary password. With holds set, the
	// first sign-in is held, before its comparison when beforeCompare, else
	// in the success Update after it, and the hold is sent on holds.
	setup := func(t *testing.T, holds chan heldUpdate, beforeCompare bool) (*sfFixture, *faultStore) {
		t.Helper()
		fs := newFaultStore()
		var armed atomic.Bool
		armed.Store(holds != nil)
		hooks := account.Hooks{AfterVerify: func(context.Context) {
			if !beforeCompare && armed.CompareAndSwap(true, false) {
				in, release := fs.holdUpdate()
				holds <- heldUpdate{entered: in, release: release}
			}
		}}
		hooks.BeforeVerify = func(context.Context) {
			if beforeCompare && armed.CompareAndSwap(true, false) {
				in, out := make(chan struct{}), make(chan struct{})
				close(in)
				var once sync.Once
				holds <- heldUpdate{entered: in, release: func() { once.Do(func() { close(out) }) }}
				<-out
			}
		}
		f := newSF(t, account.Rules{}, pwOptions{store: fs, posture: access.PosturePerRequest, hooks: hooks})
		root := mustOwner(t, f.mem, "root")
		cache := account.PendingOf(f.svc)
		cache.SetMax(account.PurposeSignIn, 1)
		mustPut(t, cache, account.PurposeSignIn, access.User{ID: other, Username: root.Username}, time.Now())
		return f, fs
	}
	// signInHeld starts a plain entry of name's secret and returns once its
	// success Update is held, with the entry's answer to come on done.
	signInHeld := func(t *testing.T, f *sfFixture, holds chan heldUpdate, name, secret string) (heldUpdate, <-chan error) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			_, err := f.step1(context.WithoutCancel(t.Context()), plain(localClient), name, secret)
			done <- err
		}()
		var h heldUpdate
		select {
		case h = <-holds:
		case <-time.After(30 * time.Second):
			t.Fatal("the plain entry never reached its hold")
		}
		t.Cleanup(h.release)
		select {
		case <-h.entered:
		case <-time.After(30 * time.Second):
			t.Fatal("the plain entry's hold never started")
		}
		return h, done
	}

	// A plain entry held across Shutdown, before its comparison or in its
	// store write: a new sign-in is refused as closed, Shutdown waits for
	// the held one, whose write and settlement fail, then writes the
	// cancellation it owes and returns nil.
	for name, beforeCompare := range map[string]bool{"held_before_comparison": true, "held_in_store_write": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			holds := make(chan heldUpdate, 1)
			f, fs := setup(t, holds, beforeCompare)
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
			h, signedIn := signInHeld(t, f, holds, "alice", secret)
			stopped := make(chan error, 1)
			go func() { stopped <- f.svc.Shutdown(context.WithoutCancel(t.Context())) }()
			deadline := time.Now().Add(10 * time.Second)
			for {
				// A name no sign-in holds, so the probe never waits on alice's lock.
				_, err := f.step1(t.Context(), localClient, "nobody", goodPassword)
				if errors.Is(err, account.ErrServiceClosed) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("a sign-in after Shutdown began = %v, want ErrServiceClosed", err)
				}
				time.Sleep(time.Millisecond)
			}
			select {
			case err := <-stopped:
				t.Errorf("Shutdown returned %v while a plain sign-in was in flight", err)
			case <-time.After(200 * time.Millisecond):
			}
			fs.failCalls("DeleteTemporaryPassword", 2)
			h.release()
			if err := <-signedIn; !errors.Is(err, access.ErrAuthBackend) {
				t.Errorf("the held entry whose write and settlement fail = %v, want access.ErrAuthBackend", err)
			}
			select {
			case err := <-stopped:
				if err != nil {
					t.Errorf("Shutdown = %v, want nil", err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("Shutdown never returned")
			}
			if _, found := tempRecord(t, f.mem, alice.ID); found {
				t.Error("the held entry's secret survived Shutdown")
			}
			if got := account.OwedCancels(f.svc); len(got) != 0 {
				t.Errorf("owed cancellations after Shutdown = %v, want none", got)
			}
			requireUsed(t, f, alice.ID, true)
		})
	}
	// One account's write keeps failing: Shutdown still writes the other's,
	// though alice's lower user ID comes first, and when its context ends it
	// logs an ERROR naming alice only.
	t.Run("account_error_stops_none", func(t *testing.T) {
		t.Parallel()
		f, fs := setup(t, nil, false)
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		for _, u := range []*access.User{alice, bob} {
			secret := issueTemp(t, f, account.OutOfBand("cli"), u)
			fs.failCalls("DeleteTemporaryPassword", 2)
			if _, err := f.step1(t.Context(), plain(localClient), u.Username, secret); !errors.Is(err, access.ErrAuthBackend) {
				t.Fatalf("%s's plain entry whose cancellation and settlement fail = %v, want access.ErrAuthBackend", u.Username, err)
			}
		}
		fs.failTemporaryOf(alice.ID)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := f.svc.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown while alice's write fails = %v, want context.DeadlineExceeded", err)
		}
		fs.failTemporaryOf(0)
		if _, found := tempRecord(t, f.mem, bob.ID); found {
			t.Error("bob's owed secret survived Shutdown")
		}
		if _, found := tempRecord(t, f.mem, alice.ID); !found {
			t.Error("alice's record went though its write failed")
		}
		if n := errorsNaming(f.fixture, alice.ID, "may remain live"); n != 1 {
			t.Errorf("ERROR records naming alice that say the secret may remain live = %d, want 1", n)
		}
		if n := errorsNaming(f.fixture, bob.ID, "may remain live"); n != 0 {
			t.Errorf("ERROR records naming bob that say the secret may remain live = %d, want 0", n)
		}
	})
	// The held write outlasts Shutdown's deadline: Shutdown answers the
	// deadline and its ERROR names the account whose secret may remain live.
	t.Run("deadline_while_held", func(t *testing.T) {
		t.Parallel()
		holds := make(chan heldUpdate, 1)
		f, _ := setup(t, holds, false)
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
		h, signedIn := signInHeld(t, f, holds, "alice", secret)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		if err := f.svc.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Shutdown while a plain sign-in is held in its write = %v, want context.DeadlineExceeded", err)
		}
		if n := errorsNaming(f.fixture, alice.ID, "may remain live"); n != 1 {
			t.Errorf("ERROR records naming alice that say the secret may remain live = %d, want 1", n)
		}
		h.release()
		<-signedIn
	})
}
