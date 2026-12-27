package account_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// TestOwnerHoldsOnePlace pins that an owner's entry and its held slot
// together count one place in an owned list: one session's overlapping
// passkey registration begins hold one place, and a replacement shares its
// entry's place, so neither refuses another user's begin while a place is
// free.
func TestOwnerHoldsOnePlace(t *testing.T) {
	t.Parallel()
	// alice returns a two-place Service and alice's begin, whose first
	// count of a proof is held until hold is closed.
	alice := func(t *testing.T, hold <-chan struct{}) (f *sfFixture, begin func() error, entered <-chan struct{}, enrol func()) {
		t.Helper()
		in := make(chan struct{})
		var holding atomic.Bool
		f = newSF(t, account.Rules{}, pwOptions{
			hooks: account.Hooks{CodeCounted: func(context.Context) {
				if holding.CompareAndSwap(false, true) {
					close(in)
					<-hold
				}
			}},
			edit: func(c *account.Config) { c.MaxPending = 2 },
		})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		pr := f.sessionPrincipal(t, u, time.Now())
		var secret []byte
		begin = func() error {
			proof := account.SecondFactorProof{}
			if secret != nil {
				proof = account.ProofCode(access.NewSecret(wrongCodeAt(secret, time.Now())))
			}
			_, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), pr, proof)
			return err
		}
		return f, begin, in, func() { secret = sealTOTP(t, f.mem, f.sealer, u) }
	}
	// held runs begin until it reaches its proof's count, and answers what
	// it returns once hold is closed.
	held := func(t *testing.T, begin func() error, entered <-chan struct{}) <-chan error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- begin() }()
		select {
		case <-entered:
		case err := <-done:
			t.Fatalf("alice's begin returned %v before its proof's count", err)
		case <-time.After(30 * time.Second):
			t.Fatal("alice's begin never reached its proof's count")
		}
		return done
	}
	other := func(t *testing.T, f *sfFixture, name string, i int) error {
		t.Helper()
		u := passwordUser(t, f.mem, f.hasher, name, goodPassword)
		_, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(i), f.sessionPrincipal(t, u, time.Now()), account.SecondFactorProof{})
		return err
	}
	t.Run("parallel_begins", func(t *testing.T) {
		t.Parallel()
		hold := make(chan struct{})
		f, begin, entered, enrol := alice(t, hold)
		enrol()
		first := held(t, begin, entered)
		err := begin()
		if re, refused := errors.AsType[*ratelimit.RefusedError](err); !refused || re.Dimension != "pending" || re.RetryAfter != time.Second {
			t.Errorf("alice's second begin while her first holds its place = %v, want a pending refusal retrying in 1s", err)
		}
		if err := other(t, f, "bob", 2); err != nil {
			t.Errorf("bob's begin while alice's is in flight = %v, want it admitted", err)
		}
		close(hold)
		if err := <-first; !errors.Is(err, account.ErrCodeInvalid) {
			t.Errorf("alice's first begin = %v, want its wrong code refused", err)
		}
	})
	t.Run("replacement_shares_its_place", func(t *testing.T) {
		t.Parallel()
		hold := make(chan struct{})
		f, begin, entered, enrol := alice(t, hold)
		if err := begin(); err != nil {
			t.Fatalf("alice's first begin, with no second factor = %v", err)
		}
		enrol()
		replacing := held(t, begin, entered)
		if err := other(t, f, "bob", 2); err != nil {
			t.Errorf("bob's begin while alice replaces her entry = %v, want it admitted to the second place", err)
		}
		if err := other(t, f, "carol", 3); !errors.Is(err, ratelimit.ErrRefused) {
			t.Errorf("carol's begin with both places taken = %v, want refused", err)
		}
		close(hold)
		if err := <-replacing; !errors.Is(err, account.ErrCodeInvalid) {
			t.Errorf("alice's replacement = %v, want its wrong code refused", err)
		}
	})
}
