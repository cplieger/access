package access

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// lifetimeVerifier grants nothing and gives every principal it is asked
// about the lifetime it holds, counting the asks.
type lifetimeVerifier struct {
	until time.Time
	done  chan struct{}
	asks  *atomic.Int32
	ok    bool
}

var _ HoldLifetimer = lifetimeVerifier{}

func (lifetimeVerifier) Verify(context.Context, *http.Request) (Principal, bool, error) {
	return Principal{}, false, nil
}

func (v lifetimeVerifier) HoldLifetime(Principal) (until time.Time, done <-chan struct{}, ok bool) {
	if v.asks != nil {
		v.asks.Add(1)
	}
	if v.done != nil {
		done = v.done
	}
	return v.until, done, v.ok
}

// bothVerifier is a Rechecker and a HoldLifetimer.
type bothVerifier struct {
	lifetimeVerifier
	refuse   *atomic.Bool
	rechecks *atomic.Int32
}

func (v bothVerifier) Recheck(_ context.Context, p Principal) (Principal, bool, error) {
	v.rechecks.Add(1)
	if v.refuse.Load() {
		return Principal{}, false, &InvalidCredentialError{Method: p.Method}
	}
	return p, true, nil
}

// agentPrincipal is a principal a custom verifier produced.
func agentPrincipal() Principal {
	return Principal{User: &User{Username: "agent", Enabled: true}, Method: "agent_key"}
}

// TestHoldRefusesUnrecheckable checks rule 2.10's precondition for a held
// request: a principal nothing can check again, and whose verifier gives no
// lifetime, is refused before it holds anything.
func TestHoldRefusesUnrecheckable(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]Config{
		"no custom verifier": {MaxHolds: 1},
		"a verifier with neither Recheck nor HoldLifetime": {MaxHolds: 1, Verifier: stubVerifier{}},
	} {
		a := mustAuthenticator(t, newFakeSessionStore(), cfg)
		if _, _, _, err := a.Hold(t.Context(), agentPrincipal(), admitAll); !errors.Is(err, ErrNotRecheckable) {
			t.Errorf("%s: Hold error = %v, want ErrNotRecheckable", name, err)
		}
	}
}

// TestHoldLifetimeEnds checks rule 3.14's boot principal: held for the
// lifetime its verifier gives, it ends when the verifier's done channel
// closes or its until instant passes, and a lifetime without a done channel
// is refused.
func TestHoldLifetimeEnds(t *testing.T) {
	t.Parallel()
	t.Run("done closes", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			done := make(chan struct{})
			a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: lifetimeVerifier{done: done, ok: true}})
			held, _ := mustHold(t, a, agentPrincipal())
			time.Sleep(time.Hour)
			synctest.Wait()
			wantHeld(t, "an hour on, done open", held)
			close(done)
			synctest.Wait()
			wantEnded(t, "once done closed", held, ErrUnauthenticated)
		})
	})
	t.Run("until passes", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			asks := new(atomic.Int32)
			v := lifetimeVerifier{until: time.Now().Add(40 * time.Second), done: make(chan struct{}), ok: true, asks: asks}
			a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: v})
			var admits atomic.Int32
			held, _, release, err := a.Hold(t.Context(), agentPrincipal(), func(Principal) error { admits.Add(1); return nil })
			if err != nil {
				t.Fatalf("Hold error = %v", err)
			}
			t.Cleanup(release)
			time.Sleep(40*time.Second - time.Nanosecond)
			synctest.Wait()
			wantHeld(t, "just before until", held)
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			wantEnded(t, "at until", held, ErrUnauthenticated)
			if e, ok := ErrorFor(context.Cause(held)); !ok || e.Code != CodeAuthRequired {
				t.Errorf("ErrorFor(cause) = %+v, %t; want %s, not a session's expiry", e, ok, CodeAuthRequired)
			}
			if n := asks.Load(); n != 1 {
				t.Errorf("HoldLifetime calls = %d, want 1, at Hold", n)
			}
			if n := admits.Load(); n != 3 {
				t.Errorf("admit calls = %d, want 3: at Hold and at the two rechecks before until", n)
			}
		})
	})
	t.Run("no lifetime is refused", func(t *testing.T) {
		t.Parallel()
		for name, v := range map[string]lifetimeVerifier{
			"ok false":            {done: make(chan struct{})},
			"ok true, a nil done": {ok: true},
		} {
			a := mustAuthenticator(t, newFakeSessionStore(), Config{MaxHolds: 1, Verifier: v})
			if _, _, _, err := a.Hold(t.Context(), agentPrincipal(), admitAll); !errors.Is(err, ErrNotRecheckable) {
				t.Errorf("%s: Hold error = %v, want ErrNotRecheckable", name, err)
			}
		}
	})
	t.Run("a refusal holds no place", func(t *testing.T) {
		t.Parallel()
		v := lifetimeVerifier{done: make(chan struct{}), ok: true}
		a := mustAuthenticator(t, newFakeSessionStore(), Config{MaxHolds: 1, Verifier: v})
		errNotAdmitted := errors.New("route refuses")
		if _, _, _, err := a.Hold(t.Context(), agentPrincipal(), func(Principal) error { return errNotAdmitted }); !errors.Is(err, errNotAdmitted) {
			t.Fatalf("Hold with a refusing admit error = %v, want admit's error", err)
		}
		mustHold(t, a, agentPrincipal())
	})
}

// TestHoldRecheckerWins checks that a verifier which can recheck its
// principal is rechecked, as rule 2.10 asks of every held request, and never
// asked for a lifetime.
func TestHoldRecheckerWins(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		asks, rechecks, refuse := new(atomic.Int32), new(atomic.Int32), new(atomic.Bool)
		v := bothVerifier{done: make(chan struct{}), ok: true, asks: asks, refuse: refuse, rechecks: rechecks}
		a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: v})
		held, _ := mustHold(t, a, agentPrincipal())
		refuse.Store(true)
		time.Sleep(DefaultHoldRecheck)
		synctest.Wait()
		wantEnded(t, "after the Rechecker refused", held, ErrInvalidCredential)
		if n := rechecks.Load(); n != 2 {
			t.Errorf("Recheck calls = %d, want 2: at Hold and at the recheck", n)
		}
		if n := asks.Load(); n != 0 {
			t.Errorf("HoldLifetime calls = %d, want 0", n)
		}
	})
}

// TestHoldBypassEndsWhenWithdrawn checks rule 2.10 for the bypass: a held
// request it admitted ends within one Config.HoldRecheck of the hook turning
// off.
func TestHoldBypassEndsWhenWithdrawn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var on atomic.Bool
		on.Store(true)
		a := mustAuthenticator(t, newFakeSessionStore(), Config{Bypass: on.Load})
		held, _ := mustHold(t, a, mustAuthenticate(t, a, bearerRequest("")))
		time.Sleep(2 * DefaultHoldRecheck)
		synctest.Wait()
		wantHeld(t, "two rechecks on, the bypass on", held)
		on.Store(false)
		time.Sleep(DefaultHoldRecheck - time.Nanosecond)
		synctest.Wait()
		wantHeld(t, "before the next recheck", held)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		wantEnded(t, "at the recheck after the bypass turned off", held, ErrUnauthenticated)
		if e, ok := ErrorFor(context.Cause(held)); !ok || e.Code != CodeAuthRequired {
			t.Errorf("ErrorFor(cause) = %+v, %t; want %s", e, ok, CodeAuthRequired)
		}
	})
}
