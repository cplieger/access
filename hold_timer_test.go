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

// wantEnded checks that held is done with a cause matching ErrHoldEnded and
// want.
func wantEnded(t *testing.T, name string, held context.Context, want error) {
	t.Helper()
	cause := context.Cause(held)
	if held.Err() == nil || !errors.Is(cause, ErrHoldEnded) || !errors.Is(cause, want) {
		t.Errorf("%s: held Err = %v, Cause = %v; want it ended with ErrHoldEnded and %v", name, held.Err(), cause, want)
	}
}

// wantHeld fails t when held is done.
func wantHeld(t *testing.T, name string, held context.Context) {
	t.Helper()
	if held.Err() != nil {
		t.Fatalf("%s: held ended early, Cause = %v", name, context.Cause(held))
	}
}

// storeReads is every session, user and key read s has answered.
func storeReads(s *recordingStore) int32 {
	return s.sessReads.Load() + s.userReads.Load() + s.keyReads.Load()
}

// TestHoldEndsAtAbsoluteDeadline checks that a held session with a fixed end
// ends there, the limit ASVS 5.0 7.3.2 asks to be enforced, at that
// instant and from the deadline it already holds, with no store read.
func TestHoldEndsAtAbsoluteDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{})
		now := time.Now()
		token := f.addSession(t, &Session{
			ID: "sess-old", UserID: f.user.ID, AuthMethod: MethodPassword,
			CreatedAt: now.Add(-time.Hour + 10*time.Second), LastActivity: now, AuthTime: now, AbsoluteCap: time.Hour,
		})
		held, _ := mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), token)))
		reads := storeReads(f.store)

		time.Sleep(10*time.Second - time.Nanosecond)
		synctest.Wait()
		wantHeld(t, "just before the absolute deadline", held)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		wantEnded(t, "at the absolute deadline", held, ErrSessionExpired)
		if n := storeReads(f.store) - reads; n != 0 {
			t.Errorf("store reads after the hold = %d, want 0", n)
		}
	})
}

// TestHoldIdleDeadlineRechecks checks the idle timeout ASVS 5.0 7.3.1 asks to
// be enforced: at its idle deadline a held session is checked again, so
// activity another request wrote meanwhile keeps it, and none ends it.
func TestHoldIdleDeadlineRechecks(t *testing.T) {
	t.Parallel()
	const idle = 10 * time.Second
	t.Run("activity moves it", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newChainFixture(t)
			a := mustAuthenticator(t, f.store, Config{IdleTimeout: idle})
			held, _ := mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), f.session)))
			time.Sleep(idle / 2)
			mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
			time.Sleep(idle / 2)
			synctest.Wait()
			wantHeld(t, "at the first idle deadline, after activity", held)
			time.Sleep(idle / 2)
			synctest.Wait()
			wantEnded(t, "at the idle deadline the activity set", held, ErrSessionExpired)
		})
	})
	t.Run("no activity ends it", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newChainFixture(t)
			a := mustAuthenticator(t, f.store, Config{IdleTimeout: idle})
			held, _ := mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), f.session)))
			time.Sleep(idle - time.Nanosecond)
			synctest.Wait()
			wantHeld(t, "just before the idle deadline", held)
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			wantEnded(t, "at the idle deadline", held, ErrSessionExpired)
		})
	})
}

// TestHoldRecheckEveryInterval checks rule 2.10's bound: a held request is
// checked again at least every 15 seconds, so a session that ends with no
// event access sees still ends within one Config.HoldRecheck.
func TestHoldRecheckEveryInterval(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name          string
		every, within time.Duration
	}{
		{name: "default", within: 15 * time.Second},
		{name: "set", every: 5 * time.Second, within: 5 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newChainFixture(t)
				a := mustAuthenticator(t, f.store, Config{HoldRecheck: tt.every})
				held, _ := mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), f.session)))
				f.store.deleteUserSessions(f.user.ID)
				time.Sleep(tt.within - time.Nanosecond)
				synctest.Wait()
				wantHeld(t, "before the recheck", held)
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				wantEnded(t, "at the recheck", held, ErrSessionNotFound)
			})
		})
	}
}

// flakyStore is a recordingStore whose session reads fail while down is set.
type flakyStore struct {
	*recordingStore
	down atomic.Bool
}

var errStoreDown = errors.New("flakyStore: down")

func (s *flakyStore) SessionByHash(ctx context.Context, h Hash) (*Session, bool, error) {
	if s.down.Load() {
		return nil, false, errStoreDown
	}
	return s.recordingStore.SessionByHash(ctx, h)
}

func (s *flakyStore) SessionByID(ctx context.Context, ref SessionRef) (*Session, bool, error) {
	if s.down.Load() {
		return nil, false, errStoreDown
	}
	return s.recordingStore.SessionByID(ctx, ref)
}

// TestHoldBackendFailureEnds checks that a recheck the store cannot answer
// ends the hold, failing closed as ASVS 5.0 7.4.1 asks of a credential that
// cannot be shown live, and that the cause answers 503.
func TestHoldBackendFailureEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newChainFixture(t)
		store := &flakyStore{recordingStore: f.store}
		a := mustAuthenticator(t, store, Config{})
		held, _ := mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), f.session)))
		store.down.Store(true)
		time.Sleep(DefaultHoldRecheck)
		synctest.Wait()
		wantEnded(t, "after a failed recheck", held, ErrAuthBackend)
		if e, ok := ErrorFor(context.Cause(held)); !ok || e.Status != http.StatusServiceUnavailable {
			t.Errorf("ErrorFor(cause) = %+v, %t; want 503", e, ok)
		}
	})
}

// TestHoldStepUpLapseKeeps checks rule 2.10's "never ends just because a
// step-up lapsed": a session whose step-up is too old for RequireRecentAuth
// stays held across every recheck.
func TestHoldStepUpLapseKeeps(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{})
		now := time.Now()
		token := f.addSession(t, &Session{
			ID: "sess-stepped", UserID: f.user.ID, AuthMethod: MethodPassword,
			CreatedAt: now.Add(-2 * time.Hour), LastActivity: now, AuthTime: now.Add(-2 * time.Hour), StepUpTime: now.Add(-time.Hour),
		})
		p := mustAuthenticate(t, a, withSession(bearerRequest(""), token))
		if err := RequireRecentAuth(p, 5*time.Minute, now); err == nil {
			t.Fatal("RequireRecentAuth admits the session; its step-up must have lapsed")
		}
		held, _ := mustHold(t, a, p)
		reads := f.store.sessReads.Load()
		time.Sleep(4 * DefaultHoldRecheck)
		synctest.Wait()
		wantHeld(t, "after four rechecks", held)
		if n := f.store.sessReads.Load() - reads; n != 4 {
			t.Errorf("session reads over four intervals = %d, want 4 rechecks", n)
		}
	})
}

// TestHoldEndsWhenItsViewChanges checks the standard's rules 2.10 and 3.11,
// a held reader whose rights, owner flag or set of rights changes reconnects
// with its new view: a change made in the store, which raises no
// event, ends the hold at the next recheck even though the route still
// admits it, with the cause ErrHoldEnded alone, which ErrorFor does not map.
func TestHoldEndsWhenItsViewChanges(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		key    bool
		change func(u *User, k *Key)
	}{
		{"a session's rights", false, func(u *User, _ *Key) { u.Rights = adminRights }},
		{"a key's rights", true, func(u *User, _ *Key) { u.Rights = adminRights }},
		{"a session's owner flag", false, func(u *User, _ *Key) { u.Owner = true }},
		{"a key's rights", true, func(_ *User, k *Key) { k.Rights = []string{"read", "write"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newChainFixture(t)
				a := mustAuthenticator(t, f.store, Config{})
				r := withSession(bearerRequest(""), f.session)
				if tc.key {
					r = bearerRequest(f.key)
				}
				held, _ := mustHold(t, a, mustAuthenticate(t, a, r))
				fake := f.store.fakeSessionStore
				fake.mu.Lock()
				for _, k := range fake.apiKeys {
					if k.ID == f.keyID {
						tc.change(fake.users[f.user.ID], k)
					}
				}
				fake.mu.Unlock()
				time.Sleep(DefaultHoldRecheck - time.Nanosecond)
				synctest.Wait()
				wantHeld(t, "before the next recheck", held)
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				wantEndedByApp(t, "at the next recheck", held)
			})
		})
	}
}

// TestHoldDeadlineAfterSlowRecheck checks the fixed end ASVS 5.0
// 7.3.2 asks to be enforced, at the instant the docs promise, against a
// store whose reads take 2 s: the timer armed after a recheck counts from
// when its reads returned, so the deadline does not slip by their time.
func TestHoldDeadlineAfterSlowRecheck(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{})
		start := time.Now()
		token := f.addSession(t, &Session{
			ID: "sess-old", UserID: f.user.ID, AuthMethod: MethodPassword,
			CreatedAt: start.Add(-time.Hour + 29*time.Second), LastActivity: start, AuthTime: start, AbsoluteCap: time.Hour,
		})
		p := mustAuthenticate(t, a, withSession(bearerRequest(""), token))
		f.store.afterSessionRead = func() { time.Sleep(2 * time.Second) }
		held, _ := mustHold(t, a, p)
		time.Sleep(time.Until(start.Add(29*time.Second)) - time.Nanosecond)
		synctest.Wait()
		wantHeld(t, "just before the absolute deadline", held)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		wantEnded(t, "at the absolute deadline", held, ErrSessionExpired)
	})
}

// TestHoldKeepsItsOwnView checks grant's copy-on-return contract
// (TestGrantedPrincipalCopied) for the principal Hold returns: the handler
// may change it, and the change neither races the recheck nor becomes the
// view the recheck compares the store's against.
func TestHoldKeepsItsOwnView(t *testing.T) {
	t.Parallel()
	hold := func(t *testing.T, cfg Config) (context.Context, *Principal) {
		t.Helper()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, cfg)
		held, q, release, err := a.Hold(t.Context(), mustAuthenticate(t, a, bearerRequest(f.key)), admitAll)
		if err != nil {
			t.Fatalf("Hold: %v", err)
		}
		t.Cleanup(release)
		return held, &q
	}
	edit := func(q *Principal) {
		q.Rights[0] = "write"
		q.User.Rights = adminRights
	}
	t.Run("changed before a recheck", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			held, q := hold(t, Config{})
			edit(q)
			time.Sleep(DefaultHoldRecheck)
			synctest.Wait()
			wantHeld(t, "after a recheck of the unchanged store", held)
		})
	})
	t.Run("changed during rechecks", func(t *testing.T) {
		t.Parallel()
		held, q := hold(t, Config{HoldRecheck: time.Second})
		for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			edit(q)
		}
		wantHeld(t, "after a recheck of the unchanged store", held)
	})
}

// shuffledVerifier is a Rechecker that answers the same rights in another
// order, or repeated, at each recheck, as one reading them from a Go map
// may.
type shuffledVerifier struct{ rechecks *atomic.Int32 }

func (shuffledVerifier) Verify(context.Context, *http.Request) (Principal, bool, error) {
	return Principal{}, false, nil
}

func (v shuffledVerifier) Recheck(_ context.Context, p Principal) (Principal, bool, error) {
	orders := [][]string{{"read", "write"}, {"write", "read"}, {"read", "write", "read"}}
	p.Rights = orders[int(v.rechecks.Add(1)-1)%len(orders)]
	return p, true, nil
}

// TestHoldScopesAreASet checks that a recheck answering the hold's rights
// in another order, or with one repeated, keeps it: Principal.HasScope
// reads rights as a set, so neither changes what the reader may see.
func TestHoldScopesAreASet(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rechecks := new(atomic.Int32)
		a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: shuffledVerifier{rechecks: rechecks}})
		held, _ := mustHold(t, a, agentPrincipal())
		time.Sleep(2 * DefaultHoldRecheck)
		synctest.Wait()
		wantHeld(t, "after rechecks answering the same rights reordered and repeated", held)
		if n := rechecks.Load(); n != 3 {
			t.Errorf("Recheck calls = %d, want 3: at Hold and at two rechecks", n)
		}
	})
}
