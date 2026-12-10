package account_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// limitStore wraps a Store's session cleanup: it can fail every call, and
// with hold set its first call closes entered and waits for hold to close
// while any other call runs through.
type limitStore struct {
	account.Store
	hold, entered chan struct{}
	held          atomic.Bool
	fail          atomic.Bool
	calls         atomic.Int64
}

func (s *limitStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	s.calls.Add(1)
	if s.hold != nil && s.held.CompareAndSwap(false, true) {
		close(s.entered)
		<-s.hold
	}
	if s.fail.Load() {
		return nil, errors.New("cleanup failed")
	}
	return s.Store.CleanupExpiredSessions(ctx, now, timeouts, limit)
}

// limitFixture is a fixture whose Service sweeps through ls, on a ticker
// no test reaches, under src's timeouts.
func limitFixture(t *testing.T, ls *limitStore, src *timeoutSource) (*fixture, *access.User) {
	t.Helper()
	f := newFixture(t, options{timeouts: src.get, edit: func(c *account.Config) {
		c.CleanupInterval = time.Hour
		ls.Store, c.Store = c.Store, ls
	}})
	return f, mustUser(t, f.mem, "alice", access.RoleUser)
}

// agedSession stores a session of u's that proved two factors, created
// age ago and last active idle ago with caps of a week, and returns its
// token.
func agedSession(t *testing.T, f *fixture, u *access.User, age, idle time.Duration) access.Secret {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	sess := &access.Session{
		ID: newSessionID(t), TokenHash: hash, UserID: u.ID, AuthMethod: access.MethodPassword, MultiFactor: true,
		CreatedAt: now.Add(-age), LastActivity: now.Add(-idle), AuthTime: now.Add(-age),
		IdleCap: 7 * 24 * time.Hour, AbsoluteCap: 7 * 24 * time.Hour,
	}
	if err := f.mem.CreateSession(t.Context(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return token
}

// verify authenticates token passively, so no activity write moves the
// session's idle clock.
func verify(t *testing.T, f *fixture, token access.Secret) error {
	t.Helper()
	_, err := f.authenticate(access.Passive(t.Context()), token)
	return err
}

func isStored(t *testing.T, f *fixture, token access.Secret) bool {
	t.Helper()
	_, found, err := f.mem.SessionByHash(t.Context(), access.SessionHash(token.Reveal()))
	if err != nil {
		t.Fatalf("SessionByHash: %v", err)
	}
	return found
}

// limitCase is a session live under the first timeouts and past the
// lowered ones, never under the raised ones.
type limitCase struct {
	name                   string
	age, idle              time.Duration
	first, lowered, raised access.SessionTimeouts
}

var limitCases = []limitCase{
	{
		name: "idle", age: 2 * time.Hour, idle: 2 * time.Hour,
		first:   access.SessionTimeouts{Idle: 24 * time.Hour, Absolute: 48 * time.Hour},
		lowered: access.SessionTimeouts{Idle: time.Hour, Absolute: 48 * time.Hour},
		raised:  access.SessionTimeouts{Idle: 24 * time.Hour, Absolute: 48 * time.Hour},
	},
	{
		name: "absolute", age: 25 * time.Hour, idle: time.Minute,
		first:   access.SessionTimeouts{Idle: time.Hour, Absolute: 48 * time.Hour},
		lowered: access.SessionTimeouts{Idle: time.Hour, Absolute: 24 * time.Hour},
		raised:  access.SessionTimeouts{Idle: time.Hour, Absolute: 48 * time.Hour},
	},
}

// start stores tc's session, verifies it under the first timeouts, then
// under the lowered ones, refused, and moves src to the raised ones.
func (tc *limitCase) start(t *testing.T, f *fixture, u *access.User, src *timeoutSource) access.Secret {
	t.Helper()
	token := agedSession(t, f, u, tc.age, tc.idle)
	if err := verify(t, f, token); err != nil {
		t.Fatalf("the session under %+v = %v, want it", tc.first, err)
	}
	src.set(tc.lowered.Idle, tc.lowered.Absolute)
	if err := verify(t, f, token); !errors.Is(err, access.ErrSessionExpired) {
		t.Fatalf("the session under the lowered %+v = %v, want ErrSessionExpired", tc.lowered, err)
	}
	src.set(tc.raised.Idle, tc.raised.Absolute)
	return token
}

// TestLoweredThenRaisedNeverRevives: the standard's rule 2.4 and ASVS 5.0
// 7.3.1 and 7.3.2 (a session past its idle or absolute limit is never used
// again). A limit lowered and raised back before any sweep leaves the
// session the lowered one expired refused and deleted, and the raise
// applies once it is.
func TestLoweredThenRaisedNeverRevives(t *testing.T) {
	t.Parallel()
	for _, tc := range limitCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := newTimeoutSource(tc.first.Idle, tc.first.Absolute)
			ls := &limitStore{}
			f, u := limitFixture(t, ls, src)
			token := tc.start(t, f, u, src)
			if err := verify(t, f, token); !errors.Is(err, access.ErrSessionNotFound) {
				t.Errorf("the session after the raise = %v, want ErrSessionNotFound: deleted before the raise applied", err)
			}
			if isStored(t, f, token) {
				t.Error("the session the lowered limit expired is still stored after the raise")
			}
			if got := f.authn.Timeouts(); got != tc.raised {
				t.Errorf("Timeouts() after the raise = %+v, want %+v", got, tc.raised)
			}
		})
	}
}

// TestRaiseWaitsForTheSweep: a raise whose sweep fails, whose ctx ends
// before the sweep drains, or read once the Service shut down, is not
// applied: the previous limits stay in force, and the next verification
// retries.
func TestRaiseWaitsForTheSweep(t *testing.T) {
	t.Parallel()
	for _, tc := range limitCases {
		t.Run(tc.name+"_store_fails", func(t *testing.T) {
			t.Parallel()
			src := newTimeoutSource(tc.first.Idle, tc.first.Absolute)
			ls := &limitStore{}
			f, u := limitFixture(t, ls, src)
			token := tc.start(t, f, u, src)
			ls.fail.Store(true)
			if err := verify(t, f, token); !errors.Is(err, access.ErrSessionExpired) {
				t.Errorf("the session after a raise whose sweep failed = %v, want ErrSessionExpired", err)
			}
			if got := f.authn.Timeouts(); got != tc.lowered {
				t.Errorf("Timeouts() after a failed sweep = %+v, want the lowered %+v", got, tc.lowered)
			}
			ls.fail.Store(false)
			if err := verify(t, f, token); !errors.Is(err, access.ErrSessionNotFound) {
				t.Errorf("the session at the retry = %v, want ErrSessionNotFound", err)
			}
			if got := f.authn.Timeouts(); got != tc.raised {
				t.Errorf("Timeouts() after the retry = %+v, want %+v", got, tc.raised)
			}
		})
	}
	t.Run("after_shutdown", func(t *testing.T) {
		t.Parallel()
		tc := limitCases[0]
		src := newTimeoutSource(tc.first.Idle, tc.first.Absolute)
		ls := &limitStore{}
		f, u := limitFixture(t, ls, src)
		token := tc.start(t, f, u, src)
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		if err := verify(t, f, token); !errors.Is(err, access.ErrSessionExpired) {
			t.Errorf("the session after a raise read once the Service shut down = %v, want ErrSessionExpired", err)
		}
		if n := ls.calls.Load(); n != 0 {
			t.Errorf("cleanup calls after Shutdown = %d, want none", n)
		}
	})
	t.Run("ctx_ends_mid_drain", func(t *testing.T) {
		t.Parallel()
		tc := limitCases[0]
		src := newTimeoutSource(tc.first.Idle, tc.first.Absolute)
		ls := &limitStore{}
		var cancel atomic.Pointer[context.CancelFunc]
		noop := context.CancelFunc(func() {})
		cancel.Store(&noop)
		f := newFixture(t, options{timeouts: src.get, hook: func(context.Context) { (*cancel.Load())() }, edit: func(c *account.Config) {
			c.CleanupInterval = time.Hour
			ls.Store, c.Store = c.Store, ls
		}})
		u := mustUser(t, f.mem, "alice", access.RoleUser)
		token := tc.start(t, f, u, src)
		for range account.MaxSweepBatch {
			agedSession(t, f, u, tc.age, tc.idle)
		}
		ctx, stop := context.WithCancel(access.Passive(t.Context()))
		defer stop()
		cancel.Store(&stop)
		if _, err := f.authenticate(ctx, token); !errors.Is(err, access.ErrUnauthenticated) {
			t.Errorf("the session after a raise whose sweep was cut short = %v, want a refusal", err)
		}
		if got := f.authn.Timeouts(); got != tc.lowered {
			t.Errorf("Timeouts() after a sweep cut short = %+v, want the lowered %+v", got, tc.lowered)
		}
		cancel.Store(&noop)
		if err := verify(t, f, token); !errors.Is(err, access.ErrSessionNotFound) {
			t.Errorf("the session at the retry = %v, want ErrSessionNotFound", err)
		}
		if got := f.authn.Timeouts(); got != tc.raised {
			t.Errorf("Timeouts() after the retry = %+v, want %+v", got, tc.raised)
		}
	})
}

// TestRaiseInTransition: while one verification sweeps before a raise,
// every other verification, and Timeouts, keeps the previous limits, and
// a lowering read meanwhile keeps the raise waiting for a sweep under it.
func TestRaiseInTransition(t *testing.T) {
	t.Parallel()
	const hour = time.Hour
	run := func(t *testing.T, during func(f *fixture, src *timeoutSource, stale, recent access.Secret)) (*fixture, access.Secret) {
		t.Helper()
		src := newTimeoutSource(24*hour, 48*hour)
		ls := &limitStore{hold: make(chan struct{}), entered: make(chan struct{})}
		f, u := limitFixture(t, ls, src)
		stale := agedSession(t, f, u, 2*hour, 2*hour)
		recent := agedSession(t, f, u, 45*time.Minute, 45*time.Minute)
		src.set(hour, 48*hour)
		if err := verify(t, f, stale); !errors.Is(err, access.ErrSessionExpired) {
			t.Fatalf("the 2h-idle session under a 1h limit = %v, want ErrSessionExpired", err)
		}
		src.set(24*hour, 48*hour)
		first := make(chan error, 1)
		go func() {
			_, err := f.authenticate(access.Passive(t.Context()), stale)
			first <- err
		}()
		select {
		case <-ls.entered:
		case err := <-first:
			t.Fatalf("the verification after the raise = %v without sweeping first", err)
		}
		during(f, src, stale, recent)
		close(ls.hold)
		if err := <-first; !errors.Is(err, access.ErrSessionNotFound) {
			t.Errorf("the verification that swept = %v, want ErrSessionNotFound", err)
		}
		return f, recent
	}
	t.Run("others_keep_the_previous_limits", func(t *testing.T) {
		t.Parallel()
		f, recent := run(t, func(f *fixture, _ *timeoutSource, stale, _ access.Secret) {
			if err := verify(t, f, stale); !errors.Is(err, access.ErrSessionExpired) {
				t.Errorf("the 2h-idle session during the sweep = %v, want ErrSessionExpired", err)
			}
			if got := f.authn.Timeouts(); got.Idle != hour {
				t.Errorf("Timeouts() during the sweep = %+v, want the 1h idle limit", got)
			}
		})
		if got := f.authn.Timeouts(); got.Idle != 24*hour {
			t.Errorf("Timeouts() after the sweep = %+v, want the 24h idle limit", got)
		}
		if err := verify(t, f, recent); err != nil {
			t.Errorf("the 45m-idle session after the raise = %v, want it", err)
		}
	})
	t.Run("lowering_meanwhile", func(t *testing.T) {
		t.Parallel()
		f, recent := run(t, func(f *fixture, src *timeoutSource, _, recent access.Secret) {
			src.set(30*time.Minute, 48*hour)
			if err := verify(t, f, recent); !errors.Is(err, access.ErrSessionExpired) {
				t.Errorf("the 45m-idle session under a 30m limit = %v, want ErrSessionExpired", err)
			}
			src.set(24*hour, 48*hour)
		})
		if err := verify(t, f, recent); !errors.Is(err, access.ErrSessionNotFound) {
			t.Errorf("the session the 30m limit expired, after the raise = %v, want ErrSessionNotFound", err)
		}
		if got := f.authn.Timeouts(); got.Idle != 24*hour {
			t.Errorf("Timeouts() after the second sweep = %+v, want the 24h idle limit", got)
		}
	})
}

// TestRaiseWithNothingExpired: a raise that expires nothing applies at the
// verification that reads it, after a sweep that deletes nothing.
func TestRaiseWithNothingExpired(t *testing.T) {
	t.Parallel()
	src := newTimeoutSource(2*time.Hour, 48*time.Hour)
	ls := &limitStore{}
	f, u := limitFixture(t, ls, src)
	token := agedSession(t, f, u, 30*time.Minute, 30*time.Minute)
	src.set(time.Hour, 24*time.Hour)
	if err := verify(t, f, token); err != nil {
		t.Fatalf("the 30m-idle session under 1h = %v, want it", err)
	}
	src.set(2*time.Hour, 48*time.Hour)
	if err := verify(t, f, token); err != nil {
		t.Errorf("the session after the raise = %v, want it", err)
	}
	if got := f.authn.Timeouts(); got != (access.SessionTimeouts{Idle: 2 * time.Hour, Absolute: 48 * time.Hour}) {
		t.Errorf("Timeouts() after the raise = %+v, want 2h and 48h", got)
	}
	if n := ls.calls.Load(); n != 1 {
		t.Errorf("cleanup calls = %d, want the one sweep before the raise", n)
	}
}

// TestSignInTakesARaisedLimit: a sign-in after a raise no verification has
// yet applied applies it first, so the new session's limits are the raised
// ones (rule 2.4: the limit set is the one a session gets).
func TestSignInTakesARaisedLimit(t *testing.T) {
	t.Parallel()
	src := newTimeoutSource(24*time.Hour, 48*time.Hour)
	p := newPW(t, pwOptions{timeouts: src.get})
	passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
	src.set(time.Hour, 48*time.Hour)
	if got := p.authn.Timeouts(); got.Idle != time.Hour {
		t.Fatalf("Timeouts() under the lowered source = %+v, want the 1h idle limit", got)
	}
	src.set(24*time.Hour, 48*time.Hour)
	in, err := p.login(t.Context(), localClient, "alice", goodPassword)
	if err != nil {
		t.Fatalf("PasswordLogin = %v", err)
	}
	if got := storedSession(t, p.mem, in.User.ID, in.Session.ID); got.IdleCap != 24*time.Hour || got.AbsoluteCap != 48*time.Hour {
		t.Errorf("the new session's caps = %v and %v, want the raised 24h and 48h", got.IdleCap, got.AbsoluteCap)
	}
}
