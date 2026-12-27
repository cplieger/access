package account_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
)

const sweepEvery = time.Minute

// sweepStore wraps a Store's session cleanup: it records each call, can
// fail chosen calls, and can reorder the refs a call returns.
type sweepStore struct {
	account.Store
	events  *eventLog
	reorder func([]access.SessionRef) []access.SessionRef
	fail    func(call int) bool
	calls   []sweepCall
	mu      sync.Mutex
}

// sweepCall is one CleanupExpiredSessions call as the store saw it.
type sweepCall struct {
	timeouts     access.SessionTimeouts
	limit        int
	eventsBefore int // events recorded when the call began
	refs         int
	failed       bool
}

func (s *sweepStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	s.mu.Lock()
	n := len(s.calls) + 1
	call := sweepCall{timeouts: timeouts, limit: limit, eventsBefore: len(s.events.all())}
	fail := s.fail != nil && s.fail(n)
	s.mu.Unlock()
	var refs []access.SessionRef
	var err error
	if fail {
		err = errors.New("cleanup failed")
	} else {
		refs, err = s.Store.CleanupExpiredSessions(ctx, now, timeouts, limit)
		if err == nil && s.reorder != nil {
			refs = s.reorder(refs)
		}
	}
	call.refs, call.failed = len(refs), err != nil
	s.mu.Lock()
	s.calls = append(s.calls, call)
	s.mu.Unlock()
	return refs, err
}

func (s *sweepStore) recorded() []sweepCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// putSessions stores one session per (user, inactive) pair in one Update,
// each last active inactive ago, and returns their IDs in order.
func putSessions(t *testing.T, f *fixture, specs ...sessionSpec) []string {
	t.Helper()
	now := time.Now()
	ids := make([]string, len(specs))
	err := f.mem.Update(t.Context(), func(tx account.Tx) error {
		for i, sp := range specs {
			_, hash := access.GenerateSessionToken()
			ids[i] = sp.id
			if ids[i] == "" {
				ids[i] = newSessionID(t)
			}
			s := &access.Session{
				ID: ids[i], TokenHash: hash, UserID: sp.user, AuthMethod: access.MethodPassword,
				CreatedAt: now.Add(-sp.inactive), LastActivity: now.Add(-sp.inactive), AuthTime: now.Add(-sp.inactive),
			}
			if err := tx.CreateSession(t.Context(), s); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Update(sessions): %v", err)
	}
	return ids
}

type sessionSpec struct {
	id       string
	user     int64
	inactive time.Duration
}

func expiredEvents(f *fixture) []account.Event {
	var out []account.Event
	for _, ev := range f.events.all() {
		if ev.Kind == account.EventSessionsExpired {
			out = append(out, ev)
		}
	}
	return out
}

func sessionIDsOf(t *testing.T, f *fixture, userID int64) []string {
	t.Helper()
	ss, err := f.mem.SessionsByUserID(t.Context(), userID)
	if err != nil {
		t.Fatalf("SessionsByUserID: %v", err)
	}
	ids := make([]string, 0, len(ss))
	for i := range ss {
		ids = append(ids, ss[i].ID)
	}
	slices.Sort(ids)
	return ids
}

// tick advances the bubble's clock past the next sweep and waits for it.
func tick() {
	time.Sleep(sweepEvery)
	synctest.Wait()
}

// timeoutSource is an access.Config.TimeoutSource a test moves.
type timeoutSource struct {
	v atomic.Pointer[access.SessionTimeouts]
}

func newTimeoutSource(idle, absolute time.Duration) *timeoutSource {
	s := &timeoutSource{}
	s.set(idle, absolute)
	return s
}

func (s *timeoutSource) get() access.SessionTimeouts { return *s.v.Load() }
func (s *timeoutSource) set(idle, absolute time.Duration) {
	s.v.Store(&access.SessionTimeouts{Idle: idle, Absolute: absolute})
}

func withInterval(c *account.Config) { c.CleanupInterval = sweepEvery }

// unreportedLock stores an enabled user named name with an unreported
// password lock, which the next failure leg reports, and returns its ref.
func unreportedLock(t *testing.T, f *fixture, name string) account.FailureRef {
	t.Helper()
	u := mustUser(t, f.mem, name, access.RoleUser)
	ref := account.FailureRef{Name: account.FailureName(f.svc, u.Username), Method: access.MethodPassword}
	if err := f.mem.PutAuthFailure(t.Context(), account.FailureCount{
		FailureRef: ref, Count: account.FailureCap, Locked: true, Unreported: true, LockedAt: time.Now(),
	}); err != nil {
		t.Fatalf("PutAuthFailure: %v", err)
	}
	return ref
}

// reported fails t unless the failure leg named leg reported ref's lock.
func reported(t *testing.T, s *accesstest.MemStore, ref account.FailureRef, leg string) {
	t.Helper()
	if rec, found, err := s.AuthFailure(t.Context(), ref); err != nil || !found || rec.Unreported {
		t.Errorf("%s left the lock %+v (found %t, %v), want it reported", leg, rec, found, err)
	}
}

// wakeFailureLeg takes the untrusted allowance's last slot with a failed
// password sign-in on ctx, which wakes the failure leg alone, and waits
// until the bubble is idle again.
func wakeFailureLeg(ctx context.Context, t *testing.T, svc *account.Service) {
	t.Helper()
	account.LeaveAllowance(svc, 1)
	_, err := svc.PasswordLogin(ctx, clientAt(0), account.Credentials{Username: "flood", Password: access.NewSecret(wrongPassword)})
	if !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("the sign-in taking the allowance's last slot = %v, want ErrInvalidCredentials", err)
	}
	synctest.Wait()
}

// liveTick is what seedLiveTick stored so that each sweep leg that calls
// the store only on data has data at the next tick: an unreported lock, a
// registration waiting past WaitingRegistrationLifetime, and session
// timeouts lowered below the applied policy's.
type liveTick struct {
	lock    account.FailureRef
	waiting int64
	lowered access.SessionTimeouts
}

func seedLiveTick(t *testing.T, f *fixture, src *timeoutSource) liveTick {
	t.Helper()
	waiting := &access.User{
		Username: "waiting", Role: access.RoleUser, WaitingApproval: true, WebAuthnHandle: access.GenerateWebAuthnHandle(),
		CreatedAt: time.Now().Add(-account.WaitingRegistrationLifetime - time.Second),
	}
	if err := f.mem.CreateUser(t.Context(), waiting); err != nil {
		t.Fatalf("CreateUser(waiting): %v", err)
	}
	l := liveTick{lock: unreportedLock(t, f, "bob"), waiting: waiting.ID, lowered: access.SessionTimeouts{Idle: time.Hour, Absolute: 12 * time.Hour}}
	src.set(l.lowered.Idle, l.lowered.Absolute)
	return l
}

// check fails t unless the tick that ran by now reported the lock, deleted
// the waiting registration and stored the lowered timeouts.
func (l liveTick) check(t *testing.T, s *accesstest.MemStore) {
	t.Helper()
	reported(t, s, l.lock, "the tick's failure leg")
	if _, found, err := s.UserByID(t.Context(), l.waiting); err != nil || found {
		t.Errorf("the registration waiting past its lifetime after the tick: found %t, %v; want it deleted", found, err)
	}
	if p, set, err := s.SessionPolicy(t.Context()); err != nil || !set || p.Timeouts != l.lowered {
		t.Errorf("the stored session policy after the tick = %+v (set %t, %v), want the lowered timeouts %+v", p.Timeouts, set, err, l.lowered)
	}
}

func TestSweepUsesAuthenticatorTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := newTimeoutSource(2*time.Hour, 24*time.Hour)
		f := newFixture(t, options{timeouts: src.get, edit: withInterval})
		u := mustUser(t, f.mem, "alice", access.RoleUser)
		idle90 := f.sessionPrincipal(t, u, time.Now())
		idle30 := f.sessionPrincipal(t, u, time.Now())
		time.Sleep(time.Hour)
		if err := f.mem.UpdateSessionActivity(t.Context(), idle30.SessionTokenHash(), access.SessionActivity{At: time.Now()}); err != nil {
			t.Fatalf("UpdateSessionActivity: %v", err)
		}
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		// Ninety ticks ran: idle90 is 90m idle and idle30 30m, both live under 2h.
		if got := sessionIDsOf(t, f, u.ID); len(got) != 2 {
			t.Fatalf("sessions under a 2h idle limit = %v, want both", got)
		}
		src.set(time.Hour, 24*time.Hour)
		if _, err := f.authn.Recheck(t.Context(), idle90); err == nil {
			t.Error("the verifier accepts a 90m-idle session under a 1h idle limit")
		}
		tick()
		got := sessionIDsOf(t, f, u.ID)
		if !slices.Equal(got, []string{idle30.SessionID}) {
			t.Errorf("sessions after the limit moved to 1h = %v, want only %s", got, idle30.SessionID)
		}
		if _, err := f.authn.Recheck(t.Context(), idle30); err != nil {
			t.Errorf("the verifier refuses the session the sweep kept: %v", err)
		}
	})
}

// ctxStore records, for every store call the sweep makes, whether its
// context carried the test's value and was live.
type ctxStore struct {
	account.Store
	key   any
	calls []string
	mu    sync.Mutex
}

// take returns the calls noted since the last take and forgets them.
func (s *ctxStore) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := s.calls
	s.calls = nil
	return calls
}

func (s *ctxStore) note(ctx context.Context, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, fmt.Sprintf("%s value=%v live=%t", name, ctx.Value(s.key), ctx.Err() == nil))
}

func (s *ctxStore) CleanupExpiredSessions(ctx context.Context, now time.Time, to access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	s.note(ctx, "CleanupExpiredSessions")
	return s.Store.CleanupExpiredSessions(ctx, now, to, limit)
}

func (s *ctxStore) CleanupExpiredOneTimeTokens(ctx context.Context, now time.Time) (int64, error) {
	s.note(ctx, "CleanupExpiredOneTimeTokens")
	return s.Store.CleanupExpiredOneTimeTokens(ctx, now)
}

func (s *ctxStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	s.note(ctx, "Update")
	return s.Store.Update(ctx, func(tx account.Tx) error { return fn(ctxTx{Tx: tx, s: s}) })
}

type ctxTx struct {
	account.Tx
	s *ctxStore
}

func (t ctxTx) ListUsers(ctx context.Context) ([]access.User, error) {
	t.s.note(ctx, "ListUsers")
	return t.Tx.ListUsers(ctx)
}

func (t ctxTx) UnreportedLocks(ctx context.Context) ([]account.FailureCount, error) {
	t.s.note(ctx, "UnreportedLocks")
	return t.Tx.UnreportedLocks(ctx)
}

func (t ctxTx) PutAuthFailure(ctx context.Context, fc account.FailureCount) error {
	t.s.note(ctx, "PutAuthFailure")
	return t.Tx.PutAuthFailure(ctx, fc)
}

func (t ctxTx) PruneAuthFailures(ctx context.Context, keep []string) (int64, error) {
	t.s.note(ctx, "PruneAuthFailures")
	return t.Tx.PruneAuthFailures(ctx, keep)
}

type ctxKey struct{}

func TestSweepContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mem := &ctxStore{key: ctxKey{}}
		src := newTimeoutSource(2*time.Hour, 24*time.Hour)
		parent, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "tag"))
		f := newFixture(t, options{ctx: parent, timeouts: src.get, edit: func(c *account.Config) {
			withInterval(c)
			mem.Store = c.Store
			c.Store = mem
		}})
		lock := unreportedLock(t, f, "alice")
		mem.take()
		cancel()
		wakeFailureLeg(context.WithValue(t.Context(), ctxKey{}, "tag"), t, f.svc)
		reported(t, f.mem, lock, "the woken failure leg")
		woken := mem.take()
		live := seedLiveTick(t, f, src)
		mem.take()
		tick()
		live.check(t, f.mem)
		for _, phase := range []struct {
			name  string
			calls []string
			want  []string
		}{
			{"the woken failure leg", woken, []string{"UnreportedLocks", "PruneAuthFailures"}},
			{"the tick", mem.take(), []string{"CleanupExpiredSessions", "CleanupExpiredOneTimeTokens", "Update", "ListUsers", "UnreportedLocks", "PutAuthFailure", "PruneAuthFailures"}},
		} {
			for _, name := range phase.want {
				if want := name + " value=tag live=true"; !slices.Contains(phase.calls, want) {
					t.Errorf("%s after New's context ended made no call %q; calls: %q", phase.name, want, phase.calls)
				}
			}
			for _, c := range phase.calls {
				if !strings.HasSuffix(c, " value=tag live=true") {
					t.Errorf("%s's call %q lacks New's value or ran on an ended context", phase.name, c)
				}
			}
		}
	})
}

func TestShutdownStopsSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ss := &sweepStore{}
		f := newFixture(t, options{edit: func(c *account.Config) {
			withInterval(c)
			ss.Store, ss.events = c.Store, &eventLog{}
			c.Store = ss
		}})
		tick()
		if n := len(ss.recorded()); n != 1 {
			t.Fatalf("cleanup calls after one tick = %d, want 1", n)
		}
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v, want nil", err)
		}
		tick()
		tick()
		if n := len(ss.recorded()); n != 1 {
			t.Errorf("cleanup calls after Shutdown = %d, want still 1", n)
		}
		if _, err := account.Begin(f.svc); !errors.Is(err, account.ErrServiceClosed) || !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("an operation after Shutdown = %v, want ErrServiceClosed matching access.ErrAuthBackend", err)
		}
		if err := f.svc.RequireKeyScope(access.Principal{}, ""); !errors.Is(err, account.ErrServiceClosed) {
			t.Errorf("RequireKeyScope after Shutdown = %v, want ErrServiceClosed", err)
		}
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Errorf("a second Shutdown = %v, want nil", err)
		}
	})
	t.Run("ctx_ends_first", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			entered := make(chan struct{})
			var once sync.Once
			f := newFixture(t, options{edit: func(c *account.Config) {
				withInterval(c)
				c.OnEvent = func(account.Event) {
					once.Do(func() { close(entered) })
					<-release
				}
			}})
			u := mustUser(t, f.mem, "alice", access.RoleUser)
			putSessions(t, f, sessionSpec{user: u.ID, inactive: 48 * time.Hour})
			select {
			case <-entered:
			case <-time.After(time.Hour):
				t.Fatal("the sweep never dispatched an event")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := f.svc.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Shutdown while the sweep is held = %v, want context.DeadlineExceeded", err)
			}
			close(release)
			if err := f.svc.Shutdown(t.Context()); err != nil {
				t.Errorf("Shutdown after the sweep was released = %v, want nil", err)
			}
		})
	})
}

// unsorted returns user 2's refs first, then user 1's in descending ID, so
// an emitter that skips either sort fails on every run.
func unsorted(refs []access.SessionRef) []access.SessionRef {
	out := slices.Clone(refs)
	slices.SortFunc(out, func(a, b access.SessionRef) int {
		if a.UserID != b.UserID {
			return int(b.UserID - a.UserID)
		}
		if a.ID > b.ID {
			return -1
		}
		return 1
	})
	return out
}

func TestSweepEmitsSessionsExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ss := &sweepStore{reorder: unsorted, events: &eventLog{}}
		var failing atomic.Bool
		ss.fail = func(int) bool { return failing.Load() }
		f := newFixture(t, options{events: ss.events, edit: func(c *account.Config) {
			withInterval(c)
			ss.Store = c.Store
			c.Store = ss
		}})
		u1 := mustUser(t, f.mem, "one", access.RoleUser)
		u2 := mustUser(t, f.mem, "two", access.RoleUser)
		if u1.ID >= u2.ID {
			t.Fatalf("user IDs %d, %d: want user 1's below user 2's", u1.ID, u2.ID)
		}
		day := 48 * time.Hour
		dead1 := putSessions(t, f,
			sessionSpec{id: sessionIDFor(0x3000), user: u1.ID, inactive: day},
			sessionSpec{id: sessionIDFor(0x1000), user: u1.ID, inactive: day},
			sessionSpec{id: sessionIDFor(0x2000), user: u1.ID, inactive: day})
		dead2 := putSessions(t, f, sessionSpec{user: u2.ID, inactive: day})
		live := putSessions(t, f, sessionSpec{user: u1.ID}, sessionSpec{user: u2.ID})
		slices.Sort(dead1)

		tick()
		at := time.Now()
		got := expiredEvents(f)
		want := []account.Event{
			{Kind: account.EventSessionsExpired, At: at, UserID: u1.ID, SessionIDs: dead1},
			{Kind: account.EventSessionsExpired, At: at, UserID: u2.ID, SessionIDs: dead2},
		}
		if len(got) != len(want) {
			t.Fatalf("events = %+v, want %+v", got, want)
		}
		for i := range want {
			g := got[i]
			if g.UserID != want[i].UserID || !g.At.Equal(at) || g.Actor != (account.EventActor{}) || !slices.Equal(g.SessionIDs, want[i].SessionIDs) {
				t.Errorf("event %d = %+v, want %+v", i, g, want[i])
			}
			for _, id := range live {
				if slices.Contains(g.SessionIDs, id) {
					t.Errorf("event %d names live session %s", i, id)
				}
			}
		}

		tick()
		if n := len(expiredEvents(f)); n != 2 {
			t.Errorf("a tick with nothing expired emitted %d more events", n-2)
		}

		failing.Store(true)
		late := putSessions(t, f, sessionSpec{user: u1.ID, inactive: day})
		warnsBefore := warnings(f.logs)
		tick()
		if n := len(expiredEvents(f)); n != 2 {
			t.Errorf("a failed cleanup emitted %d events", n-2)
		}
		if n := warnings(f.logs) - warnsBefore; n != 1 {
			t.Errorf("a failed cleanup logged %d WARN lines, want 1", n)
		}
		failing.Store(false)
		tick()
		got = expiredEvents(f)
		if len(got) != 3 || got[2].UserID != u1.ID || !slices.Equal(got[2].SessionIDs, late) {
			t.Errorf("the tick after a failure emitted %+v, want one event naming %v", got[2:], late)
		}
	})
	t.Run("panicking_hook", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var users []int64
			var mu sync.Mutex
			var u1 atomic.Int64
			f := newFixture(t, options{edit: func(c *account.Config) {
				withInterval(c)
				c.OnEvent = func(ev account.Event) {
					if ev.Kind != account.EventSessionsExpired {
						return
					}
					mu.Lock()
					users = append(users, ev.UserID)
					mu.Unlock()
					if ev.UserID == u1.Load() {
						panic("hook failed")
					}
				}
			}})
			one := mustUser(t, f.mem, "one", access.RoleUser)
			u1.Store(one.ID)
			u2 := mustUser(t, f.mem, "two", access.RoleUser)
			putSessions(t, f, sessionSpec{user: one.ID, inactive: 48 * time.Hour}, sessionSpec{user: u2.ID, inactive: 48 * time.Hour})
			tick()
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(users, []int64{one.ID, u2.ID}) {
				t.Errorf("hook saw users %v, want %d then %d", users, one.ID, u2.ID)
			}
			if n := errorLogs(f.logs); n != 1 {
				t.Errorf("the panic logged %d ERROR lines, want 1", n)
			}
		})
	})
}

// manyExpired stores n expired sessions spread over users and returns
// their IDs.
func manyExpired(t *testing.T, f *fixture, n int, users ...int64) []string {
	t.Helper()
	specs := make([]sessionSpec, n)
	for i := range specs {
		specs[i] = sessionSpec{user: users[i%len(users)], inactive: 48 * time.Hour}
	}
	return putSessions(t, f, specs...)
}

func TestSweepSessionsExpiredBounded(t *testing.T) {
	const total = account.MaxSweepBatch*2 + 1
	setup := func(t *testing.T, ss *sweepStore, o options) (*fixture, []int64) {
		t.Helper()
		ss.events = &eventLog{}
		o.events = ss.events
		edit := o.edit
		o.edit = func(c *account.Config) {
			withInterval(c)
			ss.Store = c.Store
			c.Store = ss
			if edit != nil {
				edit(c)
			}
		}
		f := newFixture(t, o)
		var users []int64
		for _, n := range []string{"one", "two", "three"} {
			users = append(users, mustUser(t, f.mem, n, access.RoleUser).ID)
		}
		return f, users
	}
	named := func(evs []account.Event) map[string]int {
		out := map[string]int{}
		for _, ev := range evs {
			for _, id := range ev.SessionIDs {
				out[id]++
			}
		}
		return out
	}
	t.Run("drains_in_one_tick", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ss := &sweepStore{}
			f, users := setup(t, ss, options{})
			ids := manyExpired(t, f, total, users...)
			tick()
			calls := ss.recorded()
			if len(calls) != 3 {
				t.Fatalf("cleanup calls in one tick = %d, want 3", len(calls))
			}
			evs := expiredEvents(f)
			for i, c := range calls {
				if c.limit != account.MaxSweepBatch {
					t.Errorf("call %d limit = %d, want %d", i, c.limit, account.MaxSweepBatch)
				}
				end := len(evs)
				if i+1 < len(calls) {
					end = calls[i+1].eventsBefore
				}
				n := 0
				for _, ev := range evs[c.eventsBefore:end] {
					n += len(ev.SessionIDs)
				}
				if n != c.refs || n > account.MaxSweepBatch {
					t.Errorf("call %d's events name %d IDs, want its %d refs, at most %d", i, n, c.refs, account.MaxSweepBatch)
				}
			}
			counts := named(evs)
			for _, id := range ids {
				if counts[id] != 1 {
					t.Errorf("session %s named %d times, want once", id, counts[id])
				}
			}
			if len(counts) != len(ids) {
				t.Errorf("events name %d sessions, want %d", len(counts), len(ids))
			}
			for _, u := range users {
				if left := sessionIDsOf(t, f, u); len(left) != 0 {
					t.Errorf("user %d keeps %d expired sessions", u, len(left))
				}
			}
			var reported []int64
			for _, rec := range f.logs.Records("account: sweep finished") {
				rec.Attrs(func(a slog.Attr) bool {
					if a.Key == "sessions" {
						reported = append(reported, a.Value.Int64())
					}
					return true
				})
			}
			if len(reported) == 0 || reported[len(reported)-1] != total {
				t.Errorf("sweep finished reported sessions %v, want the tick's line naming all %d", reported, total)
			}
		})
	})
	t.Run("second_call_fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var failNext atomic.Bool
			failNext.Store(true)
			ss := &sweepStore{fail: func(call int) bool { return call == 2 && failNext.Load() }}
			f, users := setup(t, ss, options{})
			ids := manyExpired(t, f, total, users...)
			tick()
			calls := ss.recorded()
			if len(calls) != 2 || calls[0].failed || !calls[1].failed {
				t.Fatalf("calls in the failing tick = %+v, want one success then one failure", calls)
			}
			first := named(expiredEvents(f))
			if len(first) != account.MaxSweepBatch {
				t.Errorf("the first call's events name %d sessions, want %d", len(first), account.MaxSweepBatch)
			}
			if n := warnings(f.logs); n != 1 {
				t.Errorf("the failed call logged %d WARN lines, want 1", n)
			}
			failNext.Store(false)
			tick()
			all := named(expiredEvents(f))
			for _, id := range ids {
				if all[id] != 1 {
					t.Errorf("session %s named %d times over both ticks, want once", id, all[id])
				}
			}
		})
	})
	t.Run("timeouts_read_per_call", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			src := newTimeoutSource(90*time.Minute, 24*time.Hour)
			ss := &sweepStore{}
			var moved atomic.Bool
			f, users := setup(t, ss, options{timeouts: src.get, hook: func(context.Context) {
				if moved.CompareAndSwap(false, true) {
					src.set(time.Hour, 24*time.Hour)
				}
			}})
			manyExpired(t, f, total, users...)
			tick()
			calls := ss.recorded()
			if len(calls) < 2 {
				t.Fatalf("calls = %d, want at least 2", len(calls))
			}
			if calls[0].timeouts.Idle != 90*time.Minute || calls[1].timeouts.Idle != time.Hour {
				t.Errorf("idle limits per call = %v, %v, want 1h30m then the lowered 1h", calls[0].timeouts.Idle, calls[1].timeouts.Idle)
			}
		})
	})
	t.Run("shutdown_between_calls", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ss := &sweepStore{}
			between := make(chan struct{})
			f, users := setup(t, ss, options{hook: func(ctx context.Context) {
				close(between)
				<-ctx.Done()
			}})
			manyExpired(t, f, total, users...)
			select {
			case <-between:
			case <-time.After(time.Hour):
				t.Fatal("the between-calls hook never ran")
			}
			if err := f.svc.Shutdown(t.Context()); err != nil {
				t.Errorf("Shutdown between calls = %v, want nil", err)
			}
			if calls := ss.recorded(); len(calls) != 1 {
				t.Errorf("cleanup calls = %d, want 1: the second never runs", len(calls))
			}
			if n := len(named(expiredEvents(f))); n != account.MaxSweepBatch {
				t.Errorf("events after Shutdown name %d sessions, want the first call's %d", n, account.MaxSweepBatch)
			}
		})
	})
}

func TestEventPanicRecovered(t *testing.T) {
	t.Parallel()
	var got []account.EventKind
	f := newFixture(t, options{edit: func(c *account.Config) {
		c.OnEvent = func(ev account.Event) {
			got = append(got, ev.Kind)
			if ev.Kind == account.EventKeyMinted {
				panic("sink failed")
			}
		}
	}})
	account.Deliver(f.svc, account.Event{Kind: account.EventKeyMinted})
	account.Deliver(f.svc, account.Event{Kind: account.EventKeyRevoked})
	if !slices.Equal(got, []account.EventKind{account.EventKeyMinted, account.EventKeyRevoked}) {
		t.Errorf("hook saw %v, want key_minted then key_revoked", got)
	}
	if n := errorLogs(f.logs); n != 1 {
		t.Errorf("the panic logged %d ERROR lines, want 1", n)
	}
	none := newFixture(t, options{edit: func(c *account.Config) { c.OnEvent = nil }})
	account.Deliver(none.svc, account.Event{Kind: account.EventKeyMinted})
}

type offlineStore struct {
	account.Store
	cleanups atomic.Int32
}

func (*offlineStore) Update(context.Context, func(account.Tx) error) error {
	return errors.New("store offline")
}

func (s *offlineStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	s.cleanups.Add(1)
	return s.Store.CleanupExpiredSessions(ctx, now, timeouts, limit)
}

func TestNewReturnsSweepError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newFixture(t, options{}).cfg
		off := &offlineStore{Store: cfg.Store}
		cfg.Store = off
		cfg.CleanupInterval = sweepEvery
		svc, err := account.New(t.Context(), cfg)
		if svc != nil {
			t.Error("New returned a Service though its failure-record sweep failed")
			_ = svc.Shutdown(t.Context())
		}
		if !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("New over a store whose Update fails = %v, want access.ErrAuthBackend", err)
		}
		time.Sleep(3 * sweepEvery)
		synctest.Wait()
		if n := off.cleanups.Load(); n != 0 {
			t.Errorf("session cleanups after a failed New = %d, want 0: no sweep starts", n)
		}
	})
}

func TestSweepPrunesPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, options{edit: withInterval})
		u := mustUser(t, f.mem, "alice", access.RoleUser)
		cache := account.PendingOf(f.svc)
		mustPut(t, cache, account.PurposeRegistration, *u, time.Now())
		time.Sleep(access.PasskeyCeremonyTimeout)
		tick()
		if n := cache.Len(); n != 0 {
			t.Errorf("pending entries a ceremony timeout and a tick after the put = %d, want 0", n)
		}
	})
}

type tokenFailStore struct {
	account.Store
	calls atomic.Int32
}

func (s *tokenFailStore) CleanupExpiredOneTimeTokens(context.Context, time.Time) (int64, error) {
	s.calls.Add(1)
	return 0, errors.New("token cleanup failed")
}

func TestSweepTokenLegRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts := &tokenFailStore{}
		f := newFixture(t, options{edit: func(c *account.Config) {
			withInterval(c)
			ts.Store = c.Store
			c.Store = ts
		}})
		tick()
		if n, w := ts.calls.Load(), warnings(f.logs); n != 1 || w != 1 || f.logs.CountMsg("expired-token sweep failed") != 1 {
			t.Errorf("after one tick: %d token cleanups and %d WARN lines, want 1 and the token leg's one WARN", n, w)
		}
		tick()
		if n, w := ts.calls.Load(), warnings(f.logs); n != 2 || w != 2 {
			t.Errorf("after the next tick: %d token cleanups and %d WARN lines, want 2 and 2: the leg retries", n, w)
		}
	})
}

// keySweepStore wraps a Store's retired-secret sweep: it records each
// call, can fail chosen calls, and can run a hook inside one.
type keySweepStore struct {
	account.Store
	fail   func(call int) bool
	inside func(ctx context.Context, call int)
	calls  []keySweepCall
	mu     sync.Mutex
}

// keySweepCall is one ClearRetiredAPIKeySecrets call as the store saw it.
type keySweepCall struct {
	now     time.Time
	limit   int
	cleared int
	failed  bool
}

func (s *keySweepStore) ClearRetiredAPIKeySecrets(ctx context.Context, now time.Time, limit int) (int, error) {
	s.mu.Lock()
	n := len(s.calls) + 1
	s.mu.Unlock()
	if s.inside != nil {
		s.inside(ctx, n)
	}
	call := keySweepCall{now: now, limit: limit}
	var cleared int
	var err error
	if s.fail != nil && s.fail(n) {
		err = errors.New("clear failed")
	} else {
		cleared, err = s.Store.ClearRetiredAPIKeySecrets(ctx, now, limit)
	}
	call.cleared, call.failed = cleared, err != nil
	s.mu.Lock()
	s.calls = append(s.calls, call)
	s.mu.Unlock()
	return cleared, err
}

func (s *keySweepStore) recorded() []keySweepCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// rotatedKeys stores n keys of userID in one Update, each holding a
// previous secret whose overlap ends at until, and returns their IDs.
func rotatedKeys(t *testing.T, f *fixture, userID int64, n int, until time.Time) []int64 {
	t.Helper()
	ids := make([]int64, n)
	err := f.mem.Update(t.Context(), func(tx account.Tx) error {
		for i := range ids {
			cur, err := access.GenerateAPIKey("")
			if err != nil {
				return err
			}
			prev, err := access.GenerateAPIKey("")
			if err != nil {
				return err
			}
			k := &access.Key{
				UserID: userID, KeyHash: cur.Hash, KeyPrefix: cur.DisplayPrefix, KeySuffix: cur.DisplaySuffix,
				Label: fmt.Sprintf("rotated %d", i), CreatedAt: until.Add(-48 * time.Hour), PreviousHash: prev.Hash, PreviousUntil: until,
			}
			if err := tx.CreateAPIKey(t.Context(), k); err != nil {
				return err
			}
			ids[i] = k.ID
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Update(keys): %v", err)
	}
	return ids
}

// previousHeld is how many of ids still hold a previous secret.
func previousHeld(t *testing.T, f *fixture, userID int64, ids []int64) int {
	t.Helper()
	n := 0
	for _, k := range keysOf(t, f.mem, userID) {
		if slices.Contains(ids, k.ID) && !k.PreviousHash.IsZero() {
			n++
		}
	}
	return n
}

func TestSweepClearsRetiredKeySecrets(t *testing.T) {
	const total = account.MaxSweepBatch*2 + 1
	setup := func(t *testing.T, ks *keySweepStore) (*fixture, int64) {
		t.Helper()
		f := newFixture(t, options{edit: func(c *account.Config) {
			withInterval(c)
			ks.Store = c.Store
			c.Store = ks
		}})
		return f, mustUser(t, f.mem, "alice", access.RoleUser).ID
	}
	t.Run("drains_in_one_tick", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ks := &keySweepStore{}
			f, alice := setup(t, ks)
			retired := rotatedKeys(t, f, alice, total, time.Now().Add(-time.Minute))
			live := rotatedKeys(t, f, alice, 1, time.Now().Add(48*time.Hour))
			tick()
			calls := ks.recorded()
			if len(calls) != 3 {
				t.Fatalf("clear calls in one tick = %d, want 3", len(calls))
			}
			for i, c := range calls {
				if c.limit != account.MaxSweepBatch || !c.now.Equal(calls[0].now) || c.failed {
					t.Errorf("call %d = %+v, want limit %d at the tick's one now", i, c, account.MaxSweepBatch)
				}
			}
			if n := previousHeld(t, f, alice, retired); n != 0 {
				t.Errorf("retired keys still holding a previous secret = %d, want 0", n)
			}
			if n := previousHeld(t, f, alice, live); n != 1 {
				t.Error("the sweep cleared a previous secret still in its overlap")
			}
			var reported []int64
			for _, rec := range f.logs.Records("account: sweep finished") {
				rec.Attrs(func(a slog.Attr) bool {
					if a.Key == "keys" {
						reported = append(reported, a.Value.Int64())
					}
					return true
				})
			}
			if len(reported) == 0 || reported[len(reported)-1] != total {
				t.Errorf("sweep finished reported keys %v, want the tick's line naming all %d", reported, total)
			}
		})
	})
	t.Run("failed_call_retried_next_tick", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var failNext atomic.Bool
			failNext.Store(true)
			ks := &keySweepStore{fail: func(int) bool { return failNext.Load() }}
			f, alice := setup(t, ks)
			retired := rotatedKeys(t, f, alice, 3, time.Now().Add(-time.Minute))
			tick()
			if calls := ks.recorded(); len(calls) != 1 || !calls[0].failed {
				t.Fatalf("calls in the failing tick = %+v, want one failed call", calls)
			}
			if n := f.logs.CountMsg("retired key-secret sweep failed"); n != 1 || warnings(f.logs) != 1 {
				t.Errorf("the failed call logged %d matching lines and %d WARN lines, want one WARN", n, warnings(f.logs))
			}
			failNext.Store(false)
			tick()
			if n := previousHeld(t, f, alice, retired); n != 0 {
				t.Errorf("retired keys still holding a previous secret after the retry = %d, want 0", n)
			}
		})
	})
	t.Run("shutdown_between_calls", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inside := make(chan struct{})
			ks := &keySweepStore{inside: func(ctx context.Context, call int) {
				if call == 1 {
					close(inside)
					<-ctx.Done()
				}
			}}
			f, alice := setup(t, ks)
			rotatedKeys(t, f, alice, total, time.Now().Add(-time.Minute))
			select {
			case <-inside:
			case <-time.After(time.Hour):
				t.Fatal("the first clear call never ran")
			}
			if err := f.svc.Shutdown(t.Context()); err != nil {
				t.Errorf("Shutdown during the leg = %v, want nil", err)
			}
			if calls := ks.recorded(); len(calls) != 1 {
				t.Errorf("clear calls = %d, want 1: the leg stops once ctx ends", len(calls))
			}
		})
	})
}

// sweepKey marks New's context, which the sweep keeps, so panicStore tells
// the sweep's calls from a request's.
type sweepKey struct{}

// panicStore panics with errExploded on the sweep's next sessionPanics
// CleanupExpiredSessions calls and updatePanics Update calls, and counts the
// sweep's calls on each leg.
type panicStore struct {
	account.Store
	sessionPanics, updatePanics              atomic.Int32
	sessions, tokens, keys, waiting, updates atomic.Int32
}

var errExploded = errors.New("store exploded")

func swept(ctx context.Context) bool { return ctx.Value(sweepKey{}) != nil }

// take reports whether this call panics, using up one of n.
func take(n *atomic.Int32) bool {
	for {
		left := n.Load()
		if left <= 0 {
			return false
		}
		if n.CompareAndSwap(left, left-1) {
			return true
		}
	}
}

func (s *panicStore) CleanupExpiredSessions(ctx context.Context, now time.Time, to access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	if swept(ctx) {
		s.sessions.Add(1)
		if take(&s.sessionPanics) {
			panic(errExploded)
		}
	}
	return s.Store.CleanupExpiredSessions(ctx, now, to, limit)
}

func (s *panicStore) CleanupExpiredOneTimeTokens(ctx context.Context, now time.Time) (int64, error) {
	if swept(ctx) {
		s.tokens.Add(1)
	}
	return s.Store.CleanupExpiredOneTimeTokens(ctx, now)
}

func (s *panicStore) ClearRetiredAPIKeySecrets(ctx context.Context, now time.Time, limit int) (int, error) {
	if swept(ctx) {
		s.keys.Add(1)
	}
	return s.Store.ClearRetiredAPIKeySecrets(ctx, now, limit)
}

func (s *panicStore) UsersWaiting(ctx context.Context, limit int) ([]access.User, error) {
	if swept(ctx) {
		s.waiting.Add(1)
	}
	return s.Store.UsersWaiting(ctx, limit)
}

func (s *panicStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	if swept(ctx) {
		s.updates.Add(1)
		if take(&s.updatePanics) {
			panic(errExploded)
		}
	}
	return s.Store.Update(ctx, fn)
}

// legs is the sweep's calls on each leg so far.
func (s *panicStore) legs() [5]int32 {
	return [5]int32{s.sessions.Load(), s.tokens.Load(), s.keys.Load(), s.waiting.Load(), s.updates.Load()}
}

// panicLogged checks rec holds exactly one ERROR, naming the panic by its
// type and a stack through frame, and never its value.
func panicLogged(t *testing.T, rec *capture.Recorder, frame string) {
	t.Helper()
	var errs []slog.Record
	for _, r := range rec.Records("") {
		if r.Level == slog.LevelError {
			errs = append(errs, r)
		}
	}
	if len(errs) != 1 {
		t.Fatalf("ERROR lines = %d, want 1 for the one panic", len(errs))
	}
	requirePanicNamed(t, &errs[0], "*errors.errorString", frame)
	if strings.Contains(recordText(errs[0]), errExploded.Error()) {
		t.Errorf("the ERROR %q holds the panic's value", errs[0].Message)
	}
}

// TestSweepSurvivesStorePanic: The Go Programming Language Specification,
// "Handling panics": a panic no deferred call recovers ends the program, so
// the sweep goroutine recovers one from the app's store, ends that pass and
// runs every leg on the next.
func TestSweepSurvivesStorePanic(t *testing.T) {
	const finished = "account: sweep finished"
	for _, tc := range []struct {
		name  string
		arm   func(*panicStore)
		frame string
	}{
		{"sessions_leg", func(s *panicStore) { s.sessionPanics.Store(1) }, "sweepSessions"},
		{"failure_leg_update", func(s *panicStore) { s.updatePanics.Store(1) }, "sweepFailures"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ps := &panicStore{}
				f := newFixture(t, options{ctx: context.WithValue(t.Context(), sweepKey{}, true), edit: func(c *account.Config) {
					withInterval(c)
					ps.Store = c.Store
					c.Store = ps
				}})
				tc.arm(ps)
				start := ps.legs()
				tick()
				panicLogged(t, f.logs, tc.frame)
				if n := f.logs.CountMsg(finished); n != 0 {
					t.Errorf("%q logged %d times on the pass that panicked, want 0: the panic ends the pass", finished, n)
				}
				if got := ps.legs(); got[3] != start[3] {
					t.Errorf("waiting-registration reads on the pass that panicked = %d, want none", got[3]-start[3])
				}
				before := ps.legs()
				tick()
				after := ps.legs()
				for i, leg := range []string{"session", "token", "key-secret", "waiting-registration", "Update"} {
					if after[i] == before[i] {
						t.Errorf("the %s leg made no call on the next pass, want every leg to run", leg)
					}
				}
				if n := f.logs.CountMsg(finished); n != 1 {
					t.Errorf("%q logged %d times after the next pass, want 1", finished, n)
				}
				if n := errorLogs(f.logs); n != 1 {
					t.Errorf("ERROR lines after the next pass = %d, want still 1", n)
				}
				if err := f.svc.Shutdown(t.Context()); err != nil {
					t.Errorf("Shutdown after a recovered panic = %v, want nil", err)
				}
			})
		})
	}
	t.Run("woken_failure_leg", func(t *testing.T) {
		t.Parallel()
		ps := &panicStore{}
		p := newPW(t, pwOptions{ctx: context.WithValue(t.Context(), sweepKey{}, true), edit: func(c *account.Config) {
			noTick(c)
			ps.Store = c.Store
			c.Store = ps
		}})
		ps.updatePanics.Store(1)
		const refilled = "account: failure-record sweep finished; untrusted allowance refilled"
		wake := func(name string) {
			t.Helper()
			account.LeaveAllowance(p.svc, 1)
			if _, err := p.login(t.Context(), clientAt(0), name, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("attempt taking the last slot = %v, want ErrInvalidCredentials", err)
			}
		}
		waitFor := func(what string, done func() bool) {
			t.Helper()
			deadline := time.Now().Add(time.Minute)
			for !done() {
				if time.Now().After(deadline) {
					t.Fatalf("%s within a minute", what)
				}
				time.Sleep(time.Millisecond)
			}
		}
		wake("flood")
		waitFor("the woken leg's panic logged no ERROR", func() bool { return errorLogs(p.logs) > 0 })
		panicLogged(t, p.logs, "sweepFailures")
		if n := logged(p.logs, slog.LevelInfo, refilled); n != 0 {
			t.Errorf("%q logged %d times after the panic, want 0", refilled, n)
		}
		wake("again")
		waitFor("the next wake refilled nothing", func() bool { return logged(p.logs, slog.LevelInfo, refilled) == 1 })
		if err := p.svc.Shutdown(t.Context()); err != nil {
			t.Errorf("Shutdown after a recovered panic = %v, want nil", err)
		}
		if n := errorLogs(p.logs); n != 1 {
			t.Errorf("ERROR lines = %d, want 1", n)
		}
	})
}
