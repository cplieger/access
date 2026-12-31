package account_test

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// policyFixture is a fixture under src's timeouts whose sweep runs on a
// ticker no test reaches, over store when it is set.
func policyFixture(t *testing.T, src *timeoutSource, store *faultStore) (*fixture, *access.User) {
	t.Helper()
	f := newFixture(t, options{timeouts: src.get, store: store, edit: func(c *account.Config) { c.CleanupInterval = 24 * time.Hour }})
	return f, mustUser(t, f.mem, "alice@home", adminRights)
}

// agedSession stores a session of u's that proved two factors, created age
// ago and last active idle ago with an idle cap of a week, and returns its token.
func agedSession(t *testing.T, f *fixture, u *access.User, age, idle time.Duration) masked.Secret {
	t.Helper()
	return cappedSession(t, f, u, &access.Session{CreatedAt: time.Now().Add(-age), LastActivity: time.Now().Add(-idle), IdleCap: 7 * 24 * time.Hour})
}

// cappedSession is agedSession with sess's times, caps and trust.
func cappedSession(t *testing.T, f *fixture, u *access.User, sess *access.Session) masked.Secret {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	sess.ID, sess.TokenHash, sess.UserID, sess.AuthMethod, sess.MultiFactor = newSessionID(t), hash, u.ID, access.MethodPassword, true
	sess.AuthTime = sess.CreatedAt
	if err := f.mem.CreateSession(t.Context(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return token
}

// verify authenticates token passively, so no activity write moves the
// session's idle clock.
func verify(t *testing.T, f *fixture, token masked.Secret) error {
	t.Helper()
	_, err := f.authenticate(access.Passive(t.Context()), token)
	return err
}

// storedOf is the session token names as the store holds it, if any.
func storedOf(t *testing.T, f *fixture, token masked.Secret) (*access.Session, bool) {
	t.Helper()
	sess, found, err := f.mem.SessionByHash(t.Context(), access.SessionHash(token.Reveal()))
	if err != nil {
		t.Fatalf("SessionByHash: %v", err)
	}
	return sess, found
}

// mustStored is the session token names as the store holds it, failing t
// when none is stored.
func mustStored(t *testing.T, f *fixture, token masked.Secret) *access.Session {
	t.Helper()
	sess, found := storedOf(t, f, token)
	if !found {
		t.Fatal("the session is not stored, want it")
	}
	return sess
}

// storedPolicy is the session policy record the store holds.
func storedPolicy(t *testing.T, f *fixture) (account.SessionPolicy, bool) {
	t.Helper()
	p, set, err := f.mem.SessionPolicy(t.Context())
	if err != nil {
		t.Fatalf("SessionPolicy: %v", err)
	}
	return p, set
}

// restarted is f's records as a new process opens them: a Store value, an
// Authenticator under src's timeouts and a Service of its own.
func restarted(t *testing.T, f *fixture, src *timeoutSource) *fixture {
	t.Helper()
	authn, err := access.New(f.mem, access.Config{TimeoutSource: src.get})
	if err != nil {
		t.Fatalf("access.New: %v", err)
	}
	cfg := f.cfg
	cfg.Store, cfg.Authenticator = &storeHandle{Store: cfg.Store}, authn
	svc, err := account.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("account.New after the restart: %v", err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	g := *f
	g.authn, g.svc, g.cfg = authn, svc, cfg
	return &g
}

// limitCase is a session live under the first timeouts and past the
// lowered ones, never under the raised ones.
type limitCase struct {
	name                   string
	age, idle              time.Duration
	first, lowered, raised access.SessionTimeouts
	trusted                bool
}

var limitCases = []limitCase{
	{
		name: "idle", age: 2 * time.Hour, idle: 2 * time.Hour,
		first:   access.SessionTimeouts{Idle: 24 * time.Hour, TrustedIdle: 48 * time.Hour},
		lowered: access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 48 * time.Hour},
		raised:  access.SessionTimeouts{Idle: 24 * time.Hour, TrustedIdle: 48 * time.Hour},
	},
	{
		name: "trusted", age: 100 * time.Hour, idle: 25 * time.Hour, trusted: true,
		first:   access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 48 * time.Hour},
		lowered: access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 24 * time.Hour},
		raised:  access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 48 * time.Hour},
	},
}

// TestLoweredThenRaisedStaysEnded: the standard's rule 2.4 and ASVS 5.0
// V7.4.1 (a session past its limit is ended and never used
// again). The verification that meets a lowered limit applies it in one
// write that deletes the session it expires and records the limit, so a
// raise back before any sweep finds nothing to revive.
func TestLoweredThenRaisedStaysEnded(t *testing.T) {
	t.Parallel()
	for _, tc := range limitCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := newTimeoutSource(tc.first.Idle, tc.first.TrustedIdle)
			f, u := policyFixture(t, src, nil)
			token := cappedSession(t, f, u, &access.Session{CreatedAt: time.Now().Add(-tc.age), LastActivity: time.Now().Add(-tc.idle), TrustedDevice: tc.trusted})
			if err := verify(t, f, token); err != nil {
				t.Fatalf("the session under %+v = %v, want it", tc.first, err)
			}
			src.set(tc.lowered.Idle, tc.lowered.TrustedIdle)
			if err := verify(t, f, token); !errors.Is(err, access.ErrUnauthenticated) {
				t.Fatalf("the session under the lowered %+v = %v, want a refusal", tc.lowered, err)
			}
			if _, found := storedOf(t, f, token); found {
				t.Error("the session the lowered limit expired is still stored after the verification that applied it")
			}
			if p, set := storedPolicy(t, f); !set || p.Timeouts != tc.lowered {
				t.Errorf("the stored policy = %+v (set %v), want the lowered %+v", p, set, tc.lowered)
			}
			src.set(tc.raised.Idle, tc.raised.TrustedIdle)
			if err := verify(t, f, token); !errors.Is(err, access.ErrSessionNotFound) {
				t.Errorf("the session after the raise = %v, want ErrSessionNotFound", err)
			}
			if got := f.authn.Timeouts(); got != tc.raised {
				t.Errorf("Timeouts() after the raise = %+v, want %+v", got, tc.raised)
			}
		})
	}
	t.Run("caps_at_creation", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			after   time.Duration // the session's age, never used since
			trusted bool
			admit   bool
		}{
			{name: "raised", after: 90 * time.Minute},
			{name: "within", after: 30 * time.Minute, admit: true},
			{name: "trusted_raised", after: 25 * time.Hour, trusted: true},
			{name: "trusted_within", after: 23 * time.Hour, trusted: true, admit: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				src := newTimeoutSource(time.Hour, 24*time.Hour)
				p := newPW(t, pwOptions{timeouts: src.get})
				passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
				c := localClient
				c.TrustedDevice = tc.trusted
				in, err := p.login(t.Context(), c, "alice@home", goodPassword)
				if err != nil {
					t.Fatalf("PasswordLogin = %v", err)
				}
				src.set(2*time.Hour, 48*time.Hour)
				if _, err := p.login(t.Context(), localClient, "alice@home", goodPassword); err != nil {
					t.Fatalf("PasswordLogin after the raise = %v", err)
				}
				s := storedSession(t, p.mem, in.User.ID, in.Session.ID)
				err = access.ValidateSession(&s, p.authn.Timeouts(), s.CreatedAt.Add(tc.after))
				switch {
				case tc.admit && err != nil:
					t.Errorf("ValidateSession %v after creation under the raised timeouts = %v, want the session", tc.after, err)
				case !tc.admit && !errors.Is(err, access.ErrSessionExpired):
					t.Errorf("ValidateSession %v after creation under the raised timeouts = %v, want ErrSessionExpired", tc.after, err)
				}
			})
		}
	})
}

// TestCutThenRestoredTrustedLimit: the standard's rule 2.4. A cut limit
// lowers a live session's own cap in the write that applies it, so restoring
// the limit leaves that session ending as the cut said.
func TestCutThenRestoredTrustedLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := newTimeoutSource(24*time.Hour, 24*time.Hour)
		f, u := policyFixture(t, src, nil)
		token := cappedSession(t, f, u, &access.Session{CreatedAt: time.Now().Add(-30 * time.Minute), LastActivity: time.Now().Add(-time.Minute), TrustedDevice: true})
		src.set(24*time.Hour, time.Hour)
		if err := verify(t, f, token); err != nil {
			t.Fatalf("the session under a 1h limit = %v, want it", err)
		}
		if sess := mustStored(t, f, token); sess.IdleCap != time.Hour {
			t.Errorf("the session's IdleCap after the cut = %v, want 1h", sess.IdleCap)
		}
		src.set(24*time.Hour, 24*time.Hour)
		if err := verify(t, f, token); err != nil {
			t.Fatalf("the session after the restore = %v, want it", err)
		}
		time.Sleep(61 * time.Minute)
		if err := verify(t, f, token); !errors.Is(err, access.ErrUnauthenticated) {
			t.Errorf("the session 61 minutes old after a 1h cut and its restore = %v, want a refusal", err)
		}
	})
}

// TestRestartAppliesTheStoredTransition: the standard's rule 2.4 and ASVS
// 5.0 V7.4.1. A process that starts reads the policy the store records and
// applies the configured one against it, so a lowering configured while
// the app was down ends the sessions it expires before New returns, and a
// raise configured then reaches no session the stored policy capped.
func TestRestartAppliesTheStoredTransition(t *testing.T) {
	t.Parallel()
	t.Run("lowered_while_down", func(t *testing.T) {
		t.Parallel()
		src := newTimeoutSource(time.Hour, 24*time.Hour)
		a, u := policyFixture(t, src, nil)
		mustOwner(t, a.mem, "root@home")
		token := agedSession(t, a, u, 40*time.Minute, 40*time.Minute)
		if err := a.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		src.set(30*time.Minute, 24*time.Hour)
		b := restarted(t, a, src)
		if _, found := storedOf(t, b, token); found {
			t.Error("the session the lowered limit expired is stored after New, want it deleted by New's write")
		}
		src.set(time.Hour, 24*time.Hour)
		if err := verify(t, b, token); !errors.Is(err, access.ErrSessionNotFound) {
			t.Errorf("the session after the raise = %v, want ErrSessionNotFound", err)
		}
		if p, set := storedPolicy(t, b); !set || p.Timeouts.Idle != time.Hour {
			t.Errorf("the stored policy after the raise = %+v (set %v), want the 1h idle limit", p, set)
		}
	})
	t.Run("raised_while_down", func(t *testing.T) {
		t.Parallel()
		src := newTimeoutSource(30*time.Minute, 24*time.Hour)
		a, u := policyFixture(t, src, nil)
		mustOwner(t, a.mem, "root@home")
		token := cappedSession(t, a, u, &access.Session{CreatedAt: time.Now().Add(-40 * time.Minute), LastActivity: time.Now().Add(-20 * time.Minute), IdleCap: 30 * time.Minute})
		if err := a.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		src.set(time.Hour, 24*time.Hour)
		b := restarted(t, a, src)
		if sess := mustStored(t, b, token); sess.IdleCap != 30*time.Minute {
			t.Errorf("the session's IdleCap after a raise across the restart = %v, want the 30m it was capped at", sess.IdleCap)
		}
		if p, set := storedPolicy(t, b); !set || p.Timeouts.Idle != time.Hour {
			t.Errorf("the stored policy after the restart = %+v (set %v), want the 1h idle limit", p, set)
		}
	})
}

// TestFirstStartCapsStoredSessions: the standard's rule 2.4. The first
// start over a store that records no policy caps every stored session at
// the timeouts in force and ends the sessions they expire, so no session
// an earlier release stored follows a later raise.
func TestFirstStartCapsStoredSessions(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	seed := &fixture{mem: fs.mem}
	u := mustOwner(t, fs.mem, "alice@home")
	live := cappedSession(t, seed, u, &access.Session{CreatedAt: time.Now().Add(-10 * time.Minute), LastActivity: time.Now().Add(-10 * time.Minute)})
	trusted := cappedSession(t, seed, u, &access.Session{CreatedAt: time.Now().Add(-90 * time.Hour), LastActivity: time.Now().Add(-10 * time.Hour), TrustedDevice: true})
	expired := cappedSession(t, seed, u, &access.Session{CreatedAt: time.Now().Add(-2 * time.Hour), LastActivity: time.Now().Add(-2 * time.Hour)})
	src := newTimeoutSource(time.Hour, 24*time.Hour)
	f := newFixture(t, options{timeouts: src.get, store: fs, edit: func(c *account.Config) { c.CleanupInterval = 24 * time.Hour }})
	if _, found := storedOf(t, f, expired); found {
		t.Error("the session past the idle limit is stored after the first start, want it deleted")
	}
	for limit, token := range map[time.Duration]masked.Secret{time.Hour: live, 24 * time.Hour: trusted} {
		if sess := mustStored(t, f, token); sess.IdleCap != limit || sess.AbsoluteCap != 0 {
			t.Errorf("a live session's caps after the first start = %v and %v, want %v and none", sess.IdleCap, sess.AbsoluteCap, limit)
		}
	}
	if p, set := storedPolicy(t, f); !set || p.Timeouts != (access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 24 * time.Hour}) {
		t.Errorf("the stored policy after the first start = %+v (set %v), want 1h and 24h", p, set)
	}
}

// TestPolicyWriteFailureKeepsTheApplied: the standard's rule 2.4. A
// lowered limit whose write fails is not in force: every verification
// keeps the stored limits, one WARN names the error class, and the next
// verification retries.
func TestPolicyWriteFailureKeepsTheApplied(t *testing.T) {
	t.Parallel()
	src := newTimeoutSource(time.Hour, 24*time.Hour)
	fs := newFaultStore()
	f, u := policyFixture(t, src, fs)
	token := agedSession(t, f, u, 40*time.Minute, 40*time.Minute)
	src.set(30*time.Minute, 24*time.Hour)
	fs.failCall("SetSessionPolicy")
	if err := verify(t, f, token); err != nil {
		t.Errorf("the session while the lowering's write fails = %v, want it under the stored 1h limit", err)
	}
	if p, _ := storedPolicy(t, f); p.Timeouts.Idle != time.Hour {
		t.Errorf("the stored policy after the failed write = %+v, want the 1h idle limit", p)
	}
	if got := f.authn.Timeouts(); got.Idle != time.Hour {
		t.Errorf("Timeouts() after the failed write = %+v, want the 1h idle limit", got)
	}
	warned := 0
	for _, r := range f.logs.Records("access.session.policy_waits") {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "error_type" {
				warned++
			}
			return true
		})
	}
	if warned != 1 {
		t.Errorf("WARNs naming error_type = %d, want 1", warned)
	}
	if err := verify(t, f, token); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("the session at the retry = %v, want a refusal under the 30m limit", err)
	}
	if _, found := storedOf(t, f, token); found {
		t.Error("the session the retry's write expired is still stored")
	}
}

// TestSignInTakesTheConfiguredLimit: the standard's rule 2.4 (the limit set
// is the one a session gets). A sign-in applies a changed limit before it
// writes, so the new session's caps are the configured limits, lowered or
// raised.
func TestSignInTakesTheConfiguredLimit(t *testing.T) {
	t.Parallel()
	src := newTimeoutSource(24*time.Hour, 48*time.Hour)
	p := newPW(t, pwOptions{timeouts: src.get})
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	for _, ts := range []access.SessionTimeouts{{Idle: time.Hour, TrustedIdle: 48 * time.Hour}, {Idle: 24 * time.Hour, TrustedIdle: 48 * time.Hour}} {
		src.set(ts.Idle, ts.TrustedIdle)
		for trusted, limit := range map[bool]time.Duration{false: ts.Idle, true: ts.TrustedIdle} {
			c := localClient
			c.TrustedDevice = trusted
			in, err := p.login(t.Context(), c, "alice@home", goodPassword)
			if err != nil {
				t.Fatalf("PasswordLogin = %v", err)
			}
			if got := storedSession(t, p.mem, in.User.ID, in.Session.ID); got.TrustedDevice != trusted || got.IdleCap != limit || got.AbsoluteCap != 0 {
				t.Errorf("the new session under %+v: trusted %t, caps %v and %v; want %t, %v and none", ts, got.TrustedDevice, got.IdleCap, got.AbsoluteCap, trusted, limit)
			}
		}
	}
}

// TestVerificationDuringApplyKeepsTheApplied: the standard's rule 2.4.
// While one verification's write applies a lowered limit, every other
// verification, and Timeouts, keeps the stored limits, never the configured
// ones, until that write commits.
func TestVerificationDuringApplyKeepsTheApplied(t *testing.T) {
	t.Parallel()
	src := newTimeoutSource(time.Hour, 24*time.Hour)
	fs := newFaultStore()
	f, u := policyFixture(t, src, fs)
	token := agedSession(t, f, u, 40*time.Minute, 40*time.Minute)
	src.set(30*time.Minute, 24*time.Hour)
	entered, release := fs.holdUpdate()
	first := make(chan error, 1)
	go func() { first <- verify(t, f, token) }()
	select {
	case <-entered:
	case err := <-first:
		release()
		t.Fatalf("the verification after the lowering = %v without writing the policy first", err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := verify(t, f, token); err != nil {
				t.Errorf("a verification during the write = %v, want the session under the stored 1h limit", err)
			}
			if got := f.authn.Timeouts(); got.Idle != time.Hour {
				t.Errorf("Timeouts() during the write = %+v, want the 1h idle limit", got)
			}
		})
	}
	wg.Wait()
	release()
	if err := <-first; !errors.Is(err, access.ErrSessionNotFound) {
		t.Errorf("the verification that applied the lowering = %v, want ErrSessionNotFound", err)
	}
	if got := f.authn.Timeouts(); got.Idle != 30*time.Minute {
		t.Errorf("Timeouts() after the write = %+v, want the 30m idle limit", got)
	}
}
