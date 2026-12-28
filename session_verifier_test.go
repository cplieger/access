package access

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/sessionrule"
)

// sessionT0 is the fixed instant the clocked session tests start from.
var sessionT0 = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

// clockedSession stores an enabled user and s for it (signed in by password
// unless s names a method), builds an Authenticator over the store with cfg
// on a test clock set to sessionT0, and returns them with the session's
// cookie value.
func clockedSession(t *testing.T, s *Session, cfg Config) (*Authenticator, *recordingStore, *testClock, string) {
	t.Helper()
	store := newRecordingStore()
	user := &User{Username: "alice", Rights: userRights, Enabled: true}
	if err := store.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	plaintext, hash := GenerateSessionToken()
	s.TokenHash, s.UserID = hash, user.ID
	if s.AuthMethod == "" {
		s.AuthMethod = MethodPassword
	}
	if err := store.CreateSession(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	a := mustAuthenticator(t, store, cfg)
	clock := &testClock{at: sessionT0}
	setVerifierClock(a, clock)
	return a, store, clock, plaintext.Reveal()
}

func sessionRequest(ctx context.Context, token string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://app.example/", nil)
	return withSession(r, token)
}

// TestSessionVerifierRefusals pins each refusal of a presented session
// cookie: the sentinel a client sees, and the audit reason it carries.
func TestSessionVerifierRefusals(t *testing.T) {
	t.Parallel()
	live := Session{ID: "s", CreatedAt: sessionT0, LastActivity: sessionT0}
	for _, tt := range []struct {
		want     error
		session  Session
		name     string
		token    string
		reason   string
		disabled bool
	}{
		{name: "unknown cookie", token: "no-such-session", want: ErrSessionNotFound, reason: failreason.SessionUnknown, session: live},
		{
			name: "past idle", want: ErrSessionExpired, reason: failreason.SessionExpired,
			session: Session{ID: "s", CreatedAt: sessionT0.Add(-2 * time.Hour), LastActivity: sessionT0.Add(-DefaultIdleTimeout - time.Nanosecond)},
		},
		{
			name: "past its fixed end", want: ErrSessionExpired, reason: failreason.SessionExpired,
			session: Session{ID: "s", CreatedAt: sessionT0.Add(-24*time.Hour - time.Nanosecond), LastActivity: sessionT0, AbsoluteCap: 24 * time.Hour},
		},
		{
			name: "past a trusted device's idle", want: ErrSessionExpired, reason: failreason.SessionExpired,
			session: Session{ID: "s", CreatedAt: sessionT0.Add(-30 * 24 * time.Hour), LastActivity: sessionT0.Add(-DefaultTrustedIdleTimeout - time.Nanosecond), TrustedDevice: true},
		},
		{name: "user disabled", want: ErrSessionNotFound, reason: failreason.AccountDisabled, session: live, disabled: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, store, _, token := clockedSession(t, &tt.session, Config{})
			if tt.token != "" {
				token = tt.token
			}
			if tt.disabled {
				store.users = map[int64]userAnswer{tt.session.UserID: {user: &User{ID: tt.session.UserID}, found: true}}
			}
			p, err := a.Authenticate(sessionRequest(t.Context(), token))
			if !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, tt.want) || !isZeroPrincipal(p) {
				t.Errorf("Authenticate = (%+v, %v), want ErrUnauthenticated wrapping %v", p, err, tt.want)
			}
			if got := failreason.Of(err); got != tt.reason {
				t.Errorf("reason = %q, want %q", got, tt.reason)
			}
			if e, ok := ErrorFor(err); !ok || e.Code != CodeSessionExpired || e.Reason != "" {
				t.Errorf("ErrorFor = (%+v, %v), want auth_session_expired with no reason", e, ok)
			}
			if n := store.activities.Load(); n != 0 {
				t.Errorf("store saw %d activity writes, want 0", n)
			}
		})
	}
}

// TestSessionAheadOfClockVerifies pins that a session whose stored times lie
// after the verifier's clock lives exactly as long as SessionDeadlines says.
func TestSessionAheadOfClockVerifies(t *testing.T) {
	t.Parallel()
	week := 7 * 24 * time.Hour
	ahead := sessionT0.Add(2 * time.Minute)
	a, store, clock, token := clockedSession(t, &Session{ID: "s", CreatedAt: ahead, LastActivity: ahead}, Config{IdleTimeout: week, TrustedIdleTimeout: week})
	stored, _, _ := store.SessionByHash(t.Context(), SessionHash(token))
	wantIdle, wantAbsolute := SessionDeadlines(stored, a.Timeouts())

	if err := ValidateSession(stored, a.Timeouts(), sessionT0); err != nil {
		t.Fatalf("ValidateSession at the clock error = %v, want nil", err)
	}
	p, err := a.Authenticate(sessionRequest(Passive(t.Context()), token))
	if err != nil || !p.IsSession() {
		t.Fatalf("Authenticate = (%+v, %v), want the session principal", p, err)
	}
	if !p.IdleDeadline.Equal(wantIdle) || !p.AbsoluteDeadline.Equal(wantAbsolute) {
		t.Errorf("deadlines = (%v, %v), want SessionDeadlines' (%v, %v)", p.IdleDeadline, p.AbsoluteDeadline, wantIdle, wantAbsolute)
	}
	if _, err := a.Recheck(t.Context(), p); err != nil {
		t.Errorf("Recheck error = %v, want nil", err)
	}

	clock.Set(wantIdle.Add(time.Nanosecond))
	if _, err := a.Authenticate(sessionRequest(t.Context(), token)); !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrSessionExpired) {
		t.Errorf("Authenticate 1 ns past the idle deadline error = %v, want ErrUnauthenticated wrapping ErrSessionExpired", err)
	}
	if _, err := a.Recheck(t.Context(), p); !errors.Is(err, ErrSessionExpired) {
		t.Errorf("Recheck 1 ns past the idle deadline error = %v, want ErrSessionExpired", err)
	}
}

func TestSessionStoreErrorIs503(t *testing.T) {
	t.Parallel()
	down := errors.New("db down")
	for _, tt := range []struct {
		fail func(*recordingStore)
		name string
	}{
		{name: "session lookup", fail: func(s *recordingStore) { s.sessErr = down }},
		{name: "user lookup", fail: func(s *recordingStore) { s.userErr = down }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newChainFixture(t)
			tt.fail(f.store)
			var calls atomic.Int32
			a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{calls: &calls}})
			_, err := a.Authenticate(withSession(bearerRequest(""), f.session))
			if !errors.Is(err, ErrAuthBackend) || !errors.Is(err, down) || errors.Is(err, ErrUnauthenticated) {
				t.Errorf("Authenticate error = %v, want ErrAuthBackend wrapping the store's error", err)
			}
			if n := calls.Load(); n != 0 {
				t.Errorf("custom verifier called %d times after the outage, want 0 (the chain stops)", n)
			}
			if e, ok := ErrorFor(err); !ok || e.Status != http.StatusServiceUnavailable || e.RetryAfter != 5*time.Second {
				t.Errorf("ErrorFor = %+v, %t, want 503 with RetryAfter 5s", e, ok)
			}
		})
	}
}

func TestSessionActivityWrite(t *testing.T) {
	t.Parallel()
	client := netip.MustParseAddr("192.0.2.7")
	a, store, clock, token := clockedSession(t, &Session{ID: "s", CreatedAt: sessionT0, LastActivity: sessionT0}, Config{ClientAddr: func(*http.Request) ClientAddr { return ClientAddr{Peer: client, Direct: true, Secure: true} }})
	now := sessionT0.Add(10 * time.Minute)
	clock.Set(now)
	p, err := a.Authenticate(sessionRequest(t.Context(), token))
	if err != nil {
		t.Fatalf("Authenticate error = %v", err)
	}
	stored, _, _ := store.SessionByHash(t.Context(), SessionHash(token))
	if !stored.LastActivity.Equal(now) || stored.LastIP != client.String() {
		t.Errorf("stored activity = (%v, %q), want (%v, %q)", stored.LastActivity, stored.LastIP, now, client)
	}
	if want := now.Add(DefaultIdleTimeout); !p.IdleDeadline.Equal(want) {
		t.Errorf("IdleDeadline = %v, want %v, from the activity just written", p.IdleDeadline, want)
	}
}

func TestSessionActivityFailureWarns(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	f.store.writeFails.Store(1)
	logger, h := capture.New()
	a := mustAuthenticator(t, f.store, Config{Logger: logger})
	p, err := a.Authenticate(withSession(bearerRequest(""), f.session))
	if err != nil || !p.IsSession() {
		t.Fatalf("Authenticate = (%+v, %v), want the session principal despite the failed write", p, err)
	}
	if n := h.CountMsg("session activity update failed"); n != 1 {
		t.Errorf("logged %d activity-update warnings, want 1", n)
	}
}

func TestDuplicateSessionCookie(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	a := mustAuthenticator(t, f.store, Config{})
	twice := func(r *http.Request) *http.Request { return withSession(withSession(r, f.session), f.session) }

	_, err := a.Authenticate(twice(bearerRequest("")))
	if !errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionExpired) {
		t.Errorf("Authenticate(two session cookies) error = %v, want bare ErrUnauthenticated", err)
	}
	if n := f.store.sessReads.Load(); n != 0 {
		t.Errorf("store saw %d session reads, want 0 (two cookies are not the verifier's credential)", n)
	}
}

// TestSessionCapsEnforced pins that a session's own IdleCap and AbsoluteCap
// bound its life and its principal's deadlines under far longer timeouts.
func TestSessionCapsEnforced(t *testing.T) {
	t.Parallel()
	week := 7 * 24 * time.Hour
	cfg := Config{IdleTimeout: week, TrustedIdleTimeout: week}
	for _, tt := range []struct {
		name         string
		lastActivity time.Time
		expires      time.Time
	}{
		{name: "idle cap", lastActivity: sessionT0, expires: sessionT0.Add(30 * time.Minute)},
		{name: "absolute cap", lastActivity: sessionT0.Add(12*time.Hour - 10*time.Minute), expires: sessionT0.Add(12 * time.Hour)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, store, clock, token := clockedSession(t, &Session{
				ID: "c", CreatedAt: sessionT0, LastActivity: tt.lastActivity,
				IdleCap: 30 * time.Minute, AbsoluteCap: 12 * time.Hour,
			}, cfg)
			wantIdle, wantAbsolute := tt.lastActivity.Add(30*time.Minute), sessionT0.Add(12*time.Hour)

			clock.Set(tt.expires)
			p, err := a.Authenticate(sessionRequest(Passive(t.Context()), token))
			if err != nil {
				t.Fatalf("Authenticate at the deadline error = %v, want the session", err)
			}
			if !p.IdleDeadline.Equal(wantIdle) || !p.AbsoluteDeadline.Equal(wantAbsolute) {
				t.Errorf("deadlines = (%v, %v), want the capped (%v, %v)", p.IdleDeadline, p.AbsoluteDeadline, wantIdle, wantAbsolute)
			}
			q, err := a.Recheck(t.Context(), p)
			if err != nil || !q.IdleDeadline.Equal(wantIdle) || !q.AbsoluteDeadline.Equal(wantAbsolute) {
				t.Errorf("Recheck = (%v, %v, %v), want the capped (%v, %v)", q.IdleDeadline, q.AbsoluteDeadline, err, wantIdle, wantAbsolute)
			}

			clock.Set(tt.expires.Add(time.Nanosecond))
			if _, err := a.Authenticate(sessionRequest(t.Context(), token)); !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrSessionExpired) {
				t.Errorf("Authenticate 1 ns past the cap error = %v, want ErrUnauthenticated wrapping ErrSessionExpired", err)
			}
			if _, err := a.Recheck(t.Context(), p); !errors.Is(err, ErrSessionExpired) {
				t.Errorf("Recheck 1 ns past the cap error = %v, want ErrSessionExpired", err)
			}
			if n := store.activities.Load(); n != 0 {
				t.Errorf("store saw %d activity writes, want 0", n)
			}
		})
	}
}

// looseSessionStore answers every SessionByHash, while loose is set, with
// the session stored under other: a store doing a prefix or collated
// lookup that matched another row.
type looseSessionStore struct {
	*recordingStore
	other Hash
	loose atomic.Bool
}

func (s *looseSessionStore) SessionByHash(ctx context.Context, h Hash) (*Session, bool, error) {
	if s.loose.Load() {
		return s.recordingStore.SessionByHash(ctx, s.other)
	}
	return s.recordingStore.SessionByHash(ctx, h)
}

func (s *looseSessionStore) SessionByID(ctx context.Context, ref SessionRef) (*Session, bool, error) {
	if s.loose.Load() {
		return s.recordingStore.SessionByHash(ctx, s.other)
	}
	return s.recordingStore.SessionByID(ctx, ref)
}

// TestSessionVerifierRechecksHash: account store contract rules 4 and 20,
// a session hash is unique and reads back as written, so a row answered for
// a hash that it does not hold is no session of that cookie.
func TestSessionVerifierRechecksHash(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		stored   bool // the presented token is a stored session of its own
		recheck  bool // the loose answer reaches Recheck, not Authenticate
		otherIsB bool // the row answered belongs to another user
	}{
		{name: "unknown_token_answered_with_another_users_row", otherIsB: true},
		{name: "unknown_token_answered_with_the_same_users_row"},
		{name: "stored_token_answered_with_another_users_row", stored: true, otherIsB: true},
		{name: "recheck_answered_with_another_users_row", stored: true, recheck: true, otherIsB: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			base := newRecordingStore()
			alice := &User{Username: "alice", Rights: userRights, Enabled: true}
			bob := &User{Username: "bob", Rights: adminRights, Enabled: true}
			for _, u := range []*User{alice, bob} {
				if err := base.CreateUser(ctx, u); err != nil {
					t.Fatal(err)
				}
			}
			owner := alice
			if tt.otherIsB {
				owner = bob
			}
			_, otherHash := GenerateSessionToken()
			other := &Session{
				ID: "other", UserID: owner.ID, TokenHash: otherHash, AuthMethod: MethodPassword,
				CreatedAt: sessionT0, LastActivity: sessionT0.Add(-time.Hour / 2), AuthTime: sessionT0,
			}
			if err := base.CreateSession(ctx, other); err != nil {
				t.Fatal(err)
			}
			presented, presentedHash := GenerateSessionToken()
			if tt.stored {
				own := &Session{
					ID: "own", UserID: alice.ID, TokenHash: presentedHash, AuthMethod: MethodPassword,
					CreatedAt: sessionT0, LastActivity: sessionT0.Add(-time.Hour / 2),
				}
				if err := base.CreateSession(ctx, own); err != nil {
					t.Fatal(err)
				}
			}
			store := &looseSessionStore{recordingStore: base, other: otherHash}
			a := mustAuthenticator(t, store, Config{})
			setVerifierClock(a, &testClock{at: sessionT0})

			var (
				p   Principal
				err error
			)
			if tt.recheck {
				granted, gErr := a.Authenticate(sessionRequest(ctx, presented.Reveal()))
				if gErr != nil || granted.SessionID != "own" {
					t.Fatalf("Authenticate before the loose answer = (%+v, %v), want session own", granted, gErr)
				}
				writes := base.writes()
				store.loose.Store(true)
				p, err = a.Recheck(ctx, granted)
				if n := base.writes(); n != writes {
					t.Errorf("Recheck wrote %d times, want none", n-writes)
				}
			} else {
				store.loose.Store(true)
				p, err = a.Authenticate(sessionRequest(ctx, presented.Reveal()))
				if n := base.writes(); n != 0 {
					t.Errorf("store saw %d writes, want 0", n)
				}
			}
			if !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrSessionNotFound) || !isZeroPrincipal(p) {
				t.Fatalf("got (%+v, %v), want ErrUnauthenticated wrapping ErrSessionNotFound and no principal", p, err)
			}
			if got := failreason.Of(err); got != failreason.SessionUnknown {
				t.Errorf("reason = %q, want %q", got, failreason.SessionUnknown)
			}
			stored, _, _ := base.SessionByHash(ctx, otherHash)
			if !stored.LastActivity.Equal(other.LastActivity) {
				t.Errorf("the other row's LastActivity = %v, want %v unchanged", stored.LastActivity, other.LastActivity)
			}
		})
	}
}

// TestSecondFactorRuleRefusesWeakSession: the standard's rule 1.4 and NIST
// SP 800-63B-4 sec. 2.2.3 (a session keeps the assurance of the
// authentication that made it). While the installed rule holds, a session
// whose sign-in proved no second factor is refused as expired, before any
// activity write, by Authenticate and by Recheck; one that proved two, and
// every session with the rule off or none installed, verifies.
func TestSecondFactorRuleRefusesWeakSession(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                                  string
		install, required, multiFactor, admit bool
	}{
		{name: "weak_under_the_rule", install: true, required: true},
		{name: "proven_under_the_rule", install: true, required: true, multiFactor: true, admit: true},
		{name: "weak_rule_off", install: true, admit: true},
		{name: "weak_no_rule_installed", admit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, store, clock, token := clockedSession(t, &Session{ID: "s", CreatedAt: sessionT0, LastActivity: sessionT0, MultiFactor: tc.multiFactor}, Config{})
			var required atomic.Bool
			if tc.install {
				src := &fixedSource{ts: a.Timeouts(), required: &required}
				sessionrule.Install(a, src.Verify, src.Applied)
			}
			p, err := a.Authenticate(sessionRequest(t.Context(), token))
			if err != nil {
				t.Fatalf("Authenticate before the rule holds = %v", err)
			}
			required.Store(tc.required)
			clock.Set(sessionT0.Add(10 * time.Minute))
			writes := store.activities.Load()
			_, authErr := a.Authenticate(sessionRequest(t.Context(), token))
			_, recheckErr := a.Recheck(t.Context(), p)
			for name, err := range map[string]error{"Authenticate": authErr, "Recheck": recheckErr} {
				switch {
				case tc.admit && err != nil:
					t.Errorf("%s = %v, want the session", name, err)
				case !tc.admit && (!errors.Is(err, ErrSessionExpired) || failreason.Of(err) != failreason.SecondFactorRule):
					t.Errorf("%s = %v (reason %q), want ErrSessionExpired with reason second_factor_rule", name, err, failreason.Of(err))
				}
			}
			if got := store.activities.Load() - writes; !tc.admit && got != 0 {
				t.Errorf("the refused request wrote activity %d times, want none", got)
			}
		})
	}
}

// TestSessionRuleInstallRefusesAnotherValue: the hook takes only an
// *Authenticator, so a wiring that hands it anything else fails at once
// rather than leaving the rule uninstalled.
func TestSessionRuleInstallRefusesAnotherValue(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("Install of a value that is no *Authenticator returned, want a panic")
		}
	}()
	src := &fixedSource{}
	sessionrule.Install(struct{}{}, src.Verify, src.Applied)
}

// fixedSource is an installed policy of ts, its rule whatever required
// holds; it applies nothing.
type fixedSource struct {
	required *atomic.Bool
	ts       SessionTimeouts
	verified atomic.Int64
}

func (s *fixedSource) Verify(context.Context) sessionrule.Policy {
	s.verified.Add(1)
	return s.Applied()
}

func (s *fixedSource) Applied() sessionrule.Policy {
	return sessionrule.Policy{Idle: s.ts.Idle, TrustedIdle: s.ts.TrustedIdle, SecondFactor: s.required != nil && s.required.Load()}
}

// TestInstalledPolicyGovernsVerification: the standard's rule 2.4 (a
// session is verified under the limits the app applied). Once a policy is
// installed, every verification runs under its timeouts, not the
// configured ones, and Timeouts answers them.
func TestInstalledPolicyGovernsVerification(t *testing.T) {
	t.Parallel()
	a, _, clock, token := clockedSession(t, &Session{ID: "s", CreatedAt: sessionT0, LastActivity: sessionT0, MultiFactor: true}, Config{})
	src := &fixedSource{ts: SessionTimeouts{Idle: 10 * time.Minute, TrustedIdle: time.Hour}}
	sessionrule.Install(a, src.Verify, src.Applied)
	if got := a.Timeouts(); got != src.ts {
		t.Errorf("Timeouts() = %+v, want the installed %+v", got, src.ts)
	}
	clock.Set(sessionT0.Add(11 * time.Minute))
	if _, err := a.Authenticate(sessionRequest(t.Context(), token)); !errors.Is(err, ErrSessionExpired) {
		t.Errorf("Authenticate 11 minutes idle under an installed 10-minute idle limit = %v, want ErrSessionExpired", err)
	}
	if n := src.verified.Load(); n != 1 {
		t.Errorf("Verify calls for one verification = %d, want 1", n)
	}
}
