package access

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access/internal/capture"
)

// A use the app reports counts as the person's own: the session goes on past
// the limit it would have met, with about one write a minute and no change of
// its sign-in times.
func TestKeepAlive(t *testing.T) {
	t.Parallel()
	logger, logs := capture.New()
	a, store, clock, token := clockedSession(t, &Session{ID: "s", CreatedAt: sessionT0, LastActivity: sessionT0, AuthTime: sessionT0}, Config{Logger: logger})
	p := mustAuthenticate(t, a, sessionRequest(Passive(t.Context()), token))
	const step, film = 20 * time.Second, 3 * time.Hour
	for at := step; at <= film; at += step {
		clock.Set(sessionT0.Add(at))
		if err := a.KeepAlive(Passive(t.Context()), p, "film"); err != nil {
			t.Fatalf("KeepAlive %v into the film = %v", at, err)
		}
	}
	if n := store.activities.Load(); n != int32(film/time.Minute) {
		t.Errorf("activity writes = %d, want one a minute, %d", n, film/time.Minute)
	}
	q := mustAuthenticate(t, a, sessionRequest(Passive(t.Context()), token))
	if !q.IdleDeadline.Equal(sessionT0.Add(film+DefaultIdleTimeout)) || !q.AuthTime.Equal(p.AuthTime) || !q.StepUpTime.IsZero() {
		t.Errorf("after the film: idle deadline %v, AuthTime %v, StepUpTime %v; want %v and the sign-in times unchanged", q.IdleDeadline, q.AuthTime, q.StepUpTime, sessionT0.Add(film+DefaultIdleTimeout))
	}
	if n := len(logs.Records("access.session.kept_alive")); n != int(film/time.Minute) {
		t.Errorf("%d debug lines, want one for each write", n)
	}
	clock.Set(sessionT0.Add(film + DefaultIdleTimeout + time.Nanosecond))
	if err := a.KeepAlive(t.Context(), p, "film"); !errors.Is(err, ErrSessionExpired) {
		t.Errorf("KeepAlive of a session past its limit = %v, want ErrSessionExpired", err)
	}
	if n := store.activities.Load(); n != int32(film/time.Minute) {
		t.Errorf("activity writes = %d after the session ended, want none more", n)
	}
}

// The window is the app's own throttle where that is longer, and half the
// session's limit where that is shorter.
func TestKeepAliveWindow(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		throttle, idleCap, window time.Duration
	}{
		"a_minute": {window: time.Minute}, "the_throttle": {throttle: 5 * time.Minute, window: 5 * time.Minute}, "half_a_short_limit": {idleCap: time.Minute, window: 30 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, store, clock, token := clockedSession(t, &Session{ID: "s", CreatedAt: sessionT0, LastActivity: sessionT0, IdleCap: tc.idleCap}, Config{ActivityThrottle: tc.throttle})
			p := mustAuthenticate(t, a, sessionRequest(Passive(t.Context()), token))
			for want, at := range []time.Duration{tc.window - time.Nanosecond, tc.window} {
				clock.Set(sessionT0.Add(at))
				if err := a.KeepAlive(t.Context(), p, "x"); err != nil || int(store.activities.Load()) != want {
					t.Errorf("KeepAlive %v after the last use = %v with %d writes, want %d", at, err, store.activities.Load(), want)
				}
			}
		})
	}
}

// Nothing but a session has an idle limit to keep.
func TestKeepAliveOfAKey(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	a := mustAuthenticator(t, f.store, Config{})
	p := mustAuthenticate(t, a, bearerRequest(f.key))
	reads := storeReads(f.store)
	if err := a.KeepAlive(t.Context(), p, "x"); err != nil || storeReads(f.store) != reads || f.store.activities.Load()+f.store.touches.Load() != 0 {
		t.Errorf("KeepAlive of a key = %v, want nothing read or written", err)
	}
	if err := a.KeepAlive(t.Context(), Principal{}, "x"); err != nil {
		t.Errorf("KeepAlive of the zero principal = %v, want nil", err)
	}
}
