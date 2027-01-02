package account_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

// admitAll is a route admission check every principal passes.
func admitAll(access.Principal) error { return nil }

// hold registers p as a held request on f's Authenticator, failing t when
// Hold refuses it, and releases it at cleanup.
func (f *fixture) hold(t testing.TB, p access.Principal) context.Context {
	t.Helper()
	held, _, release, err := f.authn.Hold(t.Context(), p, admitAll)
	if err != nil {
		t.Fatalf("Hold: %v", err)
	}
	t.Cleanup(release)
	return held
}

// ended reports whether held is done now, with no wait.
func ended(held context.Context) bool {
	select {
	case <-held.Done():
		return true
	default:
		return false
	}
}

// wantEnded fails t unless held is done with a cause matching
// access.ErrHoldEnded and each of also.
func wantEnded(t *testing.T, name string, held context.Context, also ...error) {
	t.Helper()
	if !ended(held) {
		t.Errorf("%s: still held, want it ended before the call returned", name)
		return
	}
	cause := context.Cause(held)
	for _, want := range append([]error{access.ErrHoldEnded}, also...) {
		if !errors.Is(cause, want) {
			t.Errorf("%s: cause %v, want it to match %v", name, cause, want)
		}
	}
}

// wantHeld fails t when held is done.
func wantHeld(t *testing.T, name string, held context.Context) {
	t.Helper()
	if ended(held) {
		t.Errorf("%s: ended with %v, want it still held", name, context.Cause(held))
	}
}

// wantCode fails t unless access.ErrorFor answers held's cause with code.
func wantCode(t *testing.T, held context.Context, code errcode.Code) {
	t.Helper()
	e, ok := access.ErrorFor(context.Cause(held))
	if !ok || e.Code != code {
		t.Errorf("ErrorFor(cause) = %q, %v; want %q", e.Code, ok, code)
	}
}

// TestHoldEndsOnEachEvent: the standard's rule 2.10 (a held request ends
// when its session or key is revoked, expires, passes a rotated secret's
// overlap or loses its user) and ASVS 5.0 7.4.1 and 7.4.2 (no use after
// termination; disabling or deleting an account ends its sessions). Each
// change is the Service's own call, and the hold is done when it returns.
func TestHoldEndsOnEachEvent(t *testing.T) {
	t.Parallel()
	t.Run("session_revoked", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		p, other := w.f.sessionPrincipal(t, w.alice, time.Now()), w.f.sessionPrincipal(t, w.alice, time.Now())
		held, kept := w.f.hold(t, p), w.f.hold(t, other)
		if err := w.f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
			t.Fatalf("RevokeSession: %v", err)
		}
		wantEnded(t, "revoked session", held, access.ErrSessionNotFound)
		wantCode(t, held, access.CodeSessionExpired)
		wantHeld(t, "the user's other session", kept)
	})
	t.Run("key_revoked", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		m := w.f.mint(t, account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
		held, kept := w.f.hold(t, m.p), w.f.hold(t, w.f.sessionPrincipal(t, w.alice, time.Now()))
		if err := w.f.svc.RevokeAnyAPIKey(t.Context(), account.OutOfBand("socket"), m.key.ID); err != nil {
			t.Fatalf("RevokeAnyAPIKey: %v", err)
		}
		wantEnded(t, "revoked key", held, access.ErrInvalidAPIKey)
		wantCode(t, held, access.CodeKeyInvalid)
		wantHeld(t, "the key user's session", kept)
	})
	t.Run("key_expired", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newAdminWorld(t, options{}, nil)
			m := w.f.mint(t, account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}, ExpiresIn: 40 * time.Second})
			held := w.f.hold(t, m.p)
			time.Sleep(40*time.Second - time.Nanosecond)
			synctest.Wait()
			wantHeld(t, "before the expiry", held)
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			wantEnded(t, "at the expiry", held, access.ErrInvalidAPIKey)
		})
	})
	t.Run("overlap_deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := newAdminWorld(t, options{}, nil)
			created, err := w.f.svc.CreateAPIKey(t.Context(), account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
			if err != nil {
				t.Fatalf("CreateAPIKey: %v", err)
			}
			rotated, err := w.f.svc.RotateAPIKey(t.Context(), account.OutOfBand("socket"), created.Key.ID)
			if err != nil {
				t.Fatalf("RotateAPIKey: %v", err)
			}
			old, err := w.f.bearer(t, created.Plaintext)
			if err != nil {
				t.Fatalf("Authenticate(previous secret): %v", err)
			}
			held := w.f.hold(t, old)
			time.Sleep(time.Until(rotated.Key.PreviousUntil) - time.Nanosecond)
			synctest.Wait()
			wantHeld(t, "inside the overlap", held)
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			wantEnded(t, "at the overlap's end", held, access.ErrInvalidAPIKey)
		})
	})
	for _, tc := range []struct {
		name   string
		change func(w *adminWorld) error
	}{
		{"user_disabled", func(w *adminWorld) error {
			_, err := w.f.svc.UpdateUser(context.Background(), w.pr, w.alice.ID, account.UserChange{Enabled: new(false)})
			return err
		}},
		{"user_deleted", func(w *adminWorld) error { return deleteUser(context.Background(), w.f.svc, w.pr, w.alice.ID) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newAdminWorld(t, options{}, nil)
			m := w.f.mint(t, account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
			session, key := w.f.hold(t, w.f.sessionPrincipal(t, w.alice, time.Now())), w.f.hold(t, m.p)
			kept := w.f.hold(t, w.pr)
			if err := tc.change(w); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			wantEnded(t, "the user's session", session)
			wantEnded(t, "the user's key", key)
			wantHeld(t, "the admin's session", kept)
		})
	}
}

// TestHoldOfAKeyOutlastsANewPassword: whoever changes how they sign in starts none of
// their programs again.
func TestHoldOfAKeyOutlastsANewPassword(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, nil)
	m := w.f.mint(t, account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
	session, key := w.f.hold(t, w.f.sessionPrincipal(t, w.alice, time.Now())), w.f.hold(t, m.p)
	if _, err := w.f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("socket"), w.alice.ID, account.TemporaryPasswordOptions{}); err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	wantEnded(t, "the user's session", session)
	wantHeld(t, "the user's key", key)
}

// TestHoldKeptOnStepUpLapse: the standard's rule 2.10, a held request never
// ends because a step-up lapsed, nor on a change to none of its inputs (a
// second sign-in of its user).
func TestHoldKeptOnStepUpLapse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, options{timeouts: newTimeoutSource(24*time.Hour, 24*time.Hour).get})
		u := mustUser(t, f.mem, "alice@home", userRights)
		held := f.hold(t, f.sessionPrincipal(t, u, time.Now()))
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		wantHeld(t, "past any recent-auth window", held)
		if _, err := account.MintSession(t.Context(), f.svc, localClient, u.ID); err != nil {
			t.Fatalf("MintSession: %v", err)
		}
		wantHeld(t, "after another sign-in", held)
	})
}

// TestHoldEndsOnLoweredCaps: the standard's rules 2.4 (a lowered timeout
// applies to live sessions) and 2.10. The apply that lowers a held
// session's caps, or deletes the session, ends its hold before the
// verification that ran it returns.
func TestHoldEndsOnLoweredCaps(t *testing.T) {
	t.Parallel()
	t.Run("lowered", func(t *testing.T) {
		t.Parallel()
		src := newTimeoutSource(24*time.Hour, 48*time.Hour)
		f, u := policyFixture(t, src, nil)
		token := agedSession(t, f, u, time.Minute, time.Minute)
		p, err := f.authenticate(access.Passive(t.Context()), token)
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		held := f.hold(t, p)
		src.set(time.Hour, 48*time.Hour)
		if err := verify(t, f, token); err != nil {
			t.Fatalf("the lowered session stopped verifying: %v", err)
		}
		wantEnded(t, "lowered caps", held)
		if _, ok := access.ErrorFor(context.Cause(held)); ok {
			t.Errorf("ErrorFor(%v) maps it, want unmapped: the session still verifies", context.Cause(held))
		}
	})
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		src := newTimeoutSource(24*time.Hour, 48*time.Hour)
		f, u := policyFixture(t, src, nil)
		token := agedSession(t, f, u, 2*time.Hour, 2*time.Hour)
		p, err := f.authenticate(access.Passive(t.Context()), token)
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		held := f.hold(t, p)
		src.set(time.Hour, 48*time.Hour)
		if err := verify(t, f, token); err == nil {
			t.Fatal("the expired session still verifies")
		}
		wantEnded(t, "expired by the lowered timeout", held, access.ErrSessionNotFound)
	})
}

// TestHoldRegistrationRacesRevoke: the standard's rule 2.10 and the Go
// memory model, run under -race. A Hold racing a revoke of its session ends
// refused or ended, never left held.
func TestHoldRegistrationRacesRevoke(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	u := mustUser(t, f.mem, "alice@home", userRights)
	for i := range 500 {
		p := f.sessionPrincipal(t, u, time.Now())
		var (
			held    context.Context
			release func()
			holdErr error
			wg      sync.WaitGroup
		)
		wg.Go(func() { held, _, release, holdErr = f.authn.Hold(t.Context(), p, admitAll) })
		wg.Go(func() {
			if err := f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
				t.Errorf("round %d: RevokeSession: %v", i, err)
			}
		})
		wg.Wait()
		if holdErr != nil {
			continue
		}
		if !ended(held) {
			t.Fatalf("round %d: the hold outlived its session's revoke", i)
		}
		release()
	}
}

// expiringStore is a Store whose session cleanup also deletes one chosen
// session, as a sweep under another process's clock does.
type expiringStore struct {
	account.Store
	target atomic.Pointer[access.SessionRef]
}

func (s *expiringStore) CleanupExpiredSessions(ctx context.Context, now time.Time, ts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	refs, err := s.Store.CleanupExpiredSessions(ctx, now, ts, limit)
	if ref := s.target.Swap(nil); err == nil && ref != nil {
		if err = s.Update(ctx, func(tx account.Tx) error { return tx.DeleteSession(ctx, *ref) }); err == nil {
			refs = append(refs, *ref)
		}
	}
	return refs, err
}

// TestHoldEndedBeforeOnEvent: the standard's rule 2.10, a change ends its
// holds right after its commit and before any OnEvent delivery, so nothing
// the hook publishes reaches a stream the change ended.
func TestHoldEndedBeforeOnEvent(t *testing.T) {
	t.Parallel()
	// watch wraps OnEvent: at each event of kind, it records whether held
	// was already done.
	type watch struct {
		held   context.Context
		seen   int
		ended  bool
		kind   account.EventKind
		inner  func(account.Event)
		events sync.Mutex
	}
	edit := func(wt *watch) func(*account.Config) {
		return func(c *account.Config) {
			wt.inner = c.OnEvent
			c.OnEvent = func(ev account.Event) {
				wt.events.Lock()
				if ev.Kind == wt.kind && wt.held != nil {
					wt.seen++
					wt.ended = ended(wt.held)
				}
				wt.events.Unlock()
				wt.inner(ev)
			}
		}
	}
	check := func(t *testing.T, wt *watch) {
		t.Helper()
		wt.events.Lock()
		defer wt.events.Unlock()
		if wt.seen != 1 || !wt.ended {
			t.Errorf("%s delivered %d times, held done at delivery %v; want once, done", wt.kind, wt.seen, wt.ended)
		}
	}
	t.Run("revoke", func(t *testing.T) {
		t.Parallel()
		wt := &watch{kind: account.EventSessionRevoked}
		f := newFixture(t, options{edit: edit(wt)})
		u := mustUser(t, f.mem, "alice@home", userRights)
		p := f.sessionPrincipal(t, u, time.Now())
		held := f.hold(t, p)
		wt.events.Lock()
		wt.held = held
		wt.events.Unlock()
		if err := f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
			t.Fatalf("RevokeSession: %v", err)
		}
		check(t, wt)
	})
	t.Run("sweep", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			wt := &watch{kind: account.EventSessionsExpired}
			es := &expiringStore{}
			f := newFixture(t, options{edit: func(c *account.Config) {
				withInterval(c)
				es.Store, c.Store = c.Store, es
				edit(wt)(c)
			}})
			u := mustUser(t, f.mem, "alice@home", userRights)
			p := f.sessionPrincipal(t, u, time.Now())
			// Off the sweep's minute, so no recheck of the hold lands on the
			// sweep's instant and ends it first.
			time.Sleep(7 * time.Second)
			held := f.hold(t, p)
			wt.events.Lock()
			wt.held = held
			wt.events.Unlock()
			es.target.Store(&access.SessionRef{ID: p.SessionID, UserID: u.ID})
			tick()
			check(t, wt)
			wantEnded(t, "swept session", held, access.ErrSessionNotFound)
		})
	})
}
