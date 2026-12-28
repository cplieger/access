package access

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func admitAll(Principal) error { return nil }

// mustHold holds p under t's context and releases it when t ends.
func mustHold(t *testing.T, a *Authenticator, p Principal) (held context.Context, release func()) {
	t.Helper()
	held, _, release, err := a.Hold(t.Context(), p, admitAll)
	if err != nil {
		t.Fatalf("Hold(%s) error = %v, want nil", p.Method, err)
	}
	t.Cleanup(release)
	return held, release
}

// wantTooManyHolds checks err is the cap's refusal and that it answers as
// RFC 6585 section 4's 429 under the fleet's held_limit code, with no
// Retry-After: a place frees when a hold ends, not after a time.
func wantTooManyHolds(t *testing.T, name string, err error) {
	t.Helper()
	if !errors.Is(err, ErrTooManyHolds) {
		t.Fatalf("%s: Hold error = %v, want ErrTooManyHolds", name, err)
	}
	if e, ok := ErrorFor(err); !ok || e.Status != http.StatusTooManyRequests || e.Code != "held_limit" || e.Reason != "" || e.RetryAfter != 0 {
		t.Errorf("%s: ErrorFor = %+v, %t; want 429 held_limit with no reason and no Retry-After", name, e, ok)
	}
}

// TestHoldCapRefusesOnePastLimit checks the per-credential limit on held
// requests that ASVS 5.0 2.3.2 asks to be documented and enforced: the
// request one past Config.MaxHolds is refused, one session or key counts as
// one credential, and a release frees its place.
func TestHoldCapRefusesOnePastLimit(t *testing.T) {
	t.Parallel()
	t.Run("one session", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 2})
		p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
		_, first := mustHold(t, a, p)
		mustHold(t, a, p)
		_, _, _, err := a.Hold(t.Context(), p, admitAll)
		wantTooManyHolds(t, "the third hold", err)
		first()
		mustHold(t, a, p)
	})
	t.Run("credentials apart", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
		mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), f.session)))
		now := time.Now()
		other := f.addSession(t, &Session{ID: "sess-2", UserID: f.user.ID, AuthMethod: MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now})
		mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), other)))
		mustHold(t, a, mustAuthenticate(t, a, bearerRequest(f.key)))
	})
	t.Run("one key, both secrets", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 2})
		rotated := rotateKey(t, f.store, f.keyID, f.key, time.Now().Add(time.Hour))
		previous := mustAuthenticate(t, a, bearerRequest(f.key))
		current := mustAuthenticate(t, a, bearerRequest(rotated))
		mustHold(t, a, previous)
		mustHold(t, a, current)
		_, _, _, err := a.Hold(t.Context(), current, admitAll)
		wantTooManyHolds(t, "a third hold of the key", err)
	})
}

// TestHoldRechecksAfterRegistering checks that a hold is decided against the
// credential's state once it is registered, so a session ended between
// Authenticate and Hold holds nothing (ASVS 5.0 7.4.1), and that admit
// judges the rechecked principal.
func TestHoldRechecksAfterRegistering(t *testing.T) {
	t.Parallel()
	t.Run("session ended before the hold", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
		p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
		stored := f.storedSession(t, f.session)
		f.store.deleteUserSessions(f.user.ID)
		_, _, _, err := a.Hold(t.Context(), p, admitAll)
		if !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("Hold of a deleted session error = %v, want ErrSessionNotFound", err)
		}
		if e, ok := ErrorFor(err); !ok || e.Code != CodeSessionExpired {
			t.Errorf("ErrorFor(%v) = %+v, %t; want %s", err, e, ok, CodeSessionExpired)
		}
		if err := f.store.CreateSession(t.Context(), stored); err != nil {
			t.Fatal(err)
		}
		mustHold(t, a, p)
	})
	t.Run("admit sees the rechecked principal", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
		p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
		f.store.mu.Lock()
		f.store.fakeSessionStore.users[f.user.ID].Rights = adminRights
		f.store.mu.Unlock()
		errNotAdmitted := errors.New("route refuses")
		var seen []string
		_, _, _, err := a.Hold(t.Context(), p, func(q Principal) error {
			seen = q.User.Rights
			return errNotAdmitted
		})
		if !errors.Is(err, errNotAdmitted) {
			t.Fatalf("Hold with a refusing admit error = %v, want admit's error", err)
		}
		if !sameRights(seen, adminRights) {
			t.Errorf("admit saw role %q, want the stored %q", seen, adminRights)
		}
		mustHold(t, a, p)
	})
	t.Run("nil admit", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
		p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
		_, _, _, err := a.Hold(t.Context(), p, nil)
		if _, mapped := ErrorFor(err); err == nil || mapped {
			t.Errorf("Hold with a nil admit error = %v (mapped %t), want an unmapped error", err, mapped)
		}
		mustHold(t, a, p)
	})
}

// TestHoldReleaseOnRequestEnd checks the held context against Go's context
// contract: it is done once its parent is or release runs, its cause is then
// context.Canceled, and either frees the hold's place.
func TestHoldReleaseOnRequestEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
		p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))

		parent, end := context.WithCancel(t.Context())
		held, _, _, err := a.Hold(parent, p, admitAll)
		if err != nil {
			t.Fatalf("Hold error = %v", err)
		}
		end()
		synctest.Wait()
		if held.Err() == nil {
			t.Error("the held context is not done after its parent ended")
		}
		held, release := mustHold(t, a, p)
		release()
		release()
		if !errors.Is(held.Err(), context.Canceled) || !errors.Is(context.Cause(held), context.Canceled) {
			t.Errorf("after release: Err = %v, Cause = %v; want context.Canceled for both", held.Err(), context.Cause(held))
		}
		mustHold(t, a, p)
	})
}

// TestHoldOnEndedRequest checks Hold against Go's context contract for a
// request whose context is already done, so its held context is done at
// once: Hold refuses it with the request's cause and holds no place.
func TestHoldOnEndedRequest(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
	p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
	for range 100 {
		ended, end := context.WithCancel(t.Context())
		end()
		held, _, release, err := a.Hold(ended, p, admitAll)
		if !errors.Is(err, context.Canceled) || held != nil || release != nil {
			t.Fatalf("Hold(ended request) = %v, %v; want no hold and context.Canceled", held, err)
		}
		_, release = mustHold(t, a, p)
		release()
	}
}
