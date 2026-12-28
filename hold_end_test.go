package access

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// wantEndedByApp checks held was ended by EndHolds: done, with the cause
// ErrHoldEnded alone, which ErrorFor does not map.
func wantEndedByApp(t *testing.T, name string, held context.Context) {
	t.Helper()
	cause := context.Cause(held)
	if held.Err() == nil || !errors.Is(cause, ErrHoldEnded) {
		t.Errorf("%s: held Err = %v, Cause = %v; want it ended with ErrHoldEnded", name, held.Err(), cause)
	}
	if e, ok := ErrorFor(cause); ok {
		t.Errorf("%s: ErrorFor(cause) = %+v; want it unmapped, no credential refused", name, e)
	}
}

// TestEndHoldsEndsUserHolds checks ASVS 5.0 8.3.2, changes to the values an
// authorization decision rests on applied immediately, for an app's own
// authorization: EndHolds ends every hold acting as the user, whatever its
// credential, before it returns, frees their places, and ends no other.
func TestEndHoldsEndsUserHolds(t *testing.T) {
	t.Parallel()
	t.Run("a user's sessions, keys and custom principals", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 1, Verifier: lifetimeVerifier{done: make(chan struct{}), ok: true}})
		agent := agentPrincipal()
		agent.User.ID = f.user.ID
		bob := &User{Username: "bob", Rights: userRights, Enabled: true}
		if err := f.store.CreateUser(t.Context(), bob); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		bobSession := f.addSession(t, &Session{ID: "sess-bob", UserID: bob.ID, AuthMethod: MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now})
		signIn := func() map[string]Principal {
			return map[string]Principal{
				"the session":          mustAuthenticate(t, a, withSession(bearerRequest(""), f.session)),
				"the key":              mustAuthenticate(t, a, bearerRequest(f.key)),
				"the custom principal": agent,
			}
		}
		ps := signIn()
		ended := make(map[string]context.Context, len(ps))
		for name, p := range ps {
			ended[name], _ = mustHold(t, a, p)
		}
		kept, _ := mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), bobSession)))
		a.EndHolds(f.user.ID)
		again := signIn()
		for name, held := range ended {
			wantEndedByApp(t, name, held)
			mustHold(t, a, again[name])
		}
		wantHeld(t, "another user's session", kept)
	})
	t.Run("the bypass acts as user 0", func(t *testing.T) {
		t.Parallel()
		a := mustAuthenticator(t, newFakeSessionStore(), Config{Bypass: func() bool { return true }})
		held, _ := mustHold(t, a, mustAuthenticate(t, a, bearerRequest("")))
		a.EndHolds(1)
		wantHeld(t, "EndHolds of user 1", held)
		a.EndHolds(0)
		wantEndedByApp(t, "EndHolds of user 0", held)
	})
}

// TestEndHoldsNeverWaits checks EndHolds against Go's context contract, "a
// CancelFunc does not wait for the work to stop": a handler that neither
// reads its held context nor releases it does not delay EndHolds, and its
// place is free once EndHolds returns. Its guard is on the wall clock: a
// goroutine blocked on a mutex never lets synctest's clock advance.
func TestEndHoldsNeverWaits(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
	p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
	busy := make(chan struct{})
	defer close(busy)
	holding := make(chan context.Context)
	go func() {
		held, _, _, err := a.Hold(t.Context(), p, admitAll)
		if err != nil {
			t.Errorf("Hold error = %v", err)
		}
		holding <- held
		<-busy
	}()
	held := <-holding
	if held == nil {
		t.FailNow()
	}
	returned := make(chan struct{})
	go func() {
		a.EndHolds(f.user.ID)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("EndHolds still running 10 seconds on, its handler busy elsewhere")
	}
	wantEndedByApp(t, "the busy handler's hold", held)
	mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), f.session)))
}

// TestHoldRegistrationRacesEnd checks rule 2.10's guarantee that a hold
// registering while a change ends its user's holds is refused or ended
// (ASVS 5.0 7.4.1), under Go's memory model when run with -race: Hold
// registers before it checks the store, and EndHolds runs after the store
// changed, so neither order leaves the hold live.
func TestHoldRegistrationRacesEnd(t *testing.T) {
	t.Parallel()
	t.Run("a change between the recheck's read and its answer", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
		p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
		f.store.afterSessionRead = func() {
			f.store.deleteUserSessions(f.user.ID)
			a.EndHolds(f.user.ID)
		}
		held, _, release, err := a.Hold(t.Context(), p, admitAll)
		if err == nil {
			defer release()
			if held.Err() == nil {
				t.Error("Hold answered a live hold for a session ended during its recheck")
			}
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		t.Parallel()
		for i := range 1000 {
			f := newChainFixture(t)
			a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
			p := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
			var (
				held    context.Context
				release func()
				err     error
				wg      sync.WaitGroup
			)
			start := make(chan struct{})
			wg.Go(func() {
				<-start
				held, _, release, err = a.Hold(t.Context(), p, admitAll)
			})
			wg.Go(func() {
				<-start
				f.store.deleteUserSessions(f.user.ID)
				a.EndHolds(f.user.ID)
			})
			close(start)
			wg.Wait()
			if err != nil {
				continue
			}
			live := held.Err() == nil
			release()
			if live {
				t.Fatalf("iteration %d: Hold answered a live hold after its session was deleted and its holds ended", i)
			}
		}
	})
}
