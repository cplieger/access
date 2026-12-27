package access

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/cplieger/access/internal/holds"
)

// boundVerifier grants every request one principal and holds it for its
// lifetime, so no check of the hold reads the user again.
type boundVerifier struct {
	lifetimeVerifier
	p Principal
}

// snapshotVerifier rechecks its principal from a copy of its own, which a
// change of the account does not reach.
type snapshotVerifier struct{ p Principal }

func (v snapshotVerifier) Verify(context.Context, *http.Request) (Principal, bool, error) {
	return v.p, true, nil
}

func (v snapshotVerifier) Recheck(context.Context, Principal) (Principal, bool, error) {
	return v.p, true, nil
}

func (v boundVerifier) Verify(context.Context, *http.Request) (Principal, bool, error) {
	return v.p, true, nil
}

// TestHoldRefusesUserEndedBeforeIt: a change to a user, or to the app's own
// rule for them, after the request signed in and before or while it is held
// never leaves it held (ASVS 5.0 8.3.2). A new sign-in is.
func TestHoldRefusesUserEndedBeforeIt(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	agent := agentPrincipal()
	agent.User.ID = f.user.ID
	bound := boundVerifier{lifetimeVerifier{done: make(chan struct{}), ok: true}, agent}
	byApp := func(a *Authenticator) { a.EndHolds(f.user.ID) }
	byAccount := func(a *Authenticator) { holds.Of(a).EndUser(f.user.ID, false, ErrHoldEnded) }
	for _, tc := range []struct {
		name    string
		cfg     Config
		request func() *http.Request
		end     func(*Authenticator)
		kept    bool
	}{
		{"a lifetime, a changed account", Config{Verifier: bound}, func() *http.Request { return bearerRequest("") }, byAccount, false},
		{"a lifetime, the app's rule", Config{Verifier: bound}, func() *http.Request { return bearerRequest("") }, byApp, false},
		{"a session, the app's rule", Config{}, func() *http.Request { return withSession(bearerRequest(""), f.session) }, byApp, false},
		{"a key, the app's rule", Config{}, func() *http.Request { return bearerRequest(f.key) }, byApp, false},
		{"a verifier's own copy, a changed account", Config{Verifier: snapshotVerifier{agent}}, func() *http.Request { return bearerRequest("") }, byAccount, false},
		// Its check reads the account anew.
		{"a session, a changed account", Config{}, func() *http.Request { return withSession(bearerRequest(""), f.session) }, byAccount, true},
	} {
		for when, hold := range map[string]func(*Authenticator, Principal) error{
			"before the hold": func(a *Authenticator, p Principal) error {
				tc.end(a)
				_, _, _, err := a.Hold(t.Context(), p, admitAll)
				return err
			},
			"while it registers": func(a *Authenticator, p Principal) error {
				once := false
				_, _, _, err := a.Hold(t.Context(), p, func(Principal) error {
					if !once {
						once = true
						tc.end(a)
					}
					return nil
				})
				return err
			},
		} {
			a := mustAuthenticator(t, f.store, tc.cfg)
			err := hold(a, mustAuthenticate(t, a, tc.request()))
			if tc.kept && err != nil || !tc.kept && !errors.Is(err, ErrHoldEnded) {
				t.Errorf("%s, %s: Hold error = %v, want it held: %t", tc.name, when, err, tc.kept)
			}
			if _, _, _, err := a.Hold(t.Context(), mustAuthenticate(t, a, tc.request()), admitAll); err != nil {
				t.Errorf("%s, %s: Hold after a new sign-in = %v", tc.name, when, err)
			}
		}
	}
}

// TestRecheckKeepsWhenItSignedIn: an app may read its rule, recheck the
// principal and only then hold it, so a recheck does not make the rule new.
func TestRecheckKeepsWhenItSignedIn(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	a := mustAuthenticator(t, f.store, Config{})
	p := mustAuthenticate(t, a, bearerRequest(f.key))
	a.EndHolds(f.user.ID)
	q, err := a.Recheck(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := a.Hold(t.Context(), q, admitAll); !errors.Is(err, ErrHoldEnded) {
		t.Errorf("Hold after EndHolds and a Recheck = %v, want ErrHoldEnded", err)
	}
}

// TestHoldRefusesALifetimeThatIsOver: nothing is served on a lifetime that
// ended before Hold, not even for a moment.
func TestHoldRefusesALifetimeThatIsOver(t *testing.T) {
	t.Parallel()
	done := make(chan struct{})
	close(done)
	a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: lifetimeVerifier{done: done, ok: true}})
	if held, _, _, err := a.Hold(t.Context(), agentPrincipal(), admitAll); !errors.Is(err, ErrUnauthenticated) || held != nil {
		t.Errorf("Hold on an ended lifetime = (%v, %v), want ErrUnauthenticated", held, err)
	}
}

// otherUserVerifier rechecks its principal as somebody else.
type otherUserVerifier struct{ snapshotVerifier }

func (otherUserVerifier) Recheck(context.Context, Principal) (Principal, bool, error) {
	other := agentPrincipal()
	other.User.ID = 99
	return other, true, nil
}

func TestHoldRefusesARecheckAsSomebodyElse(t *testing.T) {
	t.Parallel()
	a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: otherUserVerifier{snapshotVerifier{agentPrincipal()}}})
	if _, _, _, err := a.Hold(t.Context(), mustAuthenticate(t, a, bearerRequest("")), admitAll); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Hold rechecked as another user = %v, want ErrUnauthenticated", err)
	}
}

// TestHoldSaysEndedBeforeFull: a request that has to sign in again hears that,
// also while newer ones fill its credential's places.
func TestHoldSaysEndedBeforeFull(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	a := mustAuthenticator(t, f.store, Config{MaxHolds: 1})
	old := mustAuthenticate(t, a, bearerRequest(f.key))
	a.EndHolds(f.user.ID)
	mustHold(t, a, mustAuthenticate(t, a, bearerRequest(f.key)))
	if _, _, _, err := a.Hold(t.Context(), old, admitAll); !errors.Is(err, ErrHoldEnded) {
		t.Errorf("Hold of the older request = %v, want ErrHoldEnded", err)
	}
}

// TestHoldOfAPrincipalTheAppBuilt: one that never went through Authenticate is
// not held either once its user changed during Hold.
func TestHoldOfAPrincipalTheAppBuilt(t *testing.T) {
	t.Parallel()
	a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: lifetimeVerifier{done: make(chan struct{}), ok: true}})
	p := agentPrincipal()
	p.User.ID = 7
	_, _, _, err := a.Hold(t.Context(), p, func(Principal) error {
		holds.Of(a).EndUser(7, false, ErrHoldEnded)
		return nil
	})
	if !errors.Is(err, ErrHoldEnded) {
		t.Errorf("Hold = %v, want ErrHoldEnded", err)
	}
	mustHold(t, a, p)
}
