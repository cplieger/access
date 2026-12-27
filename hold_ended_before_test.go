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
