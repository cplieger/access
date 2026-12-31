package account_test

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/masked"
)

// One confirmation holds ten minutes for the whole sign-in, whatever page it
// was given on: a change that gives the browser another cookie keeps it, and
// another device asks for itself.
func TestOneConfirmationHoldsTenMinutes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := newPW(t, pwOptions{})
		alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		morning := time.Now()
		phone, laptop := p.sessionPrincipal(t, alice, morning), p.sessionPrincipal(t, alice, morning)
		time.Sleep(20 * time.Minute)
		if err := p.svc.RevokeOtherSessions(t.Context(), laptop); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Fatalf("a sensitive change of a sign-in 20 minutes old = %v, want it to ask", err)
		}
		signedIn := func(token masked.Secret) access.Principal {
			t.Helper()
			pr, err := p.authenticate(t.Context(), token)
			if err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			return pr
		}
		confirmed, err := p.stepUp(t.Context(), clientAt(1), laptop, goodPassword)
		if err != nil {
			t.Fatalf("the confirmation: %v", err)
		}
		time.Sleep(4 * time.Minute)
		changed, err := p.setPassword(t.Context(), signedIn(confirmed.Token), goodPassword, newPassword)
		if err != nil {
			t.Fatalf("the first change after it = %v, want no second question", err)
		}
		later := signedIn(changed.Token)
		time.Sleep(5 * time.Minute)
		if err := p.svc.RevokeOtherSessions(t.Context(), later); err != nil {
			t.Errorf("another change 9 minutes after it = %v, want no second question", err)
		}
		time.Sleep(2 * time.Minute)
		if err := p.svc.RevokeOtherSessions(t.Context(), later); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Errorf("a change 11 minutes after it = %v, want it to ask again", err)
		}
		if err := p.svc.RequireRecentAuth(phone); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Errorf("the other device = %v, want it to ask for itself", err)
		}
	})
}
