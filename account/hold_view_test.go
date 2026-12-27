package account_test

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestHoldServesThePrincipalItChecked: the standard's rules 2.10 and 3.11
// (a held reader is served the view it is admitted with) and ASVS 5.0
// 8.3.2 (an authorization change applies at once). An admin's key whose
// user is demoted after Authenticate answered and before Hold registers,
// on a route both roles may use, is held as the store has it now: Hold
// returns the demoted principal for the handler to serve.
func TestHoldServesThePrincipalItChecked(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, nil)
	bob := mustUser(t, w.f.mem, "bob@home", access.RoleAdmin)
	m := w.f.mint(t, account.OutOfBand("socket"), bob.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}})
	admit := func(p access.Principal) error { return w.f.svc.RequireKeyScope(p, "read") }
	if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, bob.ID, account.UserChange{Role: new(access.RoleUser)}); err != nil {
		t.Fatalf("UpdateUser(role): %v", err)
	}
	held, q, release, err := w.f.authn.Hold(t.Context(), m.p, admit)
	if err != nil {
		t.Fatalf("Hold: %v", err)
	}
	t.Cleanup(release)
	if q.User == nil || q.User.Role != access.RoleUser {
		t.Errorf("Hold returned a principal of role %v, want the stored %q", q.User, access.RoleUser)
	}
	wantHeld(t, "the demoted key, admitted on the stored role", held)
}

// TestHoldRetriesARegistrationAChangeEnds: the standard's rule 2.10 (a
// hold registering while a change commits is admitted on the changed state,
// refused or ended) and WHATWG HTML's EventSource, which never reopens a
// stream answered with a status other than 200, so a registration a change
// ends is tried again rather than refused while its credential verifies,
// and a second end is refused with the change's ErrHoldEnded, never an error
// a handler answers 500 for.
func TestHoldRetriesARegistrationAChangeEnds(t *testing.T) {
	t.Parallel()
	t.Run("a change ends it once", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		bob := mustUser(t, w.f.mem, "bob@home", access.RoleAdmin)
		m := w.f.mint(t, account.OutOfBand("socket"), bob.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}})
		var admits atomic.Int32
		admit := func(access.Principal) error {
			if admits.Add(1) == 1 {
				if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, bob.ID, account.UserChange{Role: new(access.RoleUser)}); err != nil {
					t.Errorf("UpdateUser(role): %v", err)
				}
			}
			return nil
		}
		held, q, release, err := w.f.authn.Hold(t.Context(), m.p, admit)
		if err != nil {
			t.Fatalf("Hold: %v, want it registered again on the changed state", err)
		}
		t.Cleanup(release)
		if q.User == nil || q.User.Role != access.RoleUser {
			t.Errorf("Hold returned a principal of role %v, want the changed %q", q.User, access.RoleUser)
		}
		if n := admits.Load(); n != 2 {
			t.Errorf("admit ran %d times, want 2: once per registration", n)
		}
		wantHeld(t, "the second registration", held)
	})
	t.Run("a change ends it twice", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		bob := mustUser(t, w.f.mem, "bob@home", access.RoleUser)
		m := w.f.mint(t, account.OutOfBand("socket"), bob.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}})
		roles := []access.Role{access.RoleAdmin, access.RoleUser}
		var admits atomic.Int32
		admit := func(access.Principal) error {
			if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, bob.ID, account.UserChange{Role: &roles[admits.Add(1)-1]}); err != nil {
				t.Errorf("UpdateUser(role): %v", err)
			}
			return nil
		}
		_, _, _, err := w.f.authn.Hold(t.Context(), m.p, admit)
		if !errors.Is(err, access.ErrHoldEnded) {
			t.Fatalf("Hold = %v, want the change's ErrHoldEnded", err)
		}
		if _, ok := access.ErrorFor(err); ok {
			t.Errorf("ErrorFor(%v) maps it, want unmapped: the credential still verifies", err)
		}
		if n := admits.Load(); n != 2 {
			t.Errorf("admit ran %d times, want 2: one retry", n)
		}
	})
}
