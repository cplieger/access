package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// RFC 8265 §3.3: a new username is stored in its UsernameCaseMapped form
// and is the only name that signs in; a passkey binds to the user handle,
// never the name (WebAuthn L3 §5.4.3), so it keeps signing in. ASVS 5.0
// V6.3.6: a name another account holds is refused with nothing written.
func TestRenameUser(t *testing.T) {
	t.Parallel()
	t.Run("signs_in_by_the_new_name", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		root := mustOwner(t, p.mem, "root")
		pr := p.sessionPrincipal(t, root, time.Now())
		alice := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		p.enrol(t, alice, dev)
		session, token := p.signedInVia(t, alice, access.MethodPassword)
		storeFailure(t, p.mem, p.svc, account.FailureCount{FailureRef: account.FailureRef{Method: access.MethodPassword}, Count: 3}, "carol")
		start := time.Now()
		got, err := p.svc.UpdateUser(t.Context(), pr, alice.ID, account.UserChange{Username: new("Carol")})
		if err != nil {
			t.Fatalf("UpdateUser(rename) = %v", err)
		}
		if got.Username != "carol" || stored(t, p.fixture, alice.ID).Username != "carol" {
			t.Errorf("renamed to %q, stored %q; want the canonical carol", got.Username, stored(t, p.fixture, alice.ID).Username)
		}
		if got.UpdatedAt.Before(start) {
			t.Errorf("updated_at %v, want the rename's time, after %v", got.UpdatedAt, start)
		}
		if _, found := failureOf(t, p.mem, p.svc, "carol", access.MethodPassword, false); found {
			t.Error("the new name's failure record survived the rename")
		}
		if _, err := p.login(t.Context(), localClient, "carol", goodPassword); err != nil {
			t.Errorf("password sign-in by the new name = %v", err)
		}
		if _, err := p.login(t.Context(), localClient, "alice", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("password sign-in by the old name = %v, want ErrInvalidCredentials", err)
		}
		in, err := p.signIn(t.Context(), t, localClient, dev)
		if err != nil || in.User.ID != alice.ID || in.User.Username != "carol" {
			t.Errorf("passkey sign-in after the rename = %v, %+v; want alice's account as carol", err, in.User)
		}
		if pr2 := p.principal(t, token); pr2.SessionID != session.SessionID {
			t.Errorf("the session before the rename authenticates as %q, want %q", pr2.SessionID, session.SessionID)
		}
		evs := eventsOf(p.events, account.EventUserRenamed)
		if len(evs) != 1 || evs[0].UserID != alice.ID || evs[0].Actor.UserID != root.ID {
			t.Errorf("EventUserRenamed = %+v, want one for alice by root", evs)
		}
	})
	t.Run("taken", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		mustUser(t, w.f.mem, "bob", access.RoleUser)
		before := w.f.events.all()
		_, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Username: new("BOB"), Role: new(access.RoleAdmin)})
		if !errors.Is(err, account.ErrUsernameTaken) {
			t.Errorf("UpdateUser(a taken name) = %v, want ErrUsernameTaken", err)
		}
		if u := stored(t, w.f, w.alice.ID); u.Username != "alice" || u.Role != access.RoleUser {
			t.Errorf("alice is %q, %s after the refused rename; want both unchanged", u.Username, u.Role)
		}
		if n := len(w.f.events.all()) - len(before); n != 0 {
			t.Errorf("%d events after the refused rename", n)
		}
	})
	t.Run("invalid_name_before_the_store", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		w.fs.resetRecord()
		_, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Username: new("a b")})
		var ue *account.UsernameError
		if !errors.As(err, &ue) || ue.Reason != account.ReasonDisallowedCharacter {
			t.Errorf("UpdateUser(a b) = %v, want a UsernameError disallowed_character", err)
		}
		if calls := w.fs.recorded(); len(calls) != 0 {
			t.Errorf("the refused name reached the store: %v", calls)
		}
	})
	t.Run("same_name_writes_nothing", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Username: new("ALICE")}); err != nil {
			t.Fatalf("UpdateUser(the same name) = %v", err)
		}
		if n := len(eventsOf(w.f.events, account.EventUserRenamed)); n != 0 {
			t.Errorf("%d EventUserRenamed for the name alice already holds", n)
		}
	})
	t.Run("policy", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		bob := mustUser(t, w.f.mem, "bob", access.RoleUser)
		alice := w.f.sessionPrincipal(t, w.alice, time.Now())
		var pe *account.PolicyError
		if _, err := w.f.svc.UpdateUser(t.Context(), alice, bob.ID, account.UserChange{Username: new("robert")}); !errors.As(err, &pe) || pe.Op != account.OpRename || pe.Reason != account.ReasonNotAdmin {
			t.Errorf("a RoleUser renaming bob = %v, want an OpRename not_admin PolicyError", err)
		}
		k := w.key(t, account.NewKey{Label: uniqueLabel(), Scopes: []string{scopeUsers}})
		if _, err := w.f.svc.UpdateUser(t.Context(), k.p, w.root.ID, account.UserChange{Username: new("boss")}); !errors.As(err, &pe) || pe.Reason != account.ReasonAdminTarget {
			t.Errorf("a key renaming the admin owner = %v, want admin_target", err)
		}
		if _, err := w.f.svc.UpdateUser(t.Context(), k.p, bob.ID, account.UserChange{Username: new("robert")}); err != nil {
			t.Errorf("a key renaming a RoleUser = %v", err)
		}
		if u := stored(t, w.f, w.root.ID); u.Username != "root" {
			t.Errorf("root is %q after the refused renames", u.Username)
		}
	})
	t.Run("single_owner", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
		owner := mustOwner(t, f.mem, "owner")
		pr := f.sessionPrincipal(t, owner, time.Now())
		var pe *account.PolicyError
		if _, err := f.svc.UpdateUser(t.Context(), pr, owner.ID, account.UserChange{Username: new("boss")}); !errors.As(err, &pe) || pe.Reason != account.ReasonSingleOwner {
			t.Errorf("a rename under SingleOwnerPolicy = %v, want single_owner", err)
		}
	})
}
