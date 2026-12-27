package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestRemoveUserPasskeyKeepsTheOther pins the security standard's rule 3.12
// (an admin offboards a person's credentials) under the last-method rule
// RemovePasskey applies: of a passkey-only user's two passkeys, the admin
// removes one, which then signs no one in while the other still does, and
// the last one is refused ErrLastMethod. UserPasskeys reports each as
// removable exactly when the removal would pass.
func TestRemoveUserPasskeyKeepsTheOther(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(t, nil, account.Rules{})
	bob := passwordUser(t, f.mem, nil, "bob", "")
	lost, kept := accesstest.NewPasskeyDevice(t), accesstest.NewPasskeyDevice(t)
	lostCred, keptCred := f.enrol(t, bob, lost), f.enrol(t, bob, kept)
	p := f.sessionPrincipal(t, f.root, time.Now())
	a := account.As(p)

	listed, err := f.svc.UserPasskeys(t.Context(), a, bob.ID)
	if err != nil || len(listed) != 2 || !listed[0].Removable || !listed[1].Removable {
		t.Fatalf("UserPasskeys of two = %+v, %v; want both removable", listed, err)
	}
	if err := f.svc.RemoveUserPasskey(t.Context(), a, bob.ID, lostCred.ID); err != nil {
		t.Fatalf("RemoveUserPasskey = %v", err)
	}
	if _, err := f.signIn(t.Context(), t, localClient, lost); err == nil {
		t.Error("the removed passkey still signs in")
	}
	if _, err := f.signIn(t.Context(), t, localClient, kept); err != nil {
		t.Errorf("the passkey left signs in: %v", err)
	}
	removed := eventsOf(f.events, account.EventPasskeyRemoved)
	actor := account.EventActor{SessionID: p.SessionID, UserID: f.root.ID}
	if len(removed) != 1 || removed[0].UserID != bob.ID || removed[0].PasskeyID != lostCred.ID || removed[0].Actor != actor {
		t.Errorf("passkey_removed = %+v, want bob's %d by root", removed, lostCred.ID)
	}

	listed, err = f.svc.UserPasskeys(t.Context(), a, bob.ID)
	if err != nil || len(listed) != 1 || listed[0].Credential.ID != keptCred.ID || listed[0].Removable {
		t.Errorf("UserPasskeys of the last = %+v, %v; want it alone, not removable", listed, err)
	}
	mark := len(f.events.all())
	if err := f.svc.RemoveUserPasskey(t.Context(), a, bob.ID, keptCred.ID); !errors.Is(err, account.ErrLastMethod) {
		t.Errorf("removing the last passkey = %v, want ErrLastMethod", err)
	}
	if len(passkeysOf(t, f.mem, bob.ID)) != 1 || len(f.events.all()) != mark {
		t.Error("the refused removal wrote")
	}
}

// TestRemoveUserPasskeyGuards checks the refusals that write nothing: a
// passkey of another user or none is ErrNotFound, and under
// Rules.RequireSecondFactor the last second factor of a password user is
// ErrLastSecondFactor, as RemovePasskey answers them.
func TestRemoveUserPasskeyGuards(t *testing.T) {
	t.Parallel()
	t.Run("not_held", func(t *testing.T) {
		t.Parallel()
		f := newAdminFixture(t, nil, account.Rules{})
		bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		bobs := addPasskey(t, f.mem, bob, rpID)
		a := account.OutOfBand("socket")
		if err := f.svc.RemoveUserPasskey(t.Context(), a, f.alice.ID, bobs.ID); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("bob's passkey named under alice = %v, want ErrNotFound", err)
		}
		if err := f.svc.RemoveUserPasskey(t.Context(), a, bob.ID, bobs.ID+1000); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("an unknown passkey = %v, want ErrNotFound", err)
		}
		if _, err := f.svc.UserPasskeys(t.Context(), a, 999999); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("UserPasskeys of an unknown user = %v, want ErrNotFound", err)
		}
		if len(passkeysOf(t, f.mem, bob.ID)) != 1 {
			t.Error("a refused removal deleted bob's passkey")
		}
	})
	t.Run("last_second_factor", func(t *testing.T) {
		t.Parallel()
		f := newAdminFixture(t, nil, account.Rules{RequireSecondFactor: true})
		pk := addPasskey(t, f.mem, f.alice, rpID)
		err := f.svc.RemoveUserPasskey(t.Context(), account.OutOfBand("socket"), f.alice.ID, pk.ID)
		if !errors.Is(err, account.ErrLastSecondFactor) {
			t.Errorf("removing a password user's only second factor = %v, want ErrLastSecondFactor", err)
		}
		if len(passkeysOf(t, f.mem, f.alice.ID)) != 1 {
			t.Error("the refused removal deleted the passkey")
		}
	})
}

// TestUserPasskeysAdmission pins who may act (the security standard's
// owner protections, rule 1.13, and rule 1.4, under which a passkey is
// never an owner's break-glass path): an admin that is no owner never
// reaches an owner (owner_target), a manage_users key acts on a RoleUser
// only (admin_target), a RoleUser is refused not_admin, and the admin
// socket removes an owner's passkey with the break-glass path kept.
func TestUserPasskeysAdmission(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(t, nil, account.Rules{})
	admin := mustUser(t, f.mem, "admin", access.RoleAdmin)
	bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	rootPK, adminPK, alicePK := addPasskey(t, f.mem, f.root, rpID), addPasskey(t, f.mem, admin, rpID), addPasskey(t, f.mem, f.alice, rpID)
	addPasskey(t, f.mem, admin, rpID)
	users := account.As(f.keyPrincipal(t, f.root, scopeUsers))
	for _, tc := range []struct {
		actor   account.Actor
		name    string
		reason  string
		target  int64
		passkey int64
	}{
		{name: "user_on_user", actor: account.As(f.sessionPrincipal(t, bob, time.Now())), target: f.alice.ID, passkey: alicePK.ID, reason: account.ReasonNotAdmin},
		{name: "admin_on_owner", actor: account.As(f.sessionPrincipal(t, admin, time.Now())), target: f.root.ID, passkey: rootPK.ID, reason: account.ReasonOwnerTarget},
		{name: "key_on_admin", actor: users, target: admin.ID, passkey: adminPK.ID, reason: account.ReasonAdminTarget},
		{name: "key_on_owner", actor: users, target: f.root.ID, passkey: rootPK.ID, reason: account.ReasonAdminTarget},
	} {
		if err := f.svc.RemoveUserPasskey(t.Context(), tc.actor, tc.target, tc.passkey); reason(err) != tc.reason {
			t.Errorf("%s: RemoveUserPasskey = %v, want %s", tc.name, err, tc.reason)
		}
		if len(passkeysOf(t, f.mem, tc.target)) == 0 {
			t.Fatalf("%s: the refused removal deleted the passkey", tc.name)
		}
	}
	if _, err := f.svc.UserPasskeys(t.Context(), account.As(f.sessionPrincipal(t, admin, time.Now())), f.root.ID); reason(err) != account.ReasonOwnerTarget {
		t.Errorf("an admin's UserPasskeys of an owner = %v, want owner_target", err)
	}
	if _, err := f.svc.UserPasskeys(t.Context(), account.As(f.keyPrincipal(t, f.root, scopeAdmin)), admin.ID); err != nil {
		t.Errorf("an admin-scope key's UserPasskeys = %v, want nil", err)
	}
	if err := f.svc.RemoveUserPasskey(t.Context(), users, f.alice.ID, alicePK.ID); err != nil {
		t.Errorf("a manage_users key's removal of a RoleUser's passkey = %v, want nil", err)
	}
	if err := f.svc.RemoveUserPasskey(t.Context(), account.OutOfBand("socket"), f.root.ID, rootPK.ID); err != nil {
		t.Errorf("the admin socket's removal of the owner's passkey = %v, want nil", err)
	}
	lacking, err := f.svc.BreakGlass(t.Context(), f.mem)
	if err != nil || len(lacking) != 0 {
		t.Errorf("BreakGlass after removing the owner's passkey = %v, %v; want none lacking", lacking, err)
	}
	if slices.ContainsFunc(passkeysOf(t, f.mem, f.root.ID), func(k access.PasskeyCredential) bool { return k.ID == rootPK.ID }) {
		t.Error("the owner's passkey is still stored")
	}
}
