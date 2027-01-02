package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// listedInvite is the ID Tokens lists for the invite whose plaintext is inv.
func listedInvite(t *testing.T, f *fixture, p access.Principal, inv account.IssuedToken) string {
	t.Helper()
	listed, err := f.svc.Tokens(t.Context(), p)
	if err != nil {
		t.Fatalf("Tokens = %v", err)
	}
	stored, found, err := f.mem.OneTimeTokenByHash(t.Context(), hashOf(inv))
	if err != nil || !found {
		t.Fatalf("invite not stored: %v", err)
	}
	for i := range listed {
		if listed[i].Token.ID == stored.ID && stored.ID != "" {
			return stored.ID
		}
	}
	t.Fatalf("Tokens lists no invite with ID %q", stored.ID)
	return ""
}

// RFC 9110 §9.3.5: withdrawing an invite removes it, so it signs no one up
// and a second withdrawal finds nothing; ASVS 5.0 V8.2.2: a key reaches
// only the invites its own lineage issued, and another answers as absent.
func TestRevokeInvite(t *testing.T) {
	t.Parallel()
	t.Run("by_admin", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		gone, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{Username: "gone@home", Rights: plainRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite(gone) = %v", err)
		}
		kept, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{Username: "kept@home", Rights: plainRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite(kept) = %v", err)
		}
		id := listedInvite(t, w.f, w.pr, gone)
		alice := w.f.sessionPrincipal(t, w.alice, time.Now())
		if err := w.f.svc.RevokeInvite(t.Context(), alice, id); !errors.As(err, new(*account.PolicyError)) {
			t.Errorf("RevokeInvite by a user without users = %v, want a PolicyError", err)
		}
		if err := w.f.svc.RevokeInvite(t.Context(), w.pr, id); err != nil {
			t.Fatalf("RevokeInvite = %v", err)
		}
		if _, err := w.f.accept(t, gone.Plaintext); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the withdrawn invite = %v, want access.ErrTokenInvalid", err)
		}
		if usernameTaken(t, w.f, "gone@home") {
			t.Error("the withdrawn invite created its user")
		}
		if err := w.f.svc.RevokeInvite(t.Context(), w.pr, id); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("a resent RevokeInvite = %v, want ErrNotFound", err)
		}
		evs := eventsOf(w.f.events, account.EventInviteRevoked)
		if len(evs) != 1 || slices.Contains(evs[0].Added, access.RightUsers) || evs[0].Actor.UserID != w.root.ID {
			t.Errorf("EventInviteRevoked = %+v, want one, rights user, by root", evs)
		}
		if _, err := w.f.accept(t, kept.Plaintext); err != nil {
			t.Errorf("the other invite = %v, want it accepted", err)
		}
	})
	t.Run("other_purpose", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		_, setup := access.NewOneTimeToken(access.PurposeSetup, time.Hour, time.Now())
		if err := w.f.mem.CreateOneTimeToken(t.Context(), setup); err != nil {
			t.Fatalf("CreateOneTimeToken = %v", err)
		}
		if err := w.f.svc.RevokeInvite(t.Context(), w.pr, setup.ID); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("RevokeInvite(a setup token's ID) = %v, want ErrNotFound", err)
		}
		if _, found, _ := w.f.mem.OneTimeTokenByHash(t.Context(), setup.Hash); !found {
			t.Error("RevokeInvite deleted a setup token")
		}
		if n := len(eventsOf(w.f.events, account.EventInviteRevoked)); n != 0 {
			t.Errorf("%d EventInviteRevoked for no invite", n)
		}
	})
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		ki := newKeyIssuer(t, 0)
		inv, err := ki.f.svc.CreateInvite(t.Context(), ki.k.p, account.NewUser{Username: "late@home", Rights: plainRights}, time.Hour, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite = %v", err)
		}
		id := listedInvite(t, ki.f, ki.pr, inv)
		ki.clock.add(2 * time.Hour)
		if err := ki.f.svc.RevokeInvite(t.Context(), ki.k.p, id); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("RevokeInvite(expired) = %v, want ErrNotFound", err)
		}
	})
	t.Run("key_lineage", func(t *testing.T) {
		t.Parallel()
		ki := newKeyIssuer(t, 0)
		inv, err := ki.f.svc.CreateInvite(t.Context(), ki.k.p, account.NewUser{Username: "keyed@home", Rights: plainRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite = %v", err)
		}
		id := listedInvite(t, ki.f, ki.pr, inv)
		other := ki.key(t, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
		if err := ki.f.svc.RevokeInvite(t.Context(), other.p, id); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("RevokeInvite by a key of another lineage = %v, want ErrNotFound", err)
		}
		if _, found, _ := ki.f.mem.OneTimeTokenByHash(t.Context(), hashOf(inv)); !found {
			t.Fatal("a key of another lineage withdrew the invite")
		}
		if err := ki.f.svc.RevokeInvite(t.Context(), ki.p.p, id); err != nil {
			t.Errorf("RevokeInvite by the issuer's parent key = %v", err)
		}
		if _, found, _ := ki.f.mem.OneTimeTokenByHash(t.Context(), hashOf(inv)); found {
			t.Error("the parent key's withdrawal left the invite")
		}
	})
	t.Run("session_invite_by_key", func(t *testing.T) {
		t.Parallel()
		ki := newKeyIssuer(t, 0)
		inv, err := ki.f.svc.CreateInvite(t.Context(), ki.pr, account.NewUser{Username: "byroot@home", Rights: plainRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite = %v", err)
		}
		id := listedInvite(t, ki.f, ki.pr, inv)
		if err := ki.f.svc.RevokeInvite(t.Context(), ki.k.p, id); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("RevokeInvite of a session's invite by a key = %v, want ErrNotFound", err)
		}
	})
	t.Run("single_owner", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, account.SingleOwnerPolicy{})
		if err := w.f.svc.RevokeInvite(t.Context(), w.pr, "0123456789abcdef0123456789abcdef"); reason(err) != account.ReasonSingleOwner {
			t.Errorf("RevokeInvite under SingleOwnerPolicy = %v, want single_owner", err)
		}
	})
}
