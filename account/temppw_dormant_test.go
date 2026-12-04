package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestDormantIssueAdminLinkOnly: a temporary password issued while the
// account's local methods were dormant is for the admin link only. OWASP
// Authentication Cheat Sheet, "Authentication and Error Messages": password
// sign-in answers it as a wrong password, and over plain HTTP cancels it as
// every refused plain entry does. Re-enabling the account withdraws it in
// the same Update.
func TestDormantIssueAdminLinkOnly(t *testing.T) {
	t.Parallel()
	// secondOwner stores an enabled passkey-only owner beside root.
	secondOwner := func(t *testing.T, f *oidcFixture, name string) *access.User {
		t.Helper()
		u := mustUser(t, f.mem, name, access.RoleAdmin)
		u.Owner = true
		if err := f.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		addPasskey(t, f.mem, u, rpID)
		return storedUser(t, f.mem, u.ID)
	}
	enabled := func(on bool) account.UserChange { return account.UserChange{Enabled: &on} }
	// Under SSOOnly a disabled owner is no owner, so an out-of-band issue
	// to it is Dormant; re-enabling it withdraws the record, journalled by
	// the admin, and the secret then signs in nowhere.
	t.Run("reenabled_owner", func(t *testing.T) {
		t.Parallel()
		f, root, _ := adminLinkFixture(t, pwOptions{posture: access.PosturePerRequest}, nil)
		pk := secondOwner(t, f, "pk")
		pk.Enabled = false
		if err := f.mem.UpdateUser(t.Context(), pk); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		issued := issueFor(t, f, account.OutOfBand("cli"), pk, account.TemporaryPasswordOptions{})
		if !issued.Dormant {
			t.Fatalf("the issue to a disabled owner = %+v, want a dormant one", issued)
		}
		pr, _ := f.signedInVia(t, root, access.MethodPassword)
		if _, err := f.svc.UpdateUser(t.Context(), pr, pk.ID, enabled(true)); err != nil {
			t.Fatalf("UpdateUser(enable) = %v", err)
		}
		if _, found := tempRecord(t, f.mem, pk.ID); found {
			t.Error("re-enabling the owner kept its dormant temporary password")
		}
		if ev := eventsOf(f.events, account.EventTemporaryPasswordWithdrawn); len(ev) != 1 || ev[0].UserID != pk.ID || ev[0].Actor.UserID != root.ID || ev[0].IssuerUserID != 0 || ev[0].KeyID != 0 {
			t.Errorf("withdrawn events = %+v, want one for pk by root, issued out of band", ev)
		}
		for _, c := range []account.Client{localClient, plain(localClient)} {
			if _, err := f.step1(t.Context(), c, "pk", issued.Password.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("the withdrawn secret (secure %t) = %v, want ErrInvalidCredentials", c.Secure, err)
			}
		}
	})
	// A Dormant record an owner holds, as a store written before the
	// withdrawal keeps it: over HTTPS a wrong password that spends nothing,
	// over plain HTTP a wrong password that cancels it, journalled plain.
	t.Run("dormant_record_of_an_owner", func(t *testing.T) {
		t.Parallel()
		f, _, _ := adminLinkFixture(t, pwOptions{posture: access.PosturePerRequest}, nil)
		pk := secondOwner(t, f, "pk")
		shown, canonical := account.NewTemporaryPassword()
		hash, err := f.hasher.Hash(t.Context(), canonical)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		rec := access.TemporaryPassword{UserID: pk.ID, Hash: hash, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Dormant: true}
		if err := f.mem.SetTemporaryPassword(t.Context(), rec); err != nil {
			t.Fatalf("SetTemporaryPassword: %v", err)
		}
		if _, err := f.step1(t.Context(), localClient, "pk", shown.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("a dormant issue over HTTPS = %v, want ErrInvalidCredentials", err)
		}
		if _, found := tempRecord(t, f.mem, pk.ID); !found {
			t.Error("the refusal over HTTPS spent the dormant record")
		}
		if _, err := f.step1(t.Context(), plain(localClient), "pk", shown.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("a dormant issue over plain HTTP = %v, want ErrInvalidCredentials", err)
		}
		if _, found := tempRecord(t, f.mem, pk.ID); found {
			t.Error("the plain refusal kept the secret that crossed in clear")
		}
		if ev := eventsOf(f.events, account.EventTemporaryPasswordUsed); len(ev) != 1 || ev[0].UserID != pk.ID || !ev[0].Plain {
			t.Errorf("temporary_password_used = %+v, want one for pk with Plain", ev)
		}
	})
	// A change that leaves the account dormant keeps its issue for the
	// admin link: a role change of an unlinked non-owner under SSOOnly.
	t.Run("change_kept_dormant", func(t *testing.T) {
		t.Parallel()
		f, root, alice := adminLinkFixture(t, pwOptions{}, nil)
		issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		pr, _ := f.signedInVia(t, root, access.MethodPassword)
		admin := access.RoleAdmin
		if _, err := f.svc.UpdateUser(t.Context(), pr, alice.ID, account.UserChange{Role: &admin}); err != nil {
			t.Fatalf("UpdateUser(role) = %v", err)
		}
		if rec, found := tempRecord(t, f.mem, alice.ID); !found || !rec.Dormant {
			t.Errorf("the record after a change keeping alice dormant = %+v, %t; want it kept", rec, found)
		}
		if ev := eventsOf(f.events, account.EventTemporaryPasswordWithdrawn); len(ev) != 0 {
			t.Errorf("withdrawn events = %+v, want none", ev)
		}
	})
	// The admin link still redeems a dormant issue.
	t.Run("admin_link", func(t *testing.T) {
		t.Parallel()
		f, _, alice := adminLinkFixture(t, pwOptions{}, nil)
		issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		if _, err := f.step1(t.Context(), localClient, "alice", issued.Password.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("a dormant issue at password sign-in = %v, want ErrInvalidCredentials", err)
		}
		id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}
		if err := f.adminLink(t, localClient, adminLinkCookie(t, f.svc, id, "alice"), "alice", issued.Password.Reveal()); err != nil {
			t.Fatalf("the admin link of a dormant issue = %v, want a link", err)
		}
		if got := storedUser(t, f.mem, alice.ID); got.OIDC != id {
			t.Errorf("alice's link = %+v, want %+v", got.OIDC, id)
		}
	})
}
