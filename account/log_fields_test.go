package account_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// keyLabels maps each logged entry of kind to its key's KeyLabel.
func keyLabels(t *testing.T, s account.Store, kind account.EventKind) map[int64]string {
	t.Helper()
	out := map[int64]string{}
	for _, e := range logOf(t, s) {
		if e.Event.Kind == kind {
			out[e.Event.KeyID] = e.Event.KeyLabel
		}
	}
	return out
}

// TestKeyEntriesCarryTheLabel: every key entry names the key's label as it
// was when it happened, whoever acted and whichever deletion removed it.
func TestKeyEntriesCarryTheLabel(t *testing.T) {
	t.Parallel()
	t.Run("own_key_lifecycle", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, keyOptions(options{}, nil))
		alice := mustUser(t, f.mem, "alice", access.RoleAdmin)
		p := f.sessionPrincipal(t, alice, time.Now())
		created, err := f.svc.CreateAPIKey(t.Context(), account.As(p), alice.ID, account.NewKey{Label: "deploy", Scopes: []string{"read"}})
		if err != nil {
			t.Fatalf("CreateAPIKey = %v", err)
		}
		id := created.Key.ID
		if p, err = f.authenticate(t.Context(), created.Issued.Token); err != nil {
			t.Fatalf("Authenticate(rotated session) = %v", err)
		}
		rotated, err := f.svc.RotateAPIKey(t.Context(), account.As(p), id)
		if err != nil {
			t.Fatalf("RotateAPIKey = %v", err)
		}
		if p, err = f.authenticate(t.Context(), rotated.Issued.Token); err != nil {
			t.Fatalf("Authenticate(rotated session) = %v", err)
		}
		if err := f.svc.RenameAPIKey(t.Context(), p, id, "build"); err != nil {
			t.Fatalf("RenameAPIKey = %v", err)
		}
		if err := f.svc.RevokeAPIKey(t.Context(), p, id); err != nil {
			t.Fatalf("RevokeAPIKey = %v", err)
		}
		for kind, want := range map[account.EventKind]string{account.EventKeyMinted: "deploy", account.EventKeyRotated: "deploy", account.EventKeyRevoked: "build"} {
			if got := keyLabels(t, f.mem, kind); got[id] != want {
				t.Errorf("%s KeyLabel = %q, want %q", kind, got[id], want)
			}
		}
	})
	deletions := []struct {
		run  func(t *testing.T, f *fixture, admin access.Principal, bob *access.User) error
		name string
	}{
		{name: "revoke_by_admin", run: func(t *testing.T, f *fixture, admin access.Principal, bob *access.User) error {
			keys, err := accesstest.Direct(f.mem).ListAPIKeysByUserID(t.Context(), bob.ID)
			if err != nil {
				t.Fatalf("ListAPIKeysByUserID: %v", err)
			}
			for i := range keys {
				if err := f.svc.RevokeAnyAPIKey(t.Context(), account.As(admin), keys[i].ID); err != nil {
					return err
				}
			}
			return nil
		}},
		{name: "delete_user", run: func(t *testing.T, f *fixture, admin access.Principal, bob *access.User) error {
			return f.svc.DeleteUser(t.Context(), admin, bob.ID)
		}},
		{name: "disable", run: func(t *testing.T, f *fixture, admin access.Principal, bob *access.User) error {
			_, err := f.svc.UpdateUser(t.Context(), admin, bob.ID, account.UserChange{Enabled: new(false)})
			return err
		}},
		{name: "temporary_password", run: func(t *testing.T, f *fixture, _ access.Principal, bob *access.User) error {
			_, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), bob.ID, account.TemporaryPasswordOptions{})
			return err
		}},
	}
	for _, d := range deletions {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, keyOptions(options{}, nil))
			admin := f.sessionPrincipal(t, mustOwner(t, f.mem, "root"), time.Now())
			bob := mustUser(t, f.mem, "bob", access.RoleUser)
			want := map[int64]string{}
			for _, label := range []string{"backup", "sync"} {
				_, k := labelledKey(t, f, bob, label)
				want[k.ID] = label
			}
			if err := d.run(t, f, admin, bob); err != nil {
				t.Fatalf("%s = %v", d.name, err)
			}
			got := keyLabels(t, f.mem, account.EventKeyRevoked)
			for id, label := range want {
				if got[id] != label {
					t.Errorf("key_revoked for key %d KeyLabel = %q, want %q", id, got[id], label)
				}
			}
		})
	}
}

// signedInEntry is the last signed_in entry s holds.
func signedInEntry(t *testing.T, s account.Store) account.Event {
	t.Helper()
	for _, e := range slices.Backward(logOf(t, s)) {
		if e.Event.Kind == account.EventSignedIn {
			return e.Event
		}
	}
	t.Fatal("no signed_in entry")
	return account.Event{}
}

// TestSignedInTrusted: signed_in is Trusted exactly when the sign-in
// presented a device cookie valid for its account.
func TestSignedInTrusted(t *testing.T) {
	t.Parallel()
	f := newPW(t, pwOptions{})
	passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	c := clientAt(1)
	cookie := f.deviceCookie(t, c, "alice", goodPassword)
	if signedInEntry(t, f.mem).Trusted {
		t.Error("a sign-in with no device cookie is Trusted")
	}
	c.Device = cookie
	if _, err := f.login(t.Context(), c, "alice", goodPassword); err != nil {
		t.Fatalf("PasswordLogin = %v", err)
	}
	if !signedInEntry(t, f.mem).Trusted {
		t.Error("a sign-in with alice's device cookie is not Trusted")
	}
	if _, err := f.login(t.Context(), c, "bob", goodPassword); err != nil {
		t.Fatalf("PasswordLogin = %v", err)
	}
	if signedInEntry(t, f.mem).Trusted {
		t.Error("bob's sign-in with alice's device cookie is Trusted")
	}
}

// TestSignedInOutside: the standard's rule 1.4 test, net/netip's IsPrivate
// and IsLoopback on the resolved client address, judged only while the
// second factor is optional. RFC 6598's shared space is neither private
// nor loopback, so it is outside.
func TestSignedInOutside(t *testing.T) {
	t.Parallel()
	direct := func(addr string) account.Client {
		return account.Client{Peer: netip.MustParseAddr(addr), Via: access.ViaDirect, UserAgent: "test-agent", Secure: true}
	}
	cases := []struct {
		name    string
		client  account.Client
		outside bool
	}{
		{name: "shared_100.64", client: direct("100.64.1.1"), outside: true},
		{name: "public", client: direct("203.0.113.9"), outside: true},
		{name: "mapped_shared", client: direct("::ffff:100.64.1.1"), outside: true},
		{name: "private_v4", client: direct("192.168.1.5")},
		{name: "mapped_private", client: direct("::ffff:192.168.1.5")},
		{name: "loopback_v6", client: direct("::1")},
		{name: "ula_v6", client: direct("fd00::1")},
		{name: "forwarded_outside", client: account.Client{
			Peer: netip.MustParseAddr("127.0.0.1"), Forwarded: netip.MustParseAddr("100.64.1.1"), Via: access.ViaProxy, UserAgent: "test-agent", Secure: true,
		}, outside: true},
		{name: "no_address", client: account.Client{Via: access.ViaDirect, UserAgent: "test-agent", Secure: true}},
		{name: "forwarded_private", client: account.Client{
			Peer: netip.MustParseAddr("203.0.113.9"), Forwarded: netip.MustParseAddr("10.0.0.7"), Via: access.ViaProxy, UserAgent: "test-agent", Secure: true,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newPW(t, pwOptions{})
			passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			if _, err := f.login(t.Context(), tc.client, "alice", goodPassword); err != nil {
				t.Fatalf("PasswordLogin = %v", err)
			}
			if got := signedInEntry(t, f.mem).Outside; got != tc.outside {
				t.Errorf("Outside = %t, want %t", got, tc.outside)
			}
		})
	}
	t.Run("second_factor_required", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		if _, err := f.signIn(t.Context(), t, direct("100.64.1.1"), dev); err != nil {
			t.Fatalf("passkey sign-in = %v", err)
		}
		if signedInEntry(t, f.mem).Outside {
			t.Error("a sign-in while the second factor is required is Outside")
		}
	})
}

// TestNoticesSeenFromOwnCreation: every path that creates an account
// writes its NoticesSeen as the Seq of its own user_created entry, in the
// change that creates it, so its own creation is never a notice to it.
func TestNoticesSeenFromOwnCreation(t *testing.T) {
	t.Parallel()
	type path struct {
		run  func(t *testing.T, f *oidcFixture) (returned *access.User)
		name string
	}
	paths := []path{
		{name: "create_user", run: func(t *testing.T, f *oidcFixture) *access.User {
			mustOwner(t, f.mem, "root")
			u, err := f.svc.CreateUser(t.Context(), account.OutOfBand("cli"), account.NewUser{Username: "newcomer"})
			if err != nil {
				t.Fatalf("CreateUser = %v", err)
			}
			return u
		}},
		{name: "register_password", run: func(t *testing.T, f *oidcFixture) *access.User {
			mustOwner(t, f.mem, "root")
			out, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("newcomer"))
			if err != nil {
				t.Fatalf("RegisterPassword = %v", err)
			}
			return out.SignedIn.User
		}},
	}
	for _, p := range creationPaths() {
		switch p.name {
		case "setup_password", "invite", "oidc_provisioning":
			paths = append(paths, path{name: p.name, run: func(t *testing.T, f *oidcFixture) *access.User {
				in, _, err := p.run(t, f, localClient)
				if err != nil {
					t.Fatalf("%s = %v", p.name, err)
				}
				return in.User
			}})
		}
	}
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, rigFor(t, "subject-"+p.name), pwOptions{rules: func() account.Rules {
				return account.Rules{Provisioning: account.Provisioning{Enabled: true}, Registration: account.RegistrationOpen, SecondFactorOptional: true, HTTPSOrigin: testHTTPSOrigin}
			}})
			returned := p.run(t, f)
			var created account.Event
			for _, e := range logOf(t, f.mem) {
				if e.Event.Kind == account.EventUserCreated && e.Event.UserID == returned.ID {
					created = e.Event
				}
			}
			if created.Seq == 0 {
				t.Fatalf("no user_created entry for user %d", returned.ID)
			}
			stored, found, err := accesstest.Direct(f.mem).UserByID(t.Context(), returned.ID)
			if err != nil || !found {
				t.Fatalf("UserByID = %v, %t", err, found)
			}
			if stored.NoticesSeen != created.Seq || returned.NoticesSeen != created.Seq {
				t.Errorf("NoticesSeen stored %d, returned %d; want the user_created Seq %d", stored.NoticesSeen, returned.NoticesSeen, created.Seq)
			}
		})
	}
}
