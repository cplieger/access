package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// TestMintedKeysStayInsideParent pins the mint rule against escalation.
// RFC 6749 §6: a refreshed grant never adds right, so a key minted by a key
// holds no right, expiry or depth its parent lacks, whatever it asks for.
func TestMintedKeysStayInsideParent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keyOptions(options{}, nil))
	admin := mustUser(t, f.mem, "root@home", adminRights)
	parentScopes := []string{access.RightAPIKeys, "read"}
	parent := f.mint(t, account.OutOfBand("cli"), admin.ID, account.NewKey{Label: uniqueLabel(), Rights: parentScopes, ExpiresIn: time.Hour})
	for _, tc := range []struct {
		name   string
		rights []string
		expiry time.Duration
		reason string
	}{
		{name: "scope_the_parent_lacks", rights: []string{"read", "write"}, expiry: time.Minute, reason: account.ReasonRightNotHeld},
		{name: "user_management_the_parent_lacks", rights: []string{access.RightUsers}, expiry: time.Minute, reason: account.ReasonRightNotHeld},
		{name: "admin_right_the_parent_lacks", rights: []string{access.RightUsers}, expiry: time.Minute, reason: account.ReasonRightNotHeld},
		{name: "never_expiring", rights: []string{"read"}, reason: account.ReasonExpiryAfterParent},
		{name: "outliving_the_parent", rights: []string{"read"}, expiry: 2 * time.Hour, reason: account.ReasonExpiryAfterParent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.svc.CreateAPIKey(t.Context(), account.As(parent.p), admin.ID, account.NewKey{Label: uniqueLabel(), Rights: tc.rights, ExpiresIn: tc.expiry})
			if !errors.Is(err, account.ErrPolicyRefused) || reason(err) != tc.reason {
				t.Errorf("CreateAPIKey(%v, %v) from the parent = %v, want %s", tc.rights, tc.expiry, err, tc.reason)
			}
		})
	}
	if keys := keysOf(t, f.mem, admin.ID); len(keys) != 1 {
		t.Fatalf("keys after the refusals = %v, want the parent alone", keyIDs(keys))
	}
	// A narrower child cannot hand back what it gave up: its own child
	// is bounded by the child, not by the parent above it.
	child := f.mint(t, account.As(parent.p), admin.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{access.RightAPIKeys}, ExpiresIn: 30 * time.Minute})
	if !slices.Equal(child.key.Rights, []string{access.RightAPIKeys}) || !slices.Equal(child.p.Rights, []string{access.RightAPIKeys}) {
		t.Errorf("child rights = stored %v, granted %v; want [%s]", child.key.Rights, child.p.Rights, access.RightAPIKeys)
	}
	if _, err := f.svc.CreateAPIKey(t.Context(), account.As(child.p), admin.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}, ExpiresIn: time.Minute}); reason(err) != account.ReasonRightNotHeld {
		t.Errorf("a grandchild asking for the right its parent gave up = %v, want scopes_not_subset", err)
	}
	if _, err := f.svc.CreateAPIKey(t.Context(), account.As(child.p), admin.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{access.RightAPIKeys}, ExpiresIn: 45 * time.Minute}); reason(err) != account.ReasonExpiryAfterParent {
		t.Errorf("a grandchild outliving its parent but not the root = %v, want expiry_after_parent", err)
	}
	// A key without the right api_keys mints nothing, for its user or another.
	reader := f.mint(t, account.As(parent.p), admin.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}, ExpiresIn: time.Minute})
	if _, err := f.svc.CreateAPIKey(t.Context(), account.As(reader.p), admin.ID, account.NewKey{Label: uniqueLabel(), ExpiresIn: time.Second}); !errors.Is(err, account.ErrRightRequired) {
		t.Errorf("a key without the mint right minting = %v, want ErrRightRequired", err)
	}
	other := mustUser(t, f.mem, "bob@home", adminRights)
	if _, err := f.svc.CreateAPIKey(t.Context(), account.As(parent.p), other.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}, ExpiresIn: time.Minute}); reason(err) != account.ReasonOtherUser {
		t.Errorf("a key minting for another user = %v, want other_user", err)
	}
	// The grant is rebuilt from the stored rights at each mint: a key whose
	// user lost the admin rights mints no permission right it still holds.
	t.Run("demoted_holder", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, keyOptions(options{}, nil))
		admin := mustUser(t, f.mem, "root@home", adminRights)
		k := f.mint(t, account.OutOfBand("cli"), admin.ID, account.NewKey{Label: uniqueLabel(), Rights: adminRights})
		admin.Rights = userRights
		if err := f.mem.UpdateUser(t.Context(), admin); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if _, err := f.svc.CreateAPIKey(t.Context(), account.As(k.p), admin.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey}); reason(err) != account.ReasonRightNotHeld {
			t.Errorf("a demoted user's key minting manage_users = %v, want permission_not_admin", err)
		}
		if keys := keysOf(t, f.mem, admin.ID); len(keys) != 1 {
			t.Errorf("keys = %v, want the demoted user's one key", keyIDs(keys))
		}
	})
}

// recoveryWorld is an owner root, a second owner, an admin, and alice, a
// a plain user holding a password, a TOTP record and a recovery code, with
// root's out-of-band manage_users key K and its plaintext.
type recoveryWorld struct {
	f      *sfFixture
	root   *access.User
	second *access.User
	admin  *access.User
	alice  *access.User
	k      account.CreatedKey
	kp     access.Principal
}

func newRecoveryWorld(t *testing.T) *recoveryWorld {
	t.Helper()
	f := issueFixture(t, account.Rules{}, nil)
	w := &recoveryWorld{f: f, root: mustOwner(t, f.mem, "root@home"), second: mustOwner(t, f.mem, "second@home")}
	w.admin = mustUser(t, f.mem, "admin", adminRights)
	w.alice = passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	for _, u := range []*access.User{w.alice, w.admin, w.second} {
		storeTOTP(t, f.mem, u)
		storeRecoveryCode(t, f.mem, u)
	}
	var err error
	if w.k, err = f.svc.CreateAPIKey(t.Context(), account.OutOfBand("cli"), w.root.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey}); err != nil {
		t.Fatalf("CreateAPIKey = %v", err)
	}
	if w.kp, err = f.bearer(t, w.k.Plaintext); err != nil {
		t.Fatalf("Authenticate(K) = %v", err)
	}
	return w
}

// TestManageUsersKeyRecovery pins what a manage_users key may recover.
// RFC 6749 §3.3: a key acts within its granted right only. The grant
// recovers no one, since recovery runs on the admin channel
// (TestRecoveryVerbsOutOfBandOnly), and never takes a step only the person
// may take.
func TestManageUsersKeyRecovery(t *testing.T) {
	t.Parallel()
	// An admin's key holding every right still meets ErrSessionRequired
	// on the person's own credentials and sessions.
	t.Run("person_only", func(t *testing.T) {
		t.Parallel()
		w := newRecoveryWorld(t)
		u := passwordUser(t, w.f.mem, w.f.hasher, "operator", goodPassword)
		u.Rights = adminRights
		if err := w.f.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		storeTOTP(t, w.f.mem, u)
		storeRecoveryCode(t, w.f.mem, u)
		all, err := w.f.svc.CreateAPIKey(t.Context(), account.OutOfBand("cli"), u.ID, account.NewKey{Label: uniqueLabel(), Rights: adminRights})
		if err != nil {
			t.Fatalf("CreateAPIKey = %v", err)
		}
		p, err := w.f.bearer(t, all.Plaintext)
		if err != nil {
			t.Fatalf("Authenticate = %v", err)
		}
		ctx := t.Context()
		for name, op := range map[string]func() error{
			"SetPassword": func() error {
				_, err := w.f.svc.SetPassword(ctx, localClient, p, toPassword(goodPassword, "another-horse-battery-9"))
				return err
			},
			"RemovePassword": func() error {
				_, err := w.f.svc.RemovePassword(ctx, localClient, p, masked.NewSecret(goodPassword))
				return err
			},
			"BeginTOTP": func() error {
				_, err := w.f.svc.BeginTOTP(ctx, account.Client{}, p)
				return err
			},
			"RemoveTOTP": func() error {
				return w.f.svc.RemoveTOTP(ctx, localClient, p, account.Removal{})
			},
			"RegenerateRecoveryCode": func() error {
				_, err := w.f.svc.RegenerateRecoveryCode(ctx, localClient, p, account.SecondFactorProof{})
				return err
			},
			"Sessions": func() error {
				_, err := w.f.svc.Sessions(ctx, p)
				return err
			},
			"RevokeOtherSessions": func() error { return w.f.svc.RevokeOtherSessions(ctx, p) },
			"RotateAPIKey": func() error {
				_, err := w.f.svc.RotateAPIKey(ctx, account.As(p), all.Key.ID)
				return err
			},
			"StepUpCode": func() error {
				_, err := w.f.svc.StepUpCode(ctx, localClient, p, "000000")
				return err
			},
		} {
			if err := op(); !errors.Is(err, account.ErrSessionRequired) {
				t.Errorf("%s from a key holding every right = %v, want ErrSessionRequired", name, err)
			}
		}
		if !storedUser(t, w.f.mem, u.ID).PasswordHash.Equal(u.PasswordHash) || secondFactorGone(t, w.f.mem, u) {
			t.Error("a key's refused person-only call changed its user's credentials")
		}
	})
}

// TestRevokeAnyKeyGuardsTarget: an admin key MUST NOT revoke an owner's or
// another admin's key (the standard's rule 3.12; ASVS 5.0 V8.2.2,
// data-level authorization). A key admitted under the right users revokes its
// own user's keys and a regular user's; an admin session and an
// out-of-band actor revoke any.
func TestRevokeAnyKeyGuardsTarget(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keyOptions(options{}, nil))
	owner := mustOwner(t, f.mem, "olga@home")
	admin := mustUser(t, f.mem, "root@home", adminRights)
	other := mustUser(t, f.mem, "bea", adminRights)
	alice := mustUser(t, f.mem, "alice@home", userRights)
	socket := account.OutOfBand("admin-socket")
	actor := f.mint(t, socket, admin.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
	keyOf := func(u *access.User) minted {
		return f.mint(t, socket, u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
	}
	held := func(u *access.User, id int64) bool {
		return slices.Contains(keyIDs(keysOf(t, f.mem, u.ID)), id)
	}
	for _, u := range []*access.User{owner, other, admin} { // the key's own user too: it has no api_keys
		k := keyOf(u)
		before := len(eventsOf(f.events, account.EventKeyRevoked))
		err := f.svc.RevokeAnyAPIKey(t.Context(), account.As(actor.p), k.key.ID)
		if !errors.Is(err, account.ErrPolicyRefused) || reason(err) != account.ReasonAdminTarget {
			t.Errorf("an admin key revoking %s's key = %v, want admin_target", u.Username, err)
		}
		if !held(u, k.key.ID) || len(eventsOf(f.events, account.EventKeyRevoked)) != before {
			t.Errorf("the refused revocation of %s's key wrote", u.Username)
		}
	}
	if k := keyOf(alice); f.svc.RevokeAnyAPIKey(t.Context(), account.As(actor.p), k.key.ID) != nil || held(alice, k.key.ID) {
		t.Error("an admin key did not revoke alice's key")
	}
	if k := keyOf(admin); f.svc.RevokeAnyAPIKey(t.Context(), account.As(f.sessionPrincipal(t, admin, time.Now())), k.key.ID) != nil || held(admin, k.key.ID) {
		t.Error("an admin's session did not revoke their own key")
	}
	for name, a := range map[string]account.Actor{"owner_session": account.As(f.sessionPrincipal(t, owner, time.Now())), "out_of_band": socket} {
		for _, u := range []*access.User{owner, other} {
			k := keyOf(u)
			if err := f.svc.RevokeAnyAPIKey(t.Context(), a, k.key.ID); err != nil || held(u, k.key.ID) {
				t.Errorf("%s revoking %s's key = %v, held %v; want revoked", name, u.Username, err, held(u, k.key.ID))
			}
		}
	}
	session := account.As(f.sessionPrincipal(t, admin, time.Now()))
	for _, u := range []*access.User{owner, other} {
		if k := keyOf(u); reason(f.svc.RevokeAnyAPIKey(t.Context(), session, k.key.ID)) != account.ReasonAdminTarget || !held(u, k.key.ID) {
			t.Errorf("a session of somebody who is no owner revoked %s's key, want admin_target", u.Username)
		}
	}
	if k := keyOf(admin); f.svc.RevokeAnyAPIKey(t.Context(), session, k.key.ID) != nil {
		t.Error("the same session could not revoke a key of its own user")
	}
}
