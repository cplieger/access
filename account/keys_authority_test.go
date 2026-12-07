package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestMintedKeysStayInsideParent pins the mint rule against escalation.
// RFC 6749 §6: a refreshed grant never adds scope, so a key minted by a key
// holds no scope, expiry or depth its parent lacks, whatever it asks for.
func TestMintedKeysStayInsideParent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keyOptions(options{}, nil))
	admin := mustUser(t, f.mem, "root", access.RoleAdmin)
	parentScopes := []string{scopeKeys, "read"}
	parent := f.mint(t, account.OutOfBand("cli"), admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: parentScopes, ExpiresIn: time.Hour})
	for _, tc := range []struct {
		name   string
		scopes []string
		expiry time.Duration
		reason string
	}{
		{name: "scope_the_parent_lacks", scopes: []string{"read", "write"}, expiry: time.Minute, reason: account.ReasonScopesNotSubset},
		{name: "user_management_the_parent_lacks", scopes: []string{scopeUsers}, expiry: time.Minute, reason: account.ReasonScopesNotSubset},
		{name: "admin_scope_the_parent_lacks", scopes: []string{scopeAdmin}, expiry: time.Minute, reason: account.ReasonScopesNotSubset},
		{name: "never_expiring", scopes: []string{"read"}, reason: account.ReasonExpiryAfterParent},
		{name: "outliving_the_parent", scopes: []string{"read"}, expiry: 2 * time.Hour, reason: account.ReasonExpiryAfterParent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.svc.CreateAPIKey(t.Context(), account.As(parent.p), admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: tc.scopes, ExpiresIn: tc.expiry})
			if !errors.Is(err, account.ErrPolicyRefused) || reason(err) != tc.reason {
				t.Errorf("CreateAPIKey(%v, %v) from the parent = %v, want %s", tc.scopes, tc.expiry, err, tc.reason)
			}
		})
	}
	if keys := keysOf(t, f.mem, admin.ID); len(keys) != 1 {
		t.Fatalf("keys after the refusals = %v, want the parent alone", keyIDs(keys))
	}
	// A narrower child cannot hand back what it gave up: its own child
	// is bounded by the child, not by the parent above it.
	child := f.mint(t, account.As(parent.p), admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{scopeKeys}, ExpiresIn: 30 * time.Minute})
	if !slices.Equal(child.key.Scopes, []string{scopeKeys}) || !slices.Equal(child.p.Scopes, []string{scopeKeys}) {
		t.Errorf("child scopes = stored %v, granted %v; want [%s]", child.key.Scopes, child.p.Scopes, scopeKeys)
	}
	if _, err := f.svc.CreateAPIKey(t.Context(), account.As(child.p), admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}, ExpiresIn: time.Minute}); reason(err) != account.ReasonScopesNotSubset {
		t.Errorf("a grandchild asking for the scope its parent gave up = %v, want scopes_not_subset", err)
	}
	if _, err := f.svc.CreateAPIKey(t.Context(), account.As(child.p), admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{scopeKeys}, ExpiresIn: 45 * time.Minute}); reason(err) != account.ReasonExpiryAfterParent {
		t.Errorf("a grandchild outliving its parent but not the root = %v, want expiry_after_parent", err)
	}
	// A key without CreateKeysScope mints nothing, for its user or another.
	reader := f.mint(t, account.As(parent.p), admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}, ExpiresIn: time.Minute})
	if _, err := f.svc.CreateAPIKey(t.Context(), account.As(reader.p), admin.ID, account.NewKey{Label: uniqueLabel(), ExpiresIn: time.Second}); !errors.Is(err, account.ErrScopeRequired) {
		t.Errorf("a key without the mint scope minting = %v, want ErrScopeRequired", err)
	}
	other := mustUser(t, f.mem, "bob", access.RoleAdmin)
	if _, err := f.svc.CreateAPIKey(t.Context(), account.As(parent.p), other.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}, ExpiresIn: time.Minute}); reason(err) != account.ReasonOtherUser {
		t.Errorf("a key minting for another user = %v, want other_user", err)
	}
	// The grant is rebuilt from the stored role at each mint: a key whose
	// user lost the admin role mints no permission scope it still holds.
	t.Run("demoted_holder", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, keyOptions(options{}, nil))
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		k := f.mint(t, account.OutOfBand("cli"), admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{scopeKeys, scopeUsers}})
		admin.Role = access.RoleUser
		if err := f.mem.UpdateUser(t.Context(), admin); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if _, err := f.svc.CreateAPIKey(t.Context(), account.As(k.p), admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{scopeUsers}}); reason(err) != account.ReasonPermissionNotAdmin {
			t.Errorf("a demoted user's key minting manage_users = %v, want permission_not_admin", err)
		}
		if keys := keysOf(t, f.mem, admin.ID); len(keys) != 1 {
			t.Errorf("keys = %v, want the demoted user's one key", keyIDs(keys))
		}
	})
}

// recoveryWorld is an owner root, a second owner, an admin, and alice, a
// RoleUser holding a password, a TOTP record and a recovery code, with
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
	w := &recoveryWorld{f: f, root: mustOwner(t, f.mem, "root"), second: mustOwner(t, f.mem, "second")}
	w.admin = mustUser(t, f.mem, "admin", access.RoleAdmin)
	w.alice = passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	for _, u := range []*access.User{w.alice, w.admin, w.second} {
		storeTOTP(t, f.mem, u)
		storeRecoveryCode(t, f.mem, u)
	}
	var err error
	if w.k, err = f.svc.CreateAPIKey(t.Context(), account.OutOfBand("cli"), w.root.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{scopeUsers}}); err != nil {
		t.Fatalf("CreateAPIKey = %v", err)
	}
	if w.kp, err = f.bearer(t, w.k.Plaintext); err != nil {
		t.Fatalf("Authenticate(K) = %v", err)
	}
	return w
}

// TestManageUsersKeyRecovery pins what a manage_users key may recover.
// RFC 6749 §3.3: a key acts within its granted scope only. The grant is
// the recovery of an ordinary user, never an admin's or an owner's, and
// never a step only the person may take.
func TestManageUsersKeyRecovery(t *testing.T) {
	t.Parallel()
	t.Run("ordinary_user", func(t *testing.T) {
		t.Parallel()
		w := newRecoveryWorld(t)
		issued, err := w.f.svc.SetTemporaryPassword(t.Context(), account.As(w.kp), w.alice.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword from K = %v", err)
		}
		if rec, _ := tempRecord(t, w.f.mem, w.alice.ID); rec.IssuedByKey != w.k.Key.ID || rec.IssuedByUser != 0 {
			t.Errorf("issuer = key %d, user %d; want key %d", rec.IssuedByKey, rec.IssuedByUser, w.k.Key.ID)
		}
		if evs := eventsOf(w.f.events, account.EventTemporaryPasswordSet); len(evs) != 1 || evs[0].Actor.KeyID != w.k.Key.ID {
			t.Errorf("temporary_password_set = %+v, want one naming K", evs)
		}
		out, err := w.f.step1(t.Context(), localClient, "alice", issued.Password.Reveal())
		pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
		w2 := newRecoveryWorld(t)
		if err := w2.f.svc.ResetSecondFactor(t.Context(), account.As(w2.kp), w2.alice.ID); err != nil {
			t.Fatalf("ResetSecondFactor from K = %v", err)
		}
		if !secondFactorGone(t, w2.f.mem, w2.alice) {
			t.Error("K's reset left alice's TOTP record or recovery code")
		}
		if evs := eventsOf(w2.f.events, account.EventSecondFactorReset); len(evs) != 1 || evs[0].Actor.KeyID != w2.k.Key.ID {
			t.Errorf("second_factor_reset = %+v, want one naming K", evs)
		}
	})
	for _, target := range []string{"admin", "owner"} {
		t.Run(target+"_target", func(t *testing.T) {
			t.Parallel()
			w := newRecoveryWorld(t)
			u := w.admin
			if target == "owner" {
				u = w.second
			}
			before := storedUser(t, w.f.mem, u.ID)
			if _, err := w.f.svc.SetTemporaryPassword(t.Context(), account.As(w.kp), u.ID, account.TemporaryPasswordOptions{}); !errors.Is(err, account.ErrPolicyRefused) {
				t.Errorf("SetTemporaryPassword from K for an %s = %v, want ErrPolicyRefused", target, err)
			}
			if err := w.f.svc.ResetSecondFactor(t.Context(), account.As(w.kp), u.ID); !errors.Is(err, account.ErrPolicyRefused) {
				t.Errorf("ResetSecondFactor from K for an %s = %v, want ErrPolicyRefused", target, err)
			}
			if _, found := tempRecord(t, w.f.mem, u.ID); found || secondFactorGone(t, w.f.mem, u) {
				t.Errorf("a refused recovery of an %s wrote a record or deleted its second factor", target)
			}
			if after := storedUser(t, w.f.mem, u.ID); !after.PasswordHash.Equal(before.PasswordHash) || after.Role != before.Role || after.Owner != before.Owner {
				t.Errorf("the %s after the refusals = %+v, want it unchanged", target, after)
			}
		})
	}
	// A rotated key's superseded secret still verifies, but restores no
	// way in.
	t.Run("retiring_key", func(t *testing.T) {
		t.Parallel()
		w := newRecoveryWorld(t)
		if _, err := w.f.svc.RotateAPIKey(t.Context(), account.OutOfBand("cli"), w.k.Key.ID); err != nil {
			t.Fatalf("RotateAPIKey = %v", err)
		}
		old, err := w.f.bearer(t, w.k.Plaintext)
		if err != nil {
			t.Fatalf("the superseded secret in its overlap = %v, want it verified", err)
		}
		if _, err := w.f.svc.SetTemporaryPassword(t.Context(), account.As(old), w.alice.ID, account.TemporaryPasswordOptions{}); reason(err) != account.ReasonKeyRetiring {
			t.Errorf("SetTemporaryPassword from the superseded secret = %v, want key_retiring", err)
		}
		if err := w.f.svc.ResetSecondFactor(t.Context(), account.As(old), w.alice.ID); reason(err) != account.ReasonKeyRetiring {
			t.Errorf("ResetSecondFactor from the superseded secret = %v, want key_retiring", err)
		}
		if _, found := tempRecord(t, w.f.mem, w.alice.ID); found || secondFactorGone(t, w.f.mem, w.alice) {
			t.Error("a retiring key's recovery wrote")
		}
	})
	t.Run("issuer_revoked", func(t *testing.T) {
		t.Parallel()
		w := newRecoveryWorld(t)
		issued, err := w.f.svc.SetTemporaryPassword(t.Context(), account.As(w.kp), w.alice.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword from K = %v", err)
		}
		if err := w.f.svc.RevokeAnyAPIKey(t.Context(), account.OutOfBand("cli"), w.k.Key.ID); err != nil {
			t.Fatalf("RevokeAnyAPIKey = %v", err)
		}
		if _, err := w.f.step1(t.Context(), localClient, "alice", issued.Password.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("a temporary password whose issuing key is revoked = %v, want ErrInvalidCredentials", err)
		}
		if _, found := tempRecord(t, w.f.mem, w.alice.ID); found {
			t.Error("the refused redemption left the record")
		}
	})
	// An admin's key holding every scope still meets ErrSessionRequired
	// on the person's own credentials and sessions.
	t.Run("person_only", func(t *testing.T) {
		t.Parallel()
		w := newRecoveryWorld(t)
		u := passwordUser(t, w.f.mem, w.f.hasher, "operator", goodPassword)
		u.Role = access.RoleAdmin
		if err := w.f.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		storeTOTP(t, w.f.mem, u)
		storeRecoveryCode(t, w.f.mem, u)
		all, err := w.f.svc.CreateAPIKey(t.Context(), account.OutOfBand("cli"), u.ID, account.NewKey{Label: uniqueLabel(), Scopes: keyRules().Scopes})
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
				_, err := w.f.svc.SetPassword(ctx, localClient, p, access.NewSecret(goodPassword), access.NewSecret("another-horse-battery-9"))
				return err
			},
			"RemovePassword": func() error {
				_, err := w.f.svc.RemovePassword(ctx, localClient, p, access.NewSecret(goodPassword))
				return err
			},
			"BeginTOTP": func() error {
				_, err := w.f.svc.BeginTOTP(ctx, p)
				return err
			},
			"RemoveTOTP": func() error {
				return w.f.svc.RemoveTOTP(ctx, localClient, p, account.SecondFactorProof{})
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
				t.Errorf("%s from a key holding every scope = %v, want ErrSessionRequired", name, err)
			}
		}
		if !storedUser(t, w.f.mem, u.ID).PasswordHash.Equal(u.PasswordHash) || secondFactorGone(t, w.f.mem, u) {
			t.Error("a key's refused person-only call changed its user's credentials")
		}
	})
}

// TestRevokeAnyKeyGuardsTarget: an admin key MUST NOT revoke an owner's or
// another admin's key (the standard's rule 3.12; ASVS 5.0 V8.2.2,
// data-level authorization). A key admitted under AdminScope revokes its
// own user's keys and a regular user's; an admin session and an
// out-of-band actor revoke any.
func TestRevokeAnyKeyGuardsTarget(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keyOptions(options{}, nil))
	owner := mustOwner(t, f.mem, "olga")
	admin := mustUser(t, f.mem, "root", access.RoleAdmin)
	other := mustUser(t, f.mem, "bea", access.RoleAdmin)
	alice := mustUser(t, f.mem, "alice", access.RoleUser)
	socket := account.OutOfBand("admin-socket")
	actor := f.mint(t, socket, admin.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{scopeAdmin}})
	keyOf := func(u *access.User) minted {
		return f.mint(t, socket, u.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}})
	}
	held := func(u *access.User, id int64) bool {
		return slices.Contains(keyIDs(keysOf(t, f.mem, u.ID)), id)
	}
	for _, u := range []*access.User{owner, other} {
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
	for _, u := range []*access.User{alice, admin} {
		k := keyOf(u)
		if err := f.svc.RevokeAnyAPIKey(t.Context(), account.As(actor.p), k.key.ID); err != nil || held(u, k.key.ID) {
			t.Errorf("an admin key revoking %s's key = %v, held %v; want revoked", u.Username, err, held(u, k.key.ID))
		}
	}
	session := f.sessionPrincipal(t, admin, time.Now())
	for name, a := range map[string]account.Actor{"admin_session": account.As(session), "out_of_band": socket} {
		for _, u := range []*access.User{owner, other} {
			k := keyOf(u)
			if err := f.svc.RevokeAnyAPIKey(t.Context(), a, k.key.ID); err != nil || held(u, k.key.ID) {
				t.Errorf("%s revoking %s's key = %v, held %v; want revoked", name, u.Username, err, held(u, k.key.ID))
			}
		}
	}
}
