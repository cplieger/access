package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// restart is a second New over f's store and Policy, as an app restart is.
func restart(t *testing.T, f *fixture) (*account.Service, error) {
	t.Helper()
	svc, err := account.New(t.Context(), otherProcess(t, f.cfg))
	if err == nil {
		t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	}
	return svc, err
}

// storeUser stores u as given, with a WebAuthn handle.
func storeUser(t *testing.T, s account.Store, u access.User) *access.User {
	t.Helper()
	u.WebAuthnHandle = access.GenerateWebAuthnHandle()
	if err := accesstest.Direct(s).CreateUser(t.Context(), &u); err != nil {
		t.Fatalf("CreateUser(%s): %v", u.Username, err)
	}
	return &u
}

// ownerNames is the usernames whose stored row carries the owner flag.
func ownerNames(t *testing.T, s account.Store) []string {
	t.Helper()
	users, err := accesstest.Direct(s).ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	var names []string
	for i := range users {
		if users[i].Owner {
			names = append(names, users[i].Username)
		}
	}
	slices.Sort(names)
	return names
}

// ownerEntries is every owner_set and owner_removed entry s holds.
func ownerEntries(t *testing.T, s account.Store) []account.LogEntry {
	t.Helper()
	var out []account.LogEntry
	for _, e := range logOf(t, s) {
		if e.Event.Kind == account.EventOwnerSet || e.Event.Kind == account.EventOwnerRemoved {
			out = append(out, e)
		}
	}
	return out
}

var (
	someHash = access.NewHash("$argon2id$owner-test")
	t0       = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

// TestSetOwner: SetOwner under OpSetOwner for an owner
// principal or OutOfBand; an owner needs an enabled admin holding the
// break-glass path, a passkey not counting; the last enabled owner stays
// one.
func TestSetOwner(t *testing.T) {
	t.Parallel()
	t.Run("needs_the_break_glass_path", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		owner := mustOwner(t, p.mem, "owner")
		pr := p.sessionPrincipal(t, owner, time.Now())
		passkeyOnly := storeUser(t, p.mem, access.User{Username: "pk", Role: access.RoleAdmin, Enabled: true, CreatedAt: t0})
		if err := p.mem.CreatePasskey(t.Context(), &access.PasskeyCredential{UserID: passkeyOnly.ID, CredentialID: []byte("pk-cred"), RPID: p.rp.ID(), CreatedAt: t0}); err != nil {
			t.Fatalf("CreatePasskey: %v", err)
		}
		for _, tc := range []struct {
			user   access.User
			name   string
			reason string
		}{
			{name: "password_admin", user: access.User{Username: "pw", Role: access.RoleAdmin, Enabled: true, PasswordHash: someHash}},
			{name: "no_method", reason: account.ReasonOwnerNeedsBreakGlass, user: access.User{Username: "bare", Role: access.RoleAdmin, Enabled: true}},
			{name: "oidc_only", reason: account.ReasonOwnerNeedsBreakGlass, user: access.User{Username: "sso", Role: access.RoleAdmin, Enabled: true, OIDC: access.OIDCIdentity{Issuer: "https://idp.example", Subject: "s"}}},
			{name: "role_user", reason: account.ReasonOwnerNeedsBreakGlass, user: access.User{Username: "plain", Role: access.RoleUser, Enabled: true, PasswordHash: someHash}},
			{name: "disabled_admin", reason: account.ReasonOwnerNeedsBreakGlass, user: access.User{Username: "off", Role: access.RoleAdmin, PasswordHash: someHash}},
		} {
			u := storeUser(t, p.mem, tc.user)
			got, err := p.svc.SetOwner(t.Context(), account.As(pr), u.ID, true)
			if reason(err) != tc.reason || (tc.reason == "") != (got != nil && got.Owner) {
				t.Errorf("%s: SetOwner = %v, %v; want reason %q", tc.name, got, err, tc.reason)
			}
			if tc.reason != "" && stored(t, p.fixture, u.ID).Owner {
				t.Errorf("%s: a refused SetOwner wrote the flag", tc.name)
			}
		}
		if _, err := p.svc.SetOwner(t.Context(), account.As(pr), passkeyOnly.ID, true); reason(err) != account.ReasonOwnerNeedsBreakGlass {
			t.Errorf("a passkey-only admin: SetOwner = %v, want owner_needs_break_glass", err)
		}
	})
	t.Run("who_may_call", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newFixture(t, keyOptions(options{store: fs}, nil))
		owner := mustOwner(t, f.mem, "owner")
		admin := storeUser(t, f.mem, access.User{Username: "admin", Role: access.RoleAdmin, Enabled: true, PasswordHash: someHash})
		target := storeUser(t, f.mem, access.User{Username: "target", Role: access.RoleAdmin, Enabled: true, PasswordHash: someHash})
		for _, tc := range []struct {
			want  error
			actor account.Actor
			name  string
			id    int64
		}{
			{name: "admin_session", want: account.ErrPolicyRefused, actor: account.As(f.sessionPrincipal(t, admin, time.Now())), id: target.ID},
			{name: "admin_session_missing_user", want: account.ErrPolicyRefused, actor: account.As(f.sessionPrincipal(t, admin, time.Now())), id: 9999},
			{name: "owner_key", want: account.ErrSessionRequired, actor: account.As(f.keyPrincipal(t, owner, scopeUsers)), id: target.ID},
			{name: "stale_owner_session", want: access.ErrRecentAuthRequired, actor: account.As(f.sessionPrincipal(t, owner, time.Now().Add(-time.Hour))), id: target.ID},
			{name: "owner_missing_user", want: account.ErrNotFound, actor: account.As(f.sessionPrincipal(t, owner, time.Now())), id: 9999},
		} {
			fs.resetRecord()
			if _, err := f.svc.SetOwner(t.Context(), tc.actor, tc.id, true); !errors.Is(err, tc.want) {
				t.Errorf("%s: SetOwner = %v, want %v", tc.name, err, tc.want)
			}
			if ws := writesOf(fs); len(ws) != 0 {
				t.Errorf("%s: a refused SetOwner wrote %v", tc.name, ws)
			}
		}
		got, err := f.svc.SetOwner(t.Context(), account.OutOfBand("socket"), target.ID, true)
		if err != nil || !got.Owner {
			t.Fatalf("an out-of-band SetOwner = %v, %v; want an owner", got, err)
		}
		set := eventsOf(f.events, account.EventOwnerSet)
		if len(set) != 1 || set[0].UserID != target.ID || set[0].Actor.OutOfBand != "socket" {
			t.Errorf("owner_set events = %+v, want one for target by the socket", set)
		}
		fs.resetRecord()
		if _, err := f.svc.SetOwner(t.Context(), account.OutOfBand("socket"), target.ID, true); err != nil {
			t.Errorf("setting a flag that holds = %v", err)
		}
		if ws := writesOf(fs); len(ws) != 0 {
			t.Errorf("setting a flag that holds wrote %v", ws)
		}
		if _, err := f.svc.SetOwner(t.Context(), account.As(f.sessionPrincipal(t, owner, time.Now())), target.ID, false); err != nil {
			t.Errorf("an owner removing another owner = %v", err)
		}
		if removed := eventsOf(f.events, account.EventOwnerRemoved); len(removed) != 1 || removed[0].UserID != target.ID {
			t.Errorf("owner_removed events = %+v, want one for target", removed)
		}
	})
	t.Run("last_owner", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		owner := mustOwner(t, f.mem, "owner")
		storeUser(t, f.mem, access.User{Username: "admin", Role: access.RoleAdmin, Enabled: true, PasswordHash: someHash})
		pr := f.sessionPrincipal(t, owner, time.Now())
		if _, err := f.svc.SetOwner(t.Context(), account.As(pr), owner.ID, false); reason(err) != account.ReasonLastOwner {
			t.Errorf("the last owner removing its own flag = %v, want last_owner", err)
		}
		if _, err := f.svc.SetOwner(t.Context(), account.OutOfBand("socket"), owner.ID, false); reason(err) != account.ReasonLastOwner {
			t.Errorf("an out-of-band removal of the last owner = %v, want last_owner", err)
		}
		if _, err := f.svc.UpdateUser(t.Context(), pr, owner.ID, account.UserChange{Enabled: new(false)}); reason(err) != account.ReasonLastOwner {
			t.Errorf("the last owner disabling itself = %v, want last_owner", err)
		}
		if !stored(t, f, owner.ID).Owner || !stored(t, f, owner.ID).Enabled {
			t.Error("a refused change moved the last owner")
		}
	})
}

// TestOwnerProtections: owners are protected by operation. A
// principal that is no owner is refused owner_target on an owner target,
// also when the owner is not the last admin, and an owner's role never
// changes (owner_role); each refusal writes nothing.
func TestOwnerProtections(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newFixture(t, options{store: fs})
	owner := mustOwner(t, f.mem, "owner")
	other := mustOwner(t, f.mem, "other")
	admin := storeUser(t, f.mem, access.User{Username: "admin", Role: access.RoleAdmin, Enabled: true, PasswordHash: someHash})
	byAdmin := f.sessionPrincipal(t, admin, time.Now())
	byOther := f.sessionPrincipal(t, other, time.Now())
	for _, tc := range []struct {
		run    func() error
		name   string
		reason string
	}{
		{name: "demote", reason: account.ReasonOwnerTarget, run: func() error {
			_, err := f.svc.UpdateUser(t.Context(), byAdmin, owner.ID, account.UserChange{Role: new(access.RoleUser)})
			return err
		}},
		{name: "disable", reason: account.ReasonOwnerTarget, run: func() error {
			_, err := f.svc.UpdateUser(t.Context(), byAdmin, owner.ID, account.UserChange{Enabled: new(false)})
			return err
		}},
		{name: "delete", reason: account.ReasonOwnerTarget, run: func() error { return f.svc.DeleteUser(t.Context(), byAdmin, owner.ID) }},
		{name: "unowner", reason: account.ReasonNotOwner, run: func() error {
			_, err := f.svc.SetOwner(t.Context(), account.As(byAdmin), owner.ID, false)
			return err
		}},
		{name: "owner_demotes_owner", reason: account.ReasonOwnerRole, run: func() error {
			_, err := f.svc.UpdateUser(t.Context(), byOther, owner.ID, account.UserChange{Role: new(access.RoleUser)})
			return err
		}},
	} {
		fs.resetRecord()
		if err := tc.run(); reason(err) != tc.reason {
			t.Errorf("%s = %v, want %s", tc.name, err, tc.reason)
		}
		if ws := writesOf(fs); len(ws) != 0 {
			t.Errorf("%s wrote %v", tc.name, ws)
		}
	}
	if _, err := f.svc.UpdateUser(t.Context(), byOther, owner.ID, account.UserChange{Enabled: new(false)}); err != nil {
		t.Errorf("an owner disabling another owner = %v, want allowed", err)
	}
}

// TestRecreatedAccountIsNoOwner: an account re-created after
// deletion is never an owner.
func TestRecreatedAccountIsNoOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	owner := mustOwner(t, f.mem, "owner")
	gone := mustOwner(t, f.mem, "gone")
	pr := f.sessionPrincipal(t, owner, time.Now())
	if err := f.svc.DeleteUser(t.Context(), pr, gone.ID); err != nil {
		t.Fatalf("DeleteUser = %v", err)
	}
	again, err := f.svc.CreateUser(t.Context(), account.As(pr), account.NewUser{Username: "gone", Role: access.RoleAdmin})
	if err != nil {
		t.Fatalf("CreateUser = %v", err)
	}
	if again.Owner || stored(t, f, again.ID).Owner {
		t.Error("the re-created account is an owner")
	}
}
