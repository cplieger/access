package account_test

import (
	"context"
	"errors"
	"slices"
	"strings"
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

// TestMigrationPrefersBreakGlass checks the standard's rule 1.4 at a
// migration: on an existing store, New marks the enabled admin with the
// earliest CreatedAt that holds the break-glass path, a passkey not
// counting (WebAuthn Level 3, RP ID), journals owner_set by "migration"
// and never reads IDs; with no admin holding the path it still marks the
// earliest, journals the condition, logs one ERROR naming the host
// remediation and starts, and BreakGlass reports that owner.
func TestMigrationPrefersBreakGlass(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		users      []access.User
		passkeys   []string // the users given a passkey under the relying party
		name       string
		wantOwners []string
		wantDetail string
		wantErrors int
	}{
		{
			name: "earliest_admin_with_the_path",
			users: []access.User{
				{Username: "ex@home", Rights: adminRights, PasswordHash: someHash, CreatedAt: t0},
				{Username: "bare@home", Rights: adminRights, Enabled: true, CreatedAt: t0.Add(time.Hour)},
				{Username: "late@home", Rights: adminRights, Enabled: true, PasswordHash: someHash, CreatedAt: t0.Add(3 * time.Hour)},
				{Username: "local@home", Rights: adminRights, Enabled: true, PasswordHash: someHash, CreatedAt: t0.Add(2 * time.Hour)},
				{Username: "user@home", Rights: userRights, Enabled: true, PasswordHash: someHash, CreatedAt: t0},
			},
			wantOwners: []string{"local@home"},
		},
		{
			name: "passkey_admin_passed_over",
			users: []access.User{
				{Username: "pk@home", Rights: adminRights, Enabled: true, CreatedAt: t0},
				{Username: "pw@home", Rights: adminRights, Enabled: true, PasswordHash: someHash, CreatedAt: t0.Add(time.Hour)},
			},
			passkeys:   []string{"pk@home"},
			wantOwners: []string{"pw@home"},
		},
		{
			name: "no_admin_holds_the_path",
			users: []access.User{
				{Username: "sso@home", Rights: adminRights, Enabled: true, CreatedAt: t0, OIDC: access.OIDCIdentity{Issuer: "https://idp.example", Subject: "s"}},
				{Username: "later@home", Rights: adminRights, Enabled: true, CreatedAt: t0.Add(time.Hour)},
				{Username: "pk@home", Rights: adminRights, Enabled: true, CreatedAt: t0.Add(2 * time.Hour)},
			},
			passkeys:   []string{"pk@home"},
			wantOwners: []string{"sso@home"},
			wantDetail: account.LogDetailOwnerNeedsBreakGlass,
			wantErrors: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newPK(t, pwOptions{})
			f := p.fixture
			byName := map[string]*access.User{}
			for i := range tc.users {
				byName[tc.users[i].Username] = storeUser(t, f.mem, tc.users[i])
			}
			for _, name := range tc.passkeys {
				addPasskey(t, f.mem, byName[name], p.rp.ID())
			}
			errs := errorLogs(f.logs)
			svc, err := restart(t, f)
			if err != nil {
				t.Fatalf("New = %v", err)
			}
			if got := ownerNames(t, f.mem); !slices.Equal(got, tc.wantOwners) {
				t.Errorf("owners = %v, want %v", got, tc.wantOwners)
			}
			entries := ownerEntries(t, f.mem)
			if len(entries) != 1 || entries[0].Event.Kind != account.EventOwnerSet || entries[0].Event.Actor.OutOfBand != "migration" || entries[0].Detail != tc.wantDetail {
				t.Errorf("owner entries = %+v, want one owner_set by migration with detail %q", entries, tc.wantDetail)
			}
			if got := errorLogs(f.logs) - errs; got != tc.wantErrors {
				t.Errorf("ERROR records = %d, want %d", got, tc.wantErrors)
			}
			wantLacking := []int64(nil)
			if tc.wantDetail != "" {
				wantLacking = []int64{byName[tc.wantOwners[0]].ID}
			}
			if got, err := svc.BreakGlass(t.Context(), f.mem); err != nil || !slices.Equal(got, wantLacking) {
				t.Errorf("BreakGlass = %v, %v; want %v", got, err, wantLacking)
			}
			if _, err := restart(t, f); err != nil {
				t.Fatalf("second New = %v", err)
			}
			if again := ownerEntries(t, f.mem); len(again) != 1 {
				t.Errorf("a second start journalled %d owner entries, want none", len(again)-1)
			}
		})
	}
	t.Run("an_owner_exists", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		mustOwner(t, f.mem, "late@home")
		storeUser(t, f.mem, access.User{Username: "early@home", Rights: adminRights, Enabled: true, PasswordHash: someHash, CreatedAt: t0})
		if _, err := restart(t, f); err != nil {
			t.Fatalf("New = %v", err)
		}
		if got := ownerNames(t, f.mem); !slices.Equal(got, []string{"late@home"}) || len(ownerEntries(t, f.mem)) != 0 {
			t.Errorf("owners = %v, entries %v; want late alone and nothing journalled", got, ownerEntries(t, f.mem))
		}
	})
	t.Run("no_enabled_admin", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		storeUser(t, f.mem, access.User{Username: "ex@home", Rights: adminRights, PasswordHash: someHash, CreatedAt: t0})
		storeUser(t, f.mem, access.User{Username: "user@home", Rights: userRights, Enabled: true, PasswordHash: someHash, CreatedAt: t0})
		_, err := restart(t, f)
		if !errors.Is(err, account.ErrNoOwner) || !strings.Contains(err.Error(), "enable one") {
			t.Errorf("New = %v, want ErrNoOwner naming the store repair", err)
		}
		if got := ownerNames(t, f.mem); len(got) != 0 {
			t.Errorf("a refused New marked %v", got)
		}
	})
	t.Run("empty_store_is_setup", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		st, err := f.svc.State(t.Context(), localClient)
		if err != nil || !st.SetupRequired {
			t.Errorf("State on an empty store = %+v, %v; want setup required", st, err)
		}
	})
}

// TestSetupMarksOwner: setup creates its account as an owner in
// the Update that creates it.
func TestSetupMarksOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{rules: noSetupToken})
	in, err := completed(f.svc.SetupWithPassword(t.Context(), localClient, account.SetupPassword{Username: "owner@home", Password: access.NewSecret(goodPassword)}))
	if err != nil {
		t.Fatalf("SetupWithPassword = %v", err)
	}
	if !in.User.Owner || !stored(t, f, in.User.ID).Owner {
		t.Error("the password setup account is not an owner")
	}
}

// TestSetOwner: SetOwner under OpSetOwner for an owner
// principal or OutOfBand; an owner needs an enabled admin holding the
// break-glass path, a passkey not counting; the last enabled owner stays
// one.
func TestSetOwner(t *testing.T) {
	t.Parallel()
	t.Run("needs_the_break_glass_path", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		owner := mustOwner(t, p.mem, "owner@home")
		pr := p.sessionPrincipal(t, owner, time.Now())
		passkeyOnly := storeUser(t, p.mem, access.User{Username: "pk@home", Rights: adminRights, Enabled: true, CreatedAt: t0})
		if err := p.mem.CreatePasskey(t.Context(), &access.PasskeyCredential{UserID: passkeyOnly.ID, CredentialID: []byte("pk-cred"), RPID: p.rp.ID(), CreatedAt: t0}); err != nil {
			t.Fatalf("CreatePasskey: %v", err)
		}
		for _, tc := range []struct {
			user   access.User
			name   string
			reason string
		}{
			{name: "password_admin", user: access.User{Username: "pw@home", Rights: adminRights, Enabled: true, PasswordHash: someHash}},
			{name: "no_method", reason: account.ReasonOwnerNeedsBreakGlass, user: access.User{Username: "bare@home", Rights: adminRights, Enabled: true}},
			{name: "oidc_only", reason: account.ReasonOwnerNeedsBreakGlass, user: access.User{Username: "sso@home", Rights: adminRights, Enabled: true, OIDC: access.OIDCIdentity{Issuer: "https://idp.example", Subject: "s"}}},
			{name: "plain_user", user: access.User{Username: "plain@home", Rights: userRights, Enabled: true, PasswordHash: someHash}},
			{name: "disabled_admin", reason: account.ReasonOwnerNeedsBreakGlass, user: access.User{Username: "off@home", Rights: adminRights, PasswordHash: someHash}},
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
		owner := mustOwner(t, f.mem, "owner@home")
		admin := storeUser(t, f.mem, access.User{Username: "admin@home", Rights: adminRights, Enabled: true, PasswordHash: someHash})
		target := storeUser(t, f.mem, access.User{Username: "target@home", Rights: adminRights, Enabled: true, PasswordHash: someHash})
		for _, tc := range []struct {
			want  error
			actor account.Actor
			name  string
			id    int64
		}{
			{name: "admin_session", want: account.ErrPolicyRefused, actor: account.As(f.sessionPrincipal(t, admin, time.Now())), id: target.ID},
			{name: "admin_session_missing_user", want: account.ErrPolicyRefused, actor: account.As(f.sessionPrincipal(t, admin, time.Now())), id: 9999},
			{name: "owner_key", want: account.ErrSessionRequired, actor: account.As(f.keyPrincipal(t, owner, access.RightUsers)), id: target.ID},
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
		owner := mustOwner(t, f.mem, "owner@home")
		storeUser(t, f.mem, access.User{Username: "admin@home", Rights: adminRights, Enabled: true, PasswordHash: someHash})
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
// also when the owner is not the last admin, and an owner's rights never
// changes (owner_role); each refusal writes nothing.
func TestOwnerProtections(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newFixture(t, options{store: fs})
	owner := mustOwner(t, f.mem, "owner@home")
	other := mustOwner(t, f.mem, "other@home")
	admin := storeUser(t, f.mem, access.User{Username: "admin@home", Rights: adminRights, Enabled: true, PasswordHash: someHash})
	byAdmin := f.sessionPrincipal(t, admin, time.Now())
	byOther := f.sessionPrincipal(t, other, time.Now())
	for _, tc := range []struct {
		run    func() error
		name   string
		reason string
	}{
		{name: "demote", reason: account.ReasonOwnerTarget, run: func() error {
			_, err := f.svc.UpdateUser(t.Context(), byAdmin, owner.ID, account.UserChange{Rights: new(userRights)})
			return err
		}},
		{name: "disable", reason: account.ReasonOwnerTarget, run: func() error {
			_, err := f.svc.UpdateUser(t.Context(), byAdmin, owner.ID, account.UserChange{Enabled: new(false)})
			return err
		}},
		{name: "delete", reason: account.ReasonOwnerTarget, run: func() error { return deleteUser(t.Context(), f.svc, byAdmin, owner.ID) }},
		{name: "unowner", reason: account.ReasonNotOwner, run: func() error {
			_, err := f.svc.SetOwner(t.Context(), account.As(byAdmin), owner.ID, false)
			return err
		}},
		{name: "owner_demotes_owner", reason: account.ReasonOwnerRights, run: func() error {
			_, err := f.svc.UpdateUser(t.Context(), byOther, owner.ID, account.UserChange{Rights: new(userRights)})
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

// TestOwnerWritesRereadTheSession: a change of owner, a change of the single
// sign-on mode and the revocation of another user's key decide a session's
// authority from the session the store holds inside their Update. The
// request of gone, another owner, authenticated before root deleted gone, or
// before gone ended that session from another one, and its write runs after:
// it answers ErrSessionGone and writes nothing.
func TestOwnerWritesRereadTheSession(t *testing.T) {
	t.Parallel()
	for name, write := range map[string]func(t *testing.T, f *oidcFixture, a account.Actor, ann *access.User, keyID int64) error{
		"SetOwner": func(t *testing.T, f *oidcFixture, a account.Actor, ann *access.User, _ int64) error {
			_, err := f.svc.SetOwner(t.Context(), a, ann.ID, true)
			return err
		},
		"ApplySSO": func(t *testing.T, f *oidcFixture, a account.Actor, _ *access.User, _ int64) error {
			return f.svc.ApplySSO(t.Context(), a, account.SSOForLinked)
		},
		"RevokeAnyAPIKey": func(t *testing.T, f *oidcFixture, a account.Actor, _ *access.User, keyID int64) error {
			return f.svc.RevokeAnyAPIKey(t.Context(), a, keyID)
		},
	} {
		for ended, end := range map[string]func(t *testing.T, f *oidcFixture, root, gone *access.User, p access.Principal) error{
			"deleted": func(t *testing.T, f *oidcFixture, root, gone *access.User, _ access.Principal) error {
				return deleteUser(t.Context(), f.svc, f.sessionPrincipal(t, root, time.Now()), gone.ID)
			},
			"session_revoked": func(t *testing.T, f *oidcFixture, _, gone *access.User, p access.Principal) error {
				return f.svc.RevokeSession(t.Context(), f.sessionPrincipal(t, gone, time.Now()), p.SessionID)
			},
		} {
			t.Run(name+"_"+ended, func(t *testing.T) {
				t.Parallel()
				f, root := modeFixture(t, pwOptions{})
				ann := storeUser(t, f.mem, access.User{Username: "ann@home", Rights: adminRights, Enabled: true, PasswordHash: someHash})
				key := f.mint(t, socket, ann.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
				gone := mustOwner(t, f.mem, "gone@home")
				p := f.sessionPrincipal(t, gone, time.Now())
				if err := end(t, f, root, gone, p); err != nil {
					t.Fatalf("end gone's session = %v", err)
				}
				before := len(f.events.all())
				if err := write(t, f, account.As(p), ann, key.key.ID); !errors.Is(err, account.ErrSessionGone) {
					t.Errorf("%s from an owner's ended session = %v, want ErrSessionGone", name, err)
				}
				if n := len(f.events.all()) - before; n != 0 {
					t.Errorf("%s from an owner's ended session journalled %d events, want none", name, n)
				}
			})
		}
	}
}

// TestOwnerWritesNeedARecentSignInWhenTheyRun: root's sign-in is recent as
// the request asks for it and no longer once the store lets its write run.
func TestOwnerWritesNeedARecentSignInWhenTheyRun(t *testing.T) {
	t.Parallel()
	for name, write := range map[string]func(t *testing.T, f *oidcFixture, a account.Actor, ann *access.User) error{
		"SetOwner": func(t *testing.T, f *oidcFixture, a account.Actor, ann *access.User) error {
			_, err := f.svc.SetOwner(t.Context(), a, ann.ID, true)
			return err
		},
		"ApplySSO": func(t *testing.T, f *oidcFixture, a account.Actor, _ *access.User) error {
			return f.svc.ApplySSO(t.Context(), a, account.SSOForLinked)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs, clock := newFaultStore(), laterClock()
			f, root := modeFixture(t, pwOptions{store: fs, edit: func(c *account.Config) { c.Now = clock.now }})
			ann := storeUser(t, f.mem, access.User{Username: "ann@home", Rights: adminRights, Enabled: true, PasswordHash: someHash})
			a := account.As(f.sessionPrincipal(t, root, time.Now()))
			fs.onUpdate(func(context.Context, int) { clock.add(15 * time.Minute) })
			if err := write(t, f, a, ann); !errors.Is(err, access.ErrRecentAuthRequired) {
				t.Errorf("%s once the recent sign-in ran out = %v, want ErrRecentAuthRequired", name, err)
			}
			if evs := f.events.all(); len(evs) != 0 {
				t.Errorf("%s once the recent sign-in ran out journalled %+v, want nothing", name, evs)
			}
		})
	}
}

// TestRecreatedAccountIsNoOwner: an account re-created after
// deletion is never an owner.
func TestRecreatedAccountIsNoOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	owner := mustOwner(t, f.mem, "owner@home")
	gone := mustOwner(t, f.mem, "gone@home")
	pr := f.sessionPrincipal(t, owner, time.Now())
	if err := deleteUser(t.Context(), f.svc, pr, gone.ID); err != nil {
		t.Fatalf("DeleteUser = %v", err)
	}
	again, err := f.svc.CreateUser(t.Context(), account.As(pr), account.NewUser{Username: "gone@home", Rights: adminRights})
	if err != nil {
		t.Fatalf("CreateUser = %v", err)
	}
	if again.Owner || stored(t, f, again.ID).Owner {
		t.Error("the re-created account is an owner")
	}
}

// TestFormerOwnersInvitesEnd checks that an owner who loses the flag and may
// manage nobody without it keeps no invite open: an invite they sent while an
// owner would still bring somebody in, themselves included.
func TestFormerOwnersInvitesEnd(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	mustOwner(t, f.mem, "root@home")
	former := mustUser(t, f.mem, "former@home", plainRights)
	former.Owner = true
	if err := f.mem.UpdateUser(t.Context(), former); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	inv, err := f.svc.CreateInvite(t.Context(), f.sessionPrincipal(t, former, time.Now()), account.NewUser{Username: "friend@home", Rights: adminRights}, 0)
	if err != nil {
		t.Fatalf("CreateInvite by the owner = %v", err)
	}
	if _, err := f.svc.SetOwner(t.Context(), account.OutOfBand("cli"), former.ID, false); err != nil {
		t.Fatalf("SetOwner(false) = %v", err)
	}
	if _, err := f.accept(t, inv.Plaintext); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the invite of a former owner = %v, want ErrTokenInvalid", err)
	}
}
