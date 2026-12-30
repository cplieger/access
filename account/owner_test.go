package account_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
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

var (
	someHash = access.NewHash("$argon2id$owner-test")
	t0       = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

// TestNewNeedsAnOwner checks the standard's rule 1.4 at a start: a store that is
// set up has an enabled owner, since setup makes one and every change keeps the
// last. Any other store is refused with the repair, and none is changed.
func TestNewNeedsAnOwner(t *testing.T) {
	t.Parallel()
	person := func(name string, owner, enabled bool) access.User {
		return access.User{Username: name, Rights: adminRights, Owner: owner, Enabled: enabled, PasswordHash: someHash, CreatedAt: t0}
	}
	for name, tc := range map[string]struct {
		users  []access.User
		single bool
		says   string // empty: New starts
	}{
		"nobody_is_set_up_yet":      {},
		"everybody_is_switched_off": {users: []access.User{person("root@home", true, false), person("kim@home", false, false)}},
		"an_owner_beside_others":    {users: []access.User{person("kim@home", false, true), person("root@home", true, true)}},
		"nobody_is_an_owner":        {users: []access.User{person("kim@home", false, true)}, says: "no enabled one is an owner"},
		"the_owner_is_switched_off": {users: []access.User{person("root@home", true, false), person("kim@home", false, true)}, says: "no enabled one is an owner"},
		"single":                    {single: true, users: []access.User{person("root@home", true, true), person("old@home", false, false)}},
		"single_with_two_people":    {single: true, users: []access.User{person("root@home", true, true), person("kim@home", false, true)}, says: "2 enabled accounts and 1 owners"},
		"single_without_an_owner":   {single: true, users: []access.User{person("kim@home", false, true)}, says: "1 enabled accounts and 0 owners"},
		"single_with_an_old_owner":  {single: true, users: []access.User{person("root@home", true, true), person("old@home", true, false)}, says: "1 enabled accounts and 2 owners"},
		"single_owner_switched_off": {single: true, users: []access.User{person("root@home", true, false), person("kim@home", false, true)}, says: "1 enabled accounts and 1 owners"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newFixture(t, options{store: fs, edit: func(c *account.Config) {
				if tc.single {
					c.Policy = account.SingleOwnerPolicy{}
				}
			}})
			for i := range tc.users {
				storeUser(t, f.mem, tc.users[i])
			}
			// What the start's own sweep removes, when it starts.
			if err := f.mem.PutAuthFailure(t.Context(), account.FailureCount{Name: "nobody@home", Method: access.MethodPassword, Count: 1}); err != nil {
				t.Fatalf("PutAuthFailure: %v", err)
			}
			owners, entries := ownerNames(t, f.mem), len(logOf(t, f.mem))
			fs.resetRecord()
			_, err := restart(t, f)
			switch {
			case tc.says == "" && err != nil:
				t.Errorf("New = %v, want it to start", err)
			case tc.says != "" && (!errors.Is(err, account.ErrNoOwner) || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "while the app is stopped")):
				t.Errorf("New = %v, want ErrNoOwner saying %q and the repair", err, tc.says)
			}
			if tc.says != "" && len(writesOf(fs)) != 0 || slices.Contains(writesOf(fs), "UpdateUser") || !slices.Equal(ownerNames(t, f.mem), owners) || len(logOf(t, f.mem)) != entries {
				t.Errorf("New wrote %v; want no change of a user and no entry", writesOf(fs))
			}
		})
	}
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

// savedMeanwhile makes c.Rules answer what a save has written while a write
// waited: only that write sees it, through its tx, once from is true.
func savedMeanwhile(from *atomic.Bool, save func(*account.Rules)) func(*account.Config) {
	return func(c *account.Config) {
		was := c.Rules
		c.Rules = func(ctx context.Context, tx account.Tx) (account.Rules, error) {
			r, err := was(ctx, tx)
			if tx != nil && from.Load() {
				save(&r)
			}
			return r, err
		}
	}
}

// The standard's rules 1.4 and 1.15: a new owner, and a way to sign in that is
// taken, are decided by what the store holds in that write. A save of the rules
// that went first counted on what the write takes.
func TestDecidedByTheRulesOfTheWrite(t *testing.T) {
	t.Parallel()
	ownersAlone := func(r *account.Rules) { r.OwnerPasswordsOnly = true }
	secondFactor := func(r *account.Rules) { r.RequireSecondFactor, r.DisableTOTP = true, false }
	type take = func(ctx context.Context, f *sfFixture, h heldAccount, p access.Principal) error
	removeTOTP := func(rm func(h heldAccount) account.Removal) take {
		return func(ctx context.Context, f *sfFixture, h heldAccount, p access.Principal) error {
			return f.svc.RemoveTOTP(ctx, clientAt(1), p, rm(h))
		}
	}
	for name, tc := range map[string]struct {
		before, save func(*account.Rules)
		take         take
		refused      func(error) bool
		holds        []access.Method
	}{
		"new_owner": {
			holds: []access.Method{access.MethodPassword}, save: secondFactor,
			take: func(ctx context.Context, f *sfFixture, h heldAccount, _ access.Principal) error {
				_, err := f.svc.SetOwner(ctx, socket, h.u.ID, true)
				return err
			},
			refused: func(err error) bool { return reason(err) == account.ReasonOwnerNeedsBreakGlass },
		},
		"unlink": {
			holds: []access.Method{access.MethodPassword, access.MethodOIDC}, save: ownersAlone,
			take: func(ctx context.Context, f *sfFixture, h heldAccount, _ access.Principal) error {
				return f.svc.AdminUnlinkOIDC(ctx, socket, h.u.ID)
			},
			refused: is(account.ErrLastMethod),
		},
		"own_unlink": {
			holds: []access.Method{access.MethodPassword, access.MethodOIDC}, save: ownersAlone,
			take: func(ctx context.Context, f *sfFixture, _ heldAccount, p access.Principal) error {
				return f.svc.UnlinkOIDC(ctx, p)
			},
			refused: is(account.ErrLastMethod),
		},
		"passkey": {
			holds: []access.Method{access.MethodPassword, access.MethodPasskey}, save: ownersAlone,
			take: func(ctx context.Context, f *sfFixture, h heldAccount, p access.Principal) error {
				return f.svc.RemovePasskey(ctx, clientAt(1), p, h.passkey, account.Removal{})
			},
			refused: is(account.ErrLastMethod),
		},
		"password": {
			holds: []access.Method{access.MethodPassword, access.MethodOIDC}, save: func(r *account.Rules) { r.OIDC = oidc.Method(nil) },
			take: func(ctx context.Context, f *sfFixture, _ heldAccount, p access.Principal) error {
				_, err := f.svc.RemovePassword(ctx, localClient, p, access.NewSecret(goodPassword))
				return err
			},
			refused: is(account.ErrLastMethod),
		},
		"totp": {
			holds: []access.Method{access.MethodPassword, access.MethodTOTP}, save: secondFactor,
			take: removeTOTP(func(h heldAccount) account.Removal {
				return account.Removal{Proof: account.ProofCode(codeNow(h.secret))}
			}),
			refused: is(account.ErrLastSecondFactor),
		},
		"totp_usable_again": {
			holds: []access.Method{access.MethodPassword, access.MethodTOTP}, before: func(r *account.Rules) { r.DisableTOTP = true }, save: secondFactor,
			take:    removeTOTP(func(heldAccount) account.Removal { return account.Removal{} }),
			refused: is(account.ErrSecondFactorProofRequired),
		},
		"reset": {
			holds: []access.Method{access.MethodPassword, access.MethodTOTP}, save: secondFactor,
			take: func(ctx context.Context, f *sfFixture, h heldAccount, _ access.Principal) error {
				return f.svc.ResetSecondFactor(ctx, socket, h.u.ID)
			},
			refused: is(account.ErrResetLeavesEnrolment),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rig := newOIDCRig(t, accesstest.IdPOptions{})
			rules := secondFactorRule(false)
			rules.OIDC = oidc.Method(rig.provider)
			if tc.before != nil {
				tc.before(&rules)
			}
			var saved atomic.Bool
			f := newSF(t, rules, pwOptions{edit: savedMeanwhile(&saved, tc.save)})
			storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
			kim := storeHolding(t, f, "kim@home", false, tc.holds...)
			if slices.Contains(tc.holds, access.MethodOIDC) {
				linkIdentity(t, f.mem, kim.u, rig.identity())
			}
			pr := f.sessionPrincipal(t, kim.u, time.Now())
			has := func() string {
				u := storedUser(t, f.mem, kim.u.ID)
				_, app, err := f.mem.TOTPByUserID(t.Context(), u.ID)
				keys, keyErr := f.mem.PasskeysByUserID(t.Context(), u.ID)
				if err != nil || keyErr != nil {
					t.Fatal(err, keyErr)
				}
				return fmt.Sprint("owner ", u.Owner, ", password ", !u.PasswordHash.IsZero(), ", link ", !u.OIDC.IsZero(), ", app ", app, ", passkeys ", len(keys))
			}
			before := has()
			saved.Store(true)
			if err := tc.take(t.Context(), f, kim, pr); !tc.refused(err) || has() != before {
				t.Errorf("with the rules saved meanwhile = %v, and kim has %s; want it refused and %s", err, has(), before)
			}
		})
	}
}

// refusedAs reports whether an error is want.
func refusedAs(want error) func(error) bool {
	return func(err error) bool { return errors.Is(err, want) }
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
